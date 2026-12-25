using Microsoft.Extensions.Logging.Abstractions;
using MindAttic.Authentication.Crypto;
using MindAttic.Authentication.Entities;
using MindAttic.Authentication.Options;
using MindAttic.Authentication.Services;
using MindAttic.Authentication.Tests.TestSupport;

namespace MindAttic.Authentication.Tests.Services;

/// <summary>
/// Self-service password change. A change needs an active account, the current password and the policy's
/// approval; any refusal leaves the account exactly as it was. Success keeps the old hash for reuse
/// prevention and rotates the stamp so other sessions end. The alert email is covered by
/// <see cref="SecurityAlertTests"/>.
/// </summary>
[TestFixture]
public sealed class PasswordChangeServiceTests
{
    private const string Current = "Initial-Passphrase-1";
    private const string Next = "Another-Passphrase-22";
    private const string OldPepperId = "v1";
    private const string NewPepperId = "v2";

    private static readonly DateTimeOffset Now = new(2026, 6, 6, 12, 0, 0, TimeSpan.Zero);
    private static readonly DateTime LastChanged = new(2026, 1, 2, 3, 4, 5, DateTimeKind.Utc);

    private sealed class Harness
    {
        public required TestAuthDbContext Db { get; init; }
        public required PasswordChangeService Svc { get; init; }
        public required FakeAuditWriter Audit { get; init; }
        public required FixedClock Clock { get; init; }
        /// <summary>The service's hasher: hashes under the new pepper, still verifies the old one.</summary>
        public required Argon2idPasswordHasher Hasher { get; init; }

        /// <summary>The account as stored, not as tracked: a change that was never saved doesn't show here.</summary>
        public AuthUser Stored(Guid id)
        {
            Db.ChangeTracker.Clear();
            return Db.AuthUsers.Single(u => u.Id == id);
        }
    }

    private static Harness New(IPasswordPolicy? policy = null)
    {
        var db = TestAuthDbContext.NewInMemory();
        var audit = new FakeAuditWriter();
        var clock = FixedClock.At(Now);
        var hasher = Build.Hasher(Build.FastCrypto(NewPepperId));
        // The real policy (offline) unless a test needs a particular verdict, so reuse is judged on real history rows.
        policy ??= new PasswordPolicy(StubHttpClientFactory.ThatThrows(), Build.Opt(new AuthPolicyOptions { CheckHibp = false }),
            db, hasher, audit, NullLogger<PasswordPolicy>.Instance);
        var svc = new PasswordChangeService(new UserStore(db), db, hasher, policy, audit, clock);
        return new Harness { Db = db, Svc = svc, Audit = audit, Clock = clock, Hasher = hasher };
    }

    /// <summary>An account whose password is <see cref="Current"/>, hashed under the old pepper unless a hash is given.</summary>
    private static async Task<AuthUser> SeedAsync(Harness h, bool isActive = true, PasswordHash? stored = null, string? legacyScheme = null)
    {
        var hash = stored ?? Build.Hasher(Build.FastCrypto(OldPepperId)).Hash(Current);
        var user = new AuthUser
        {
            UserName = "alice", NormalizedUserName = IUserStore.Normalize("alice"),
            PasswordHash = hash.Phc, PasswordPepperKeyId = hash.PepperKeyId, LegacyHashScheme = legacyScheme,
            PasswordUpdatedUtc = LastChanged, MustChangePassword = true,
            Role = "User", IsActive = isActive, CreatedUtc = LastChanged,
        };
        h.Db.AuthUsers.Add(user);
        await h.Db.SaveChangesAsync();
        h.Db.ChangeTracker.Clear();   // the service loads its own copy; this one keeps the "before" values
        return user;
    }

    private static void AssertNothingChanged(Harness h, AuthUser before)
    {
        Assert.That(h.Db.ChangeTracker.HasChanges(), Is.False, "nothing may wait for a later save on the same context");
        var after = h.Stored(before.Id);
        Assert.Multiple(() =>
        {
            Assert.That(after.PasswordHash, Is.EqualTo(before.PasswordHash));
            Assert.That(after.PasswordPepperKeyId, Is.EqualTo(before.PasswordPepperKeyId));
            Assert.That(after.PasswordUpdatedUtc, Is.EqualTo(LastChanged));
            Assert.That(after.SecurityStamp, Is.EqualTo(before.SecurityStamp), "a refused change must not end sessions");
            Assert.That(after.MustChangePassword, Is.True, "a refused change must not lift the forced change");
            Assert.That(h.Db.AuthPasswordHistory, Is.Empty);
        });
    }

    [Test]
    public async Task UnknownAndInactiveUsers_FailWithTheSameGenericMessage_AndNothingChanges()
    {
        var h = New();
        var inactive = await SeedAsync(h, isActive: false);

        var unknownResult = await h.Svc.ChangeAsync(Guid.NewGuid(), Current, Next);
        var inactiveResult = await h.Svc.ChangeAsync(inactive.Id, Current, Next);   // right password: only the flag stops it

        Assert.That(unknownResult, Is.EqualTo(new PasswordChangeResult(false, "Password change failed.")));
        Assert.That(inactiveResult, Is.EqualTo(unknownResult), "the answer must not tell a disabled account from a missing one");
        AssertNothingChanged(h, inactive);
    }

    [Test]
    public async Task WrongCurrentPassword_IsAudited_AndNothingChanges()
    {
        var policy = new FakePasswordPolicy();
        var h = New(policy);
        var user = await SeedAsync(h);

        var result = await h.Svc.ChangeAsync(user.Id, "Not-The-Passphrase-9", Next);

        Assert.That(result.Ok, Is.False);
        Assert.That(policy.Seen, Is.Empty, "the new password isn't judged for someone who can't prove the current one");
        AssertNothingChanged(h, user);
        AssertSingleAudit(h, user, AuthOutcome.Failure, AuthReasonCode.BadPassword);
    }

    [Test]
    public async Task PolicyRejection_ReturnsThePolicysReason_AndNothingChanges()
    {
        const string reason = "Made-up policy reason 42.";
        var policy = new FakePasswordPolicy(PasswordPolicyResult.Reject(reason));
        var h = New(policy);
        var user = await SeedAsync(h);

        var result = await h.Svc.ChangeAsync(user.Id, Current, Next);

        Assert.That(result, Is.EqualTo(new PasswordChangeResult(false, reason)));
        Assert.That(policy.Seen, Is.EqualTo(new[] { (Next, (Guid?)user.Id) }), "without the user id the policy can't check reuse");
        AssertNothingChanged(h, user);
        Assert.That(h.Audit.Entries.Any(e => e.Outcome == AuthOutcome.Success), Is.False);
    }

    [Test]
    public async Task Success_StoresTheNewHash_KeepsTheOldOneInHistory_RotatesTheStamp_AndAudits()
    {
        var h = New();
        var user = await SeedAsync(h);

        var result = await h.Svc.ChangeAsync(user.Id, Current, Next);

        Assert.That(result, Is.EqualTo(new PasswordChangeResult(true, null)));
        var after = h.Stored(user.Id);
        var history = h.Db.AuthPasswordHistory.Single();
        Assert.Multiple(() =>
        {
            Assert.That(after.PasswordPepperKeyId, Is.EqualTo(NewPepperId));
            Assert.That(h.Hasher.Verify(Next, after.PasswordHash, after.PasswordPepperKeyId, after.LegacyHashScheme).Succeeded, Is.True);
            Assert.That(h.Hasher.Verify(Current, after.PasswordHash, after.PasswordPepperKeyId, after.LegacyHashScheme).Succeeded, Is.False);
            Assert.That(after.PasswordUpdatedUtc, Is.EqualTo(Now.UtcDateTime));
            Assert.That(after.MustChangePassword, Is.False);
            Assert.That(after.SecurityStamp, Is.Not.Empty.And.Not.EqualTo(user.SecurityStamp), "other sessions end when the stamp rotates");

            Assert.That(history.UserId, Is.EqualTo(user.Id));
            Assert.That(history.PasswordHash, Is.EqualTo(user.PasswordHash));
            Assert.That(history.PepperKeyId, Is.EqualTo(OldPepperId), "the old hash only verifies under the pepper it was made with");
            Assert.That(history.CreatedUtc, Is.EqualTo(Now.UtcDateTime));
        });
        AssertSingleAudit(h, user, AuthOutcome.Success, AuthReasonCode.Ok);
    }

    [Test]
    public async Task Success_OnALegacyHash_ClearsTheScheme_SoTheNewPasswordVerifies()
    {
        var h = New();
        var legacy = new PasswordHash(BCrypt.Net.BCrypt.HashPassword(Current, workFactor: 4), null!);   // pre-pepper row: no key id
        var user = await SeedAsync(h, stored: legacy, legacyScheme: "bcrypt");

        var result = await h.Svc.ChangeAsync(user.Id, Current, Next);

        Assert.That(result.Ok, Is.True, result.Error);
        var after = h.Stored(user.Id);
        Assert.That(after.LegacyHashScheme, Is.Null);
        Assert.That(h.Hasher.Verify(Next, after.PasswordHash, after.PasswordPepperKeyId, after.LegacyHashScheme).Succeeded, Is.True);
        var history = h.Db.AuthPasswordHistory.Single();
        Assert.That(history.PasswordHash, Is.EqualTo(legacy.Phc));
        Assert.That(history.PepperKeyId, Is.Null);
    }

    [Test]
    public async Task ChangingBackToTheReplacedPassword_IsRefusedAsReuse()
    {
        var h = New();
        var user = await SeedAsync(h);
        Assert.That((await h.Svc.ChangeAsync(user.Id, Current, Next)).Ok, Is.True);
        var changed = h.Stored(user.Id);
        h.Clock.Advance(TimeSpan.FromDays(1));

        var back = await h.Svc.ChangeAsync(user.Id, Next, Current);

        Assert.That(back.Ok, Is.False);
        Assert.That(back.Error, Does.Contain("reuse"));
        var after = h.Stored(user.Id);
        Assert.That(after.PasswordHash, Is.EqualTo(changed.PasswordHash));
        Assert.That(after.SecurityStamp, Is.EqualTo(changed.SecurityStamp));
        Assert.That(h.Db.AuthPasswordHistory.Count(), Is.EqualTo(1));
    }

    private static void AssertSingleAudit(Harness h, AuthUser user, AuthOutcome outcome, AuthReasonCode reason)
    {
        var entry = h.Audit.Entries.Single();
        Assert.Multiple(() =>
        {
            Assert.That(entry.EventType, Is.EqualTo(AuthEventType.ChangePassword));
            Assert.That(entry.Outcome, Is.EqualTo(outcome));
            Assert.That(entry.Reason, Is.EqualTo(reason));
            Assert.That(entry.UserId, Is.EqualTo(user.Id));
            Assert.That(entry.UserNameAttempted, Is.EqualTo("alice"));
        });
    }
}
