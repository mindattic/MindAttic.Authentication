using Microsoft.AspNetCore.DataProtection;
using MindAttic.Authentication.Crypto;
using MindAttic.Authentication.Entities;
using MindAttic.Authentication.Options;
using MindAttic.Authentication.Services;
using MindAttic.Authentication.Tests.TestSupport;

namespace MindAttic.Authentication.Tests.Services;

/// <summary>
/// <see cref="MfaEnrollmentService"/> — verify-before-enable. Beginning only parks an encrypted, expiring
/// pending secret; MFA turns on solely when an active user confirms with their current password AND a valid
/// code from that secret. Every rejection test supplies everything else correctly, so only the rule under
/// test can reject it, and then proves nothing was enabled. (The owner alert is covered by SecurityAlertTests.)
/// </summary>
[TestFixture]
public sealed class MfaEnrollmentServiceTests
{
    private const string Password = "Initial-Passphrase-1";
    private const string OriginalStamp = "original-stamp";
    private const int PendingMinutes = 7;       // not the default, so the option (not a constant) must drive expiry
    private const int RecoveryCodeCount = 3;    // each code costs an Argon2 hash; a few are enough

    private sealed class Harness
    {
        public TestAuthDbContext Db { get; } = TestAuthDbContext.NewInMemory();
        public Argon2idPasswordHasher Hasher { get; } = Build.Hasher();
        public FixedClock Clock { get; } = FixedClock.At(new DateTimeOffset(2026, 6, 6, 12, 0, 0, TimeSpan.Zero));
        public FakeAuditWriter Audit { get; } = new();
        public IDataProtector Protector { get; }
        private readonly IDataProtectionProvider _dp = new EphemeralDataProtectionProvider();

        public Harness() => Protector = _dp.CreateProtector("MindAttic.Authentication.Totp.v1");

        public DateTime UtcNow => Clock.GetUtcNow().UtcDateTime;
        public long Step => TotpReference.StepFor(Clock.GetUtcNow());

        public MfaEnrollmentService Svc()
        {
            var mfa = Build.Opt(new MfaOptions { PendingEnrollmentMinutes = PendingMinutes, RecoveryCodeCount = RecoveryCodeCount });
            return new(new UserStore(Db), Db, new TotpService(mfa, Clock), Hasher, _dp, Audit, mfa, Clock,
                lockout: new AccountLockoutService(Db, Clock));
        }

        /// <summary>The MFA row as persisted (not a tracked instance the service may have left dirty).</summary>
        public AuthUserMfa? StoredMfa(Guid userId)
        {
            Db.ChangeTracker.Clear();
            return Db.AuthUserMfa.SingleOrDefault(m => m.UserId == userId);
        }

        public AuthUser StoredUser(Guid userId)
        {
            Db.ChangeTracker.Clear();
            return Db.AuthUsers.Single(u => u.Id == userId);
        }

        public byte[] PendingSecret(Guid userId) => Protector.Unprotect(StoredMfa(userId)!.PendingSecretEncrypted!);
    }

    private static async Task<Guid> SeedUserAsync(Harness h, string userName = "alice", bool isActive = true)
    {
        var stored = h.Hasher.Hash(Password);
        var user = new AuthUser
        {
            UserName = userName, NormalizedUserName = IUserStore.Normalize(userName),
            PasswordHash = stored.Phc, PasswordPepperKeyId = stored.PepperKeyId, SecurityStamp = OriginalStamp,
            Role = "User", IsActive = isActive, MustEnrollMfa = true, CreatedUtc = h.UtcNow,
        };
        h.Db.AuthUsers.Add(user);
        await h.Db.SaveChangesAsync();
        return user.Id;
    }

    /// <summary>Seeds an already-active enrollment and returns its encrypted secret.</summary>
    private static async Task<byte[]> SeedActiveMfaAsync(Harness h, Guid userId)
    {
        var encrypted = h.Protector.Protect(new byte[20]);
        h.Db.AuthUserMfa.Add(new AuthUserMfa
        {
            UserId = userId, Enabled = true, SecretEncrypted = encrypted.ToArray(), LastTotpStepUsed = 42, ActivatedUtc = h.UtcNow.AddDays(-30),
        });
        await h.Db.SaveChangesAsync();
        return encrypted;
    }

    private static async Task<Guid> SeedRecoveryCodeAsync(Harness h, Guid userId)
    {
        var row = new AuthRecoveryCode { UserId = userId, CodeHash = "old-hash", BatchId = Guid.NewGuid(), CreatedUtc = h.UtcNow.AddDays(-30) };
        h.Db.AuthRecoveryCodes.Add(row);
        await h.Db.SaveChangesAsync();
        return row.Id;
    }

    /// <summary>A six-digit code that matches no step in the acceptance window, whatever the random secret is.</summary>
    private static string WrongCode(Harness h, byte[] secret)
    {
        var accepted = Enumerable.Range(-1, 3).Select(offset => TotpReference.Compute(secret, h.Step + offset)).ToArray();
        return Enumerable.Range(0, 4).Select(i => i.ToString("D6")).First(c => !accepted.Contains(c));
    }

    private static void AssertRejectedAndNothingEnabled(Harness h, Guid userId, EnrollmentConfirmResult result, string error)
    {
        Assert.That(result.Ok, Is.False);
        Assert.That(result.Error, Is.EqualTo(error));
        Assert.That(result.RecoveryCodes, Is.Null);
        Assert.That(h.Db.ChangeTracker.HasChanges(), Is.False, "a rejection must not leave edits for a later save on the scoped context");

        var user = h.StoredUser(userId);
        Assert.That(user.MfaEnabled, Is.False);
        Assert.That(user.MustEnrollMfa, Is.True, "still owes an enrollment");
        Assert.That(user.SecurityStamp, Is.EqualTo(OriginalStamp));

        if (h.StoredMfa(userId) is { } mfa)
        {
            Assert.That(mfa.Enabled, Is.False);
            Assert.That(mfa.SecretEncrypted, Is.Null, "the pending secret must not be promoted");
            Assert.That(mfa.ActivatedUtc, Is.Null);
            Assert.That(mfa.LastTotpStepUsed, Is.Zero);
        }
        Assert.That(h.Db.AuthRecoveryCodes.Count(), Is.Zero);
        Assert.That(h.Audit.Entries.Where(e => e.Outcome == AuthOutcome.Success), Is.Empty);
    }

    // ── begin ────────────────────────────────────────────────────────────────────────────────

    [Test]
    public void Begin_UnknownUser_Throws_AndStoresNothing()
    {
        var h = new Harness();
        var ex = Assert.ThrowsAsync<InvalidOperationException>(() => h.Svc().BeginAsync(Guid.NewGuid()));
        Assert.That(ex!.Message, Is.EqualTo("User not found."));
        Assert.That(h.Db.AuthUserMfa.Count(), Is.Zero);
    }

    [Test]
    public async Task Begin_CreatesRow_WithEncryptedExpiringPendingSecret_AndDoesNotEnableMfa()
    {
        var h = new Harness();
        var userId = await SeedUserAsync(h);

        var begun = await h.Svc().BeginAsync(userId);

        var mfa = h.StoredMfa(userId);
        Assert.That(mfa, Is.Not.Null);
        Assert.That(mfa!.PendingExpiresUtc, Is.EqualTo(h.UtcNow.AddMinutes(PendingMinutes)));
        Assert.That(mfa.Enabled, Is.False);
        Assert.That(mfa.SecretEncrypted, Is.Null);
        Assert.That(h.StoredUser(userId).MfaEnabled, Is.False, "beginning alone must never enable MFA");

        var secret = h.Protector.Unprotect(mfa.PendingSecretEncrypted!);
        Assert.That(secret, Has.Length.EqualTo(20));
        Assert.That(mfa.PendingSecretEncrypted.AsSpan().IndexOf(secret), Is.EqualTo(-1), "the raw secret must not be readable at rest");
        Assert.That(begun.SecretBase32, Is.EqualTo(new TotpService(Build.Opt(new MfaOptions()), h.Clock).ToBase32(secret)),
            "the user must be shown the same secret that was stored");
        Assert.That(begun.OtpAuthUri, Is.EqualTo(
            $"otpauth://totp/MindAttic:alice?secret={begun.SecretBase32}&issuer=MindAttic&algorithm=SHA1&digits=6&period=30"));
    }

    [Test]
    public async Task Begin_ReusesExistingRow_AndLeavesTheActiveSecretWorking()
    {
        var h = new Harness();
        var userId = await SeedUserAsync(h);
        var active = await SeedActiveMfaAsync(h, userId);

        await h.Svc().BeginAsync(userId);

        Assert.That(h.Db.AuthUserMfa.Count(), Is.EqualTo(1));
        var mfa = h.StoredMfa(userId)!;
        Assert.That(mfa.PendingSecretEncrypted, Is.Not.Null.And.Not.EqualTo(active));
        Assert.That(mfa.PendingExpiresUtc, Is.EqualTo(h.UtcNow.AddMinutes(PendingMinutes)));
        Assert.That(mfa.SecretEncrypted, Is.EqualTo(active), "an unconfirmed re-enrollment must not replace the working secret");
        Assert.That(mfa.Enabled, Is.True);
        Assert.That(mfa.LastTotpStepUsed, Is.EqualTo(42));
    }

    // ── confirm: rejections ──────────────────────────────────────────────────────────────────

    [Test]
    public async Task Confirm_InactiveUser_IsRejected()
    {
        var h = new Harness();
        var userId = await SeedUserAsync(h, isActive: false);
        await h.Svc().BeginAsync(userId);
        var code = TotpReference.Compute(h.PendingSecret(userId), h.Step);

        var result = await h.Svc().ConfirmAsync(userId, code, Password);

        AssertRejectedAndNothingEnabled(h, userId, result, "Enrollment failed.");
    }

    [Test]
    public async Task Confirm_WrongCurrentPassword_IsRejectedDespiteAValidCode_AndAudited()
    {
        var h = new Harness();
        var userId = await SeedUserAsync(h);
        await h.Svc().BeginAsync(userId);
        var code = TotpReference.Compute(h.PendingSecret(userId), h.Step);

        var result = await h.Svc().ConfirmAsync(userId, code, "Not-The-Passphrase-1");

        AssertRejectedAndNothingEnabled(h, userId, result, "Enrollment failed.");
        var entry = h.Audit.Entries.Single();
        Assert.That(entry.EventType, Is.EqualTo(AuthEventType.MfaEnroll));
        Assert.That(entry.Outcome, Is.EqualTo(AuthOutcome.Failure));
        Assert.That(entry.Reason, Is.EqualTo(AuthReasonCode.BadPassword));
        Assert.That(entry.UserId, Is.EqualTo(userId));
    }

    [TestCase(false, TestName = "Confirm_NeverBegun_NoMfaRow_IsRejectedAsExpired")]
    [TestCase(true, TestName = "Confirm_MfaRowWithoutPendingSecret_IsRejectedAsExpired")]
    public async Task Confirm_MissingPendingSecret_IsRejectedAsExpired(bool rowExists)
    {
        var h = new Harness();
        var userId = await SeedUserAsync(h);
        if (rowExists)
        {
            h.Db.AuthUserMfa.Add(new AuthUserMfa { UserId = userId });
            await h.Db.SaveChangesAsync();
        }

        var result = await h.Svc().ConfirmAsync(userId, "123456", Password);

        AssertRejectedAndNothingEnabled(h, userId, result, "Enrollment expired. Start again.");
    }

    [Test]
    public async Task Confirm_ExpiredPendingSecret_IsRejectedDespiteACurrentCode()
    {
        var h = new Harness();
        var userId = await SeedUserAsync(h);
        await h.Svc().BeginAsync(userId);
        h.Clock.Advance(TimeSpan.FromMinutes(PendingMinutes) + TimeSpan.FromSeconds(1));
        var code = TotpReference.Compute(h.PendingSecret(userId), h.Step);   // valid now: only the expiry can reject it

        var result = await h.Svc().ConfirmAsync(userId, code, Password);

        AssertRejectedAndNothingEnabled(h, userId, result, "Enrollment expired. Start again.");
    }

    [Test]
    public async Task Confirm_JustBeforeExpiry_IsAccepted()
    {
        var h = new Harness();
        var userId = await SeedUserAsync(h);
        await h.Svc().BeginAsync(userId);
        h.Clock.Advance(TimeSpan.FromMinutes(PendingMinutes) - TimeSpan.FromSeconds(1));
        var code = TotpReference.Compute(h.PendingSecret(userId), h.Step);

        var result = await h.Svc().ConfirmAsync(userId, code, Password);

        Assert.That(result.Ok, Is.True, result.Error);
    }

    [Test]
    public async Task Confirm_TamperedPendingSecret_IsRejectedWithoutThrowing()
    {
        var h = new Harness();
        var userId = await SeedUserAsync(h);
        await h.Svc().BeginAsync(userId);
        var code = TotpReference.Compute(h.PendingSecret(userId), h.Step);

        var mfa = h.StoredMfa(userId)!;
        var tampered = mfa.PendingSecretEncrypted!.ToArray();
        tampered[^1] ^= 0xFF;   // flip a byte: Data Protection must now refuse to unprotect
        mfa.PendingSecretEncrypted = tampered;
        await h.Db.SaveChangesAsync();
        Assert.That(h.StoredMfa(userId)!.PendingSecretEncrypted, Is.EqualTo(tampered), "precondition: the tampering was stored");

        var result = await h.Svc().ConfirmAsync(userId, code, Password);

        AssertRejectedAndNothingEnabled(h, userId, result, "Enrollment failed.");
        Assert.That(h.Audit.Entries, Is.Empty, "a BadPassword entry would mean the password, not the ciphertext, was rejected");
    }

    [Test]
    public async Task Confirm_WrongTotpCode_IsRejected()
    {
        var h = new Harness();
        var userId = await SeedUserAsync(h);
        await h.Svc().BeginAsync(userId);
        var code = WrongCode(h, h.PendingSecret(userId));

        var result = await h.Svc().ConfirmAsync(userId, code, Password);

        AssertRejectedAndNothingEnabled(h, userId, result, "That code was not accepted.");
    }

    // ── confirm: success ─────────────────────────────────────────────────────────────────────

    [Test]
    public async Task Confirm_Success_PromotesPendingSecret_EnablesMfa_RotatesStamp_AndAudits()
    {
        var h = new Harness();
        var userId = await SeedUserAsync(h);
        await h.Svc().BeginAsync(userId);
        var secret = h.PendingSecret(userId);
        h.Clock.Advance(TimeSpan.FromMinutes(1));   // so ActivatedUtc can only be the confirm time
        var matchedStep = h.Step - 1;               // previous step (in the window): the MATCHED step must be recorded, not the current one

        var result = await h.Svc().ConfirmAsync(userId, TotpReference.Compute(secret, matchedStep), Password);

        Assert.That(result.Ok, Is.True, result.Error);
        Assert.That(result.Error, Is.Null);

        var mfa = h.StoredMfa(userId)!;
        Assert.That(h.Protector.Unprotect(mfa.SecretEncrypted!), Is.EqualTo(secret), "the verified secret becomes the active one");
        Assert.That(mfa.PendingSecretEncrypted, Is.Null);
        Assert.That(mfa.PendingExpiresUtc, Is.Null);
        Assert.That(mfa.Enabled, Is.True);
        Assert.That(mfa.ActivatedUtc, Is.EqualTo(h.UtcNow));
        Assert.That(mfa.LastTotpStepUsed, Is.EqualTo(matchedStep), "the enrollment code is consumed, so it can't be replayed at sign-in");

        var user = h.StoredUser(userId);
        Assert.That(user.MfaEnabled, Is.True);
        Assert.That(user.MustEnrollMfa, Is.False);
        Assert.That(user.SecurityStamp, Is.Not.EqualTo(OriginalStamp).And.Not.Empty, "live sessions must revalidate");

        var entry = h.Audit.Entries.Single();
        Assert.That(entry.EventType, Is.EqualTo(AuthEventType.MfaEnroll));
        Assert.That(entry.Outcome, Is.EqualTo(AuthOutcome.Success));
        Assert.That(entry.Reason, Is.EqualTo(AuthReasonCode.Ok));
        Assert.That(entry.UserId, Is.EqualTo(userId));
    }

    [Test]
    public async Task Confirm_Success_ReplacesOnlyThisUsersRecoveryCodes_WithAFreshHashedBatch()
    {
        var h = new Harness();
        var userId = await SeedUserAsync(h);
        var otherUserId = await SeedUserAsync(h, "bob");
        await SeedActiveMfaAsync(h, userId);
        var oldCodeId = await SeedRecoveryCodeAsync(h, userId);
        var otherCodeId = await SeedRecoveryCodeAsync(h, otherUserId);
        await h.Svc().BeginAsync(userId);

        var result = await h.Svc().ConfirmAsync(userId, TotpReference.Compute(h.PendingSecret(userId), h.Step), Password);

        Assert.That(result.Ok, Is.True, result.Error);
        var codes = result.RecoveryCodes!;
        Assert.That(codes, Has.Count.EqualTo(RecoveryCodeCount));
        Assert.That(codes, Is.Unique);

        h.Db.ChangeTracker.Clear();
        var rows = h.Db.AuthRecoveryCodes.Where(c => c.UserId == userId).ToList();
        Assert.That(rows, Has.Count.EqualTo(RecoveryCodeCount));
        Assert.That(rows.Select(r => r.Id), Has.No.Member(oldCodeId), "codes from the previous enrollment must stop working");
        Assert.That(rows.Select(r => r.BatchId).Distinct().Count(), Is.EqualTo(1));
        Assert.That(rows.All(r => r.UsedUtc is null && r.CreatedUtc == h.UtcNow), Is.True);
        Assert.That(h.Db.AuthRecoveryCodes.Where(c => c.UserId == otherUserId).Select(c => c.Id).ToList(), Is.EqualTo(new[] { otherCodeId }),
            "another user's codes are untouched");

        foreach (var code in codes)
        {
            Assert.That(rows.Any(r => r.CodeHash.Contains(code)), Is.False, "plaintext must never be stored");
            Assert.That(rows.Count(r => h.Hasher.Verify(code, r.CodeHash, r.CodePepperKeyId, null).Succeeded), Is.EqualTo(1),
                "each returned code must match exactly one stored hash");
        }
    }

    [Test]
    public async Task Confirm_RepeatedAfterSuccess_ReturnsNoCodes_AndKeepsTheIssuedBatch()
    {
        var h = new Harness();
        var userId = await SeedUserAsync(h);
        await h.Svc().BeginAsync(userId);
        var code = TotpReference.Compute(h.PendingSecret(userId), h.Step);
        var first = await h.Svc().ConfirmAsync(userId, code, Password);
        Assert.That(first.Ok, Is.True, first.Error);
        h.Db.ChangeTracker.Clear();
        var issued = h.Db.AuthRecoveryCodes.Select(c => c.Id).ToList();

        var second = await h.Svc().ConfirmAsync(userId, code, Password);

        Assert.That(second.Ok, Is.False);
        Assert.That(second.Error, Is.EqualTo("Enrollment expired. Start again."), "the pending secret is gone once promoted");
        Assert.That(second.RecoveryCodes, Is.Null, "plaintext codes are shown once");
        h.Db.ChangeTracker.Clear();
        Assert.That(h.Db.AuthRecoveryCodes.Select(c => c.Id).ToList(), Is.EquivalentTo(issued));
        Assert.That(h.StoredMfa(userId)!.Enabled, Is.True);
    }
}
