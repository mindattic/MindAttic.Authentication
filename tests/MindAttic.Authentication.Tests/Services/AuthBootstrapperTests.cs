using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.Logging;
using MindAttic.Authentication.Entities;
using MindAttic.Authentication.Services;
using MindAttic.Authentication.Tests.TestSupport;

namespace MindAttic.Authentication.Tests.Services;

/// <summary>
/// First-run admin creation must never leave a default credential: the initial password is the operator's
/// bootstrap token, a missing token stops the seed, and the account starts with a forced password change
/// and MFA enrolment.
/// </summary>
[TestFixture]
public sealed class AuthBootstrapperTests
{
    private const string BootstrapToken = "bootstrap-token";
    private static readonly DateTimeOffset Now = new(2026, 6, 6, 12, 0, 0, TimeSpan.Zero);

    private static AuthBootstrapper New(TestAuthDbContext db, FakeAuthSecrets secrets, CapturingLoggerProvider? log = null) =>
        new(db, new UserStore(db), Build.Hasher(secrets: secrets), secrets, FixedClock.At(Now),
            (log ?? new CapturingLoggerProvider()).For<AuthBootstrapper>());

    [Test]
    public async Task SeedAdmin_WhenAnyUserExists_IsNoOp()
    {
        await using var db = TestAuthDbContext.NewInMemory();
        // Neither an admin nor active: any row at all must block the seed.
        db.AuthUsers.Add(new AuthUser { UserName = "someone", NormalizedUserName = "SOMEONE", Role = "User", IsActive = false });
        await db.SaveChangesAsync();
        // The token is absent too, so a seed that got past the check would throw.
        var secrets = new FakeAuthSecrets().MarkMissing(BootstrapToken);

        await New(db, secrets).SeedAdminAsync();

        Assert.That(db.AuthUsers.AsNoTracking().Single().UserName, Is.EqualTo("someone"));
    }

    [Test]
    public async Task SeedAdmin_MissingBootstrapToken_ThrowsAndCreatesNobody()
    {
        await using var db = TestAuthDbContext.NewInMemory();
        var bootstrapper = New(db, new FakeAuthSecrets().MarkMissing(BootstrapToken));

        Assert.That(async () => await bootstrapper.SeedAdminAsync(),
            Throws.InvalidOperationException.With.Message.Contains(BootstrapToken));

        Assert.Multiple(() =>
        {
            Assert.That(db.ChangeTracker.Entries().Any(), Is.False, "no half-built admin may be left for a later save");
            Assert.That(db.AuthUsers.Any(), Is.False);
        });
    }

    [Test]
    public async Task SeedAdmin_CreatesActiveAdmin_ThatMustChangePasswordAndEnrollMfa()
    {
        await using var db = TestAuthDbContext.NewInMemory();

        // Full-width "Root" with padding: the lookup key must be the normalized form.
        await New(db, new FakeAuthSecrets()).SeedAdminAsync(" \uFF32\uFF4F\uFF4F\uFF54 ");

        var admin = db.AuthUsers.AsNoTracking().Single();
        Assert.Multiple(() =>
        {
            Assert.That(admin.NormalizedUserName, Is.EqualTo("ROOT"));
            Assert.That(admin.Role, Is.EqualTo(MaRoles.Admin));
            Assert.That(admin.MustChangePassword, Is.True);
            Assert.That(admin.MustEnrollMfa, Is.True);
            Assert.That(admin.IsActive, Is.True);
            Assert.That(admin.PasswordUpdatedUtc, Is.EqualTo(Now.UtcDateTime));
        });
    }

    [Test]
    public async Task SeedAdmin_PasswordIsTheHashedBootstrapToken_AndTheTokenIsNeverLogged()
    {
        await using var db = TestAuthDbContext.NewInMemory();
        var secrets = new FakeAuthSecrets();
        var log = new CapturingLoggerProvider();

        await New(db, secrets, log).SeedAdminAsync();

        var admin = db.AuthUsers.AsNoTracking().Single();
        var token = secrets.GetRequired(BootstrapToken);   // the test double's made-up value
        using var hasher = Build.Hasher(secrets: secrets);
        var verified = hasher.Verify(token, admin.PasswordHash, admin.PasswordPepperKeyId, admin.LegacyHashScheme);
        Assert.Multiple(() =>
        {
            Assert.That(admin.PasswordHash, Does.StartWith("$argon2id$"));
            Assert.That(admin.PasswordHash, Does.Not.Contain(token));
            Assert.That(verified.Succeeded, Is.True, "the operator's token is the initial password");
            Assert.That(log.Entries.Any(e => e.Level == LogLevel.Warning && e.Text.Contains("ROTATE")), Is.True);
            Assert.That(log.AllText, Does.Not.Contain(token), "the token must never reach the log");
        });
    }

    /// <summary>
    /// The InMemory provider doesn't enforce the unique username index, so the interceptor plays both parts
    /// of a lost race: the other instance's admin lands, then this save fails. This covers how the
    /// bootstrapper handles that failure, not the index itself.
    /// </summary>
    [Test]
    public async Task SeedAdmin_SaveFailsBecauseAnotherInstanceSeeded_IsSwallowedAndLogged()
    {
        var dbName = $"auth-tests-{Guid.NewGuid():N}";
        await using var other = new TestAuthDbContext(Options(dbName).Options);
        await using var db = new TestAuthDbContext(Options(dbName).AddInterceptors(new LostSeedRace(other)).Options);
        var log = new CapturingLoggerProvider();

        Assert.That(async () => await New(db, new FakeAuthSecrets(), log).SeedAdminAsync(), Throws.Nothing);

        Assert.Multiple(() =>
        {
            Assert.That(other.AuthUsers.AsNoTracking().Single().PasswordHash, Is.EqualTo(LostSeedRace.WinnerHash));
            Assert.That(log.AllText, Does.Contain(LostSeedRace.Failure), "the failure must be logged");
            Assert.That(log.AllText, Does.Not.Contain("ROTATE"), "a failed save must not claim an admin was seeded");
        });
    }

    private static DbContextOptionsBuilder<TestAuthDbContext> Options(string dbName) =>
        new DbContextOptionsBuilder<TestAuthDbContext>().UseInMemoryDatabase(dbName);

    private sealed class LostSeedRace(TestAuthDbContext other) : SaveChangesInterceptor
    {
        public const string WinnerHash = "hash-from-the-other-instance";
        public const string Failure = "simulated duplicate username";

        public override async ValueTask<InterceptionResult<int>> SavingChangesAsync(
            DbContextEventData eventData, InterceptionResult<int> result, CancellationToken cancellationToken = default)
        {
            other.AuthUsers.Add(new AuthUser
            {
                UserName = "admin", NormalizedUserName = "ADMIN", Role = MaRoles.Admin, PasswordHash = WinnerHash,
            });
            await other.SaveChangesAsync(cancellationToken);
            throw new DbUpdateException(Failure);
        }
    }
}
