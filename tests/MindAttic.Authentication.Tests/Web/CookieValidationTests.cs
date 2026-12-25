using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using MindAttic.Authentication.Entities;
using MindAttic.Authentication.Options;
using MindAttic.Authentication.Tests.TestSupport;
using MindAttic.Authentication.Web;

// Not "...Tests.Web": that would capture the "Web.MindAtticAuthOptions" reference in LampAuthSettingsTests.
namespace MindAttic.Authentication.Tests.WebSeam;

/// <summary>
/// The cookie scheme's <c>OnValidatePrincipal</c> — how an idle, disabled or revoked user loses HTTP access.
/// Every test runs the event as <c>AddMindAtticAuthentication</c> registered it, so it also proves the check is
/// wired up. Each rejection test is valid in every other respect, so only the rule under test can reject it.
/// The timeouts are configured to non-default values, so the options (not constants) must drive the boundaries.
/// </summary>
[TestFixture]
public sealed class CookieValidationTests
{
    private const string Stamp = "stamp-abc";
    private static readonly TimeSpan Idle = TimeSpan.FromMinutes(20);
    private static readonly TimeSpan Revalidation = TimeSpan.FromMinutes(2);
    private static readonly TimeSpan Tick = TimeSpan.FromTicks(1);

    private Harness _h = null!;

    [SetUp]
    public void SetUp() => _h = new Harness();

    [TearDown]
    public void TearDown() => _h.Dispose();

    private sealed class Harness : IDisposable
    {
        private readonly ServiceProvider _root;
        private readonly IServiceScope _request;
        public FixedClock Clock { get; } = FixedClock.At(new DateTimeOffset(2026, 6, 6, 12, 0, 0, TimeSpan.Zero));
        public DateTimeOffset Now => Clock.GetUtcNow();

        public Harness()
        {
            var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            {
                [$"{MindAtticAuthSettings.LegacySection}:Session:IdleTimeout"] = Idle.ToString(),
                [$"{MindAtticAuthSettings.LegacySection}:Session:RevalidationInterval"] = Revalidation.ToString(),
            }).Build();
            var dbName = $"cookie-tests-{Guid.NewGuid():N}";

            var services = new ServiceCollection();
            services.AddLogging();
            services.AddSingleton<TimeProvider>(Clock);
            services.AddDbContext<TestAuthDbContext>(o => o.UseInMemoryDatabase(dbName));
            services.AddMindAtticAuthentication<TestAuthDbContext>(config, o =>
            {
                o.AppName = "CookieTests";
                o.IsProduction = true;   // production mode takes the key ring from here, so nothing is written to %APPDATA%
                o.ConfigureDataProtection = dp => dp.UseEphemeralDataProtectionProvider();
            });
            _root = services.BuildServiceProvider();
            _request = _root.CreateScope();
        }

        public async Task<Guid> SeedUserAsync(string stamp = Stamp, bool isActive = true)
        {
            var user = new AuthUser
            {
                UserName = "alice", NormalizedUserName = "ALICE", PasswordHash = "unused", Role = "User",
                SecurityStamp = stamp, IsActive = isActive, CreatedUtc = Now.UtcDateTime,
            };
            await AddAsync(user);
            return user.Id;
        }

        public async Task<Guid> SeedSessionAsync(Guid userId, DateTime expiresUtc, DateTime? revokedUtc = null)
        {
            var session = new AuthSession
            {
                AuthUserId = userId, CreatedUtc = Now.UtcDateTime, LastSeenUtc = Now.UtcDateTime,
                AbsoluteExpiryUtc = expiresUtc, RevokedUtc = revokedUtc,
            };
            await AddAsync(session);
            return session.Id;
        }

        private async Task AddAsync(object entity)
        {
            using var scope = _root.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<TestAuthDbContext>();
            db.Add(entity);
            await db.SaveChangesAsync();
        }

        /// <summary>Runs the registered event for a cookie with these claims and "la"/"sc" items (null: item absent).</summary>
        public async Task<CookieValidatePrincipalContext> ValidateAsync(string? userId, string? stamp, string? la, string? sc, string? sessionId = null)
        {
            var claims = new List<Claim>();
            if (userId is not null) claims.Add(new Claim(MaClaims.UserId, userId));
            if (stamp is not null) claims.Add(new Claim(MaClaims.SecurityStamp, stamp));
            if (sessionId is not null) claims.Add(new Claim(MaClaims.SessionId, sessionId));
            var properties = new AuthenticationProperties();
            if (la is not null) properties.Items["la"] = la;
            if (sc is not null) properties.Items["sc"] = sc;

            var sp = _request.ServiceProvider;
            var scheme = await sp.GetRequiredService<IAuthenticationSchemeProvider>().GetSchemeAsync(MaSchemes.Cookie);
            var options = sp.GetRequiredService<IOptionsMonitor<CookieAuthenticationOptions>>().Get(MaSchemes.Cookie);
            var principal = new ClaimsPrincipal(new ClaimsIdentity(claims, MaSchemes.Cookie));
            var ctx = new CookieValidatePrincipalContext(new DefaultHttpContext { RequestServices = sp }, scheme!, options,
                new AuthenticationTicket(principal, properties, MaSchemes.Cookie));
            await options.Events.ValidatePrincipal(ctx);
            return ctx;
        }

        public void Dispose()
        {
            _request.Dispose();
            _root.Dispose();
        }
    }

    private static string At(DateTimeOffset time) => time.ToString("O");

    /// <summary>A stamp check that is exactly due, so the database is consulted.</summary>
    private string Due => At(_h.Now - Revalidation);

    private static void AssertRejected(CookieValidatePrincipalContext ctx)
    {
        Assert.That(ctx.Principal, Is.Null, "the principal must be rejected");
        Assert.That(ctx.ShouldRenew, Is.False, "a rejected cookie must not be renewed");
    }

    private static void AssertRejectedAndSignedOut(CookieValidatePrincipalContext ctx)
    {
        AssertRejected(ctx);
        var cookies = ctx.HttpContext.Response.Headers.SetCookie.ToArray();
        Assert.That(cookies, Has.Length.EqualTo(1), "sign-out must delete the cookie");
        Assert.That(cookies[0], Does.StartWith("__Host-MindAttic.Auth=;").And.Contain("expires=Thu, 01 Jan 1970"));
    }

    private void AssertAccepted(CookieValidatePrincipalContext ctx)
    {
        Assert.That(ctx.Principal, Is.Not.Null, "the principal must be kept");
        Assert.That(ctx.ShouldRenew, Is.True, "the new activity time only survives if the cookie is renewed");
        Assert.That(ctx.Properties.Items["la"], Is.EqualTo(At(_h.Now)));
        Assert.That(ctx.HttpContext.Response.Headers.SetCookie.ToArray(), Is.Empty, "nobody was signed out");
    }

    // ── claims ───────────────────────────────────────────────────────────────────────────────

    [TestCase(null)]
    [TestCase("")]
    [TestCase("not-a-guid")]
    public async Task MissingOrNonGuidUserId_IsRejected(string? userId)
    {
        var ctx = await _h.ValidateAsync(userId, Stamp, At(_h.Now), At(_h.Now));
        AssertRejected(ctx);
    }

    [TestCase(null)]
    [TestCase("")]
    public async Task MissingOrEmptySecurityStamp_IsRejected(string? stamp)
    {
        var userId = await _h.SeedUserAsync();
        var ctx = await _h.ValidateAsync(userId.ToString(), stamp, At(_h.Now), At(_h.Now));
        AssertRejected(ctx);
    }

    // ── idle timeout ─────────────────────────────────────────────────────────────────────────

    [Test]
    public async Task IdleForExactlyTheTimeout_IsAccepted()
    {
        var userId = await _h.SeedUserAsync();
        var ctx = await _h.ValidateAsync(userId.ToString(), Stamp, At(_h.Now - Idle), At(_h.Now));
        AssertAccepted(ctx);
    }

    [Test]
    public async Task IdleForOneTickOverTheTimeout_IsRejectedAndSignedOut()
    {
        var userId = await _h.SeedUserAsync();
        var ctx = await _h.ValidateAsync(userId.ToString(), Stamp, At(_h.Now - Idle - Tick), At(_h.Now));
        AssertRejectedAndSignedOut(ctx);
    }

    /// <summary>With no usable activity time there is no idle period to measure: the request counts as activity and writes a good one.</summary>
    [TestCase(null)]
    [TestCase("not-a-date")]
    [TestCase("2026-06-06T13:00:00.0000000+00:00", Description = "an hour in the future")]
    public async Task MissingUnreadableOrFutureActivityTime_IsAccepted_AndReplacedWithNow(string? la)
    {
        var userId = await _h.SeedUserAsync();
        var ctx = await _h.ValidateAsync(userId.ToString(), Stamp, la, At(_h.Now));
        AssertAccepted(ctx);
    }

    // ── stamp recheck: when ──────────────────────────────────────────────────────────────────

    [Test]
    public async Task CheckedOneTickInsideTheInterval_SkipsTheDatabase_AndKeepsTheCheckTime()
    {
        var sc = At(_h.Now - Revalidation + Tick);

        // No such user: consulting the database would reject this principal.
        var ctx = await _h.ValidateAsync(Guid.NewGuid().ToString(), Stamp, At(_h.Now - Tick), sc);

        AssertAccepted(ctx);
        Assert.That(ctx.Properties.Items["sc"], Is.EqualTo(sc), "a skipped check must not count as a check");
    }

    [Test]
    public async Task CheckedExactlyOneIntervalAgo_IsRechecked_AndRefreshesTheCheckTime()
    {
        var userId = await _h.SeedUserAsync();
        var ctx = await _h.ValidateAsync(userId.ToString(), Stamp, At(_h.Now - Tick), Due);
        AssertAccepted(ctx);
        Assert.That(ctx.Properties.Items["sc"], Is.EqualTo(At(_h.Now)));
    }

    [TestCase(null)]
    [TestCase("not-a-date")]
    public async Task MissingOrUnreadableCheckTime_IsRechecked(string? sc)
    {
        var userId = await _h.SeedUserAsync();

        var valid = await _h.ValidateAsync(userId.ToString(), Stamp, At(_h.Now), sc);
        AssertAccepted(valid);
        Assert.That(valid.Properties.Items["sc"], Is.EqualTo(At(_h.Now)));

        AssertRejectedAndSignedOut(await _h.ValidateAsync(userId.ToString(), "rotated-away", At(_h.Now), sc));
    }

    [Test, Ignore("M.AUTH-T142: a check time in the future suppresses the recheck until the clock catches up")]
    public async Task StampCheckedInTheFuture_IsRechecked()
    {
        var userId = await _h.SeedUserAsync();
        var ctx = await _h.ValidateAsync(userId.ToString(), "rotated-away", At(_h.Now), At(_h.Now.AddHours(1)));
        AssertRejectedAndSignedOut(ctx);
    }

    // ── stamp recheck: outcome ───────────────────────────────────────────────────────────────

    [Test]
    public async Task RecheckDue_MissingUser_IsRejectedAndSignedOut()
    {
        var ctx = await _h.ValidateAsync(Guid.NewGuid().ToString(), Stamp, At(_h.Now), Due);
        AssertRejectedAndSignedOut(ctx);
    }

    [Test]
    public async Task RecheckDue_InactiveUser_IsRejectedAndSignedOut()
    {
        var userId = await _h.SeedUserAsync(isActive: false);
        var ctx = await _h.ValidateAsync(userId.ToString(), Stamp, At(_h.Now), Due);
        AssertRejectedAndSignedOut(ctx);
    }

    [TestCase("rotated-stamp")]
    [TestCase("STAMP-ABC", Description = "differs only by case: the comparison is ordinal")]
    public async Task RecheckDue_MismatchedStamp_IsRejectedAndSignedOut(string storedStamp)
    {
        var userId = await _h.SeedUserAsync(storedStamp);
        var ctx = await _h.ValidateAsync(userId.ToString(), Stamp, At(_h.Now), Due);
        AssertRejectedAndSignedOut(ctx);
    }

    // ── stamp recheck: the session row ───────────────────────────────────────────────────────

    [Test]
    public async Task RecheckDue_LiveSession_IsAccepted()
    {
        var userId = await _h.SeedUserAsync();
        var sessionId = await _h.SeedSessionAsync(userId, (_h.Now + Tick).UtcDateTime);
        var ctx = await _h.ValidateAsync(userId.ToString(), Stamp, At(_h.Now), Due, sessionId.ToString());
        AssertAccepted(ctx);
    }

    [Test]
    public async Task RecheckDue_SessionExpiringNow_IsRejectedAndSignedOut()
    {
        var userId = await _h.SeedUserAsync();
        var sessionId = await _h.SeedSessionAsync(userId, _h.Now.UtcDateTime);
        var ctx = await _h.ValidateAsync(userId.ToString(), Stamp, At(_h.Now), Due, sessionId.ToString());
        AssertRejectedAndSignedOut(ctx);
    }

    [Test]
    public async Task RecheckDue_RevokedSession_IsRejectedAndSignedOut()
    {
        var userId = await _h.SeedUserAsync();
        var sessionId = await _h.SeedSessionAsync(userId, _h.Now.UtcDateTime.AddHours(1), revokedUtc: _h.Now.UtcDateTime);
        var ctx = await _h.ValidateAsync(userId.ToString(), Stamp, At(_h.Now), Due, sessionId.ToString());
        AssertRejectedAndSignedOut(ctx);
    }

    [Test]
    public async Task RecheckDue_UnknownSession_IsRejectedAndSignedOut()
    {
        var userId = await _h.SeedUserAsync();
        var ctx = await _h.ValidateAsync(userId.ToString(), Stamp, At(_h.Now), Due, Guid.NewGuid().ToString());
        AssertRejectedAndSignedOut(ctx);
    }

    [Test, Ignore("M.AUTH-T141: the session row's owner is not compared with the user id")]
    public async Task RecheckDue_AnotherUsersSession_IsRejectedAndSignedOut()
    {
        var userId = await _h.SeedUserAsync();
        var sessionId = await _h.SeedSessionAsync(Guid.NewGuid(), _h.Now.UtcDateTime.AddHours(1));
        var ctx = await _h.ValidateAsync(userId.ToString(), Stamp, At(_h.Now), Due, sessionId.ToString());
        AssertRejectedAndSignedOut(ctx);
    }

    [Test, Ignore("M.AUTH-T141: a session id that isn't a Guid skips the session check")]
    public async Task RecheckDue_NonGuidSessionId_IsRejectedAndSignedOut()
    {
        var userId = await _h.SeedUserAsync();
        var ctx = await _h.ValidateAsync(userId.ToString(), Stamp, At(_h.Now), Due, "not-a-guid");
        AssertRejectedAndSignedOut(ctx);
    }
}
