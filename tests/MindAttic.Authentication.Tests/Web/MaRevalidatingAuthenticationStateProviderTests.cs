using System.Reflection;
using System.Security.Claims;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using MindAttic.Authentication.Data;
using MindAttic.Authentication.Entities;
using MindAttic.Authentication.Options;
using MindAttic.Authentication.Services;
using MindAttic.Authentication.Tests.TestSupport;
using MindAttic.Authentication.Web;

// Not "...Tests.Web": that would hide MindAttic.Authentication.Web from the tests that write it as "Web.".
namespace MindAttic.Authentication.Tests.WebSeam;

/// <summary>
/// Revalidation of a live Blazor circuit: a revoked session, a rotated stamp or a disabled account must end
/// it. Every refusal starts from a principal, account and session that pass, then breaks one thing, so only
/// the rule under test can refuse.
/// </summary>
[TestFixture]
public sealed class MaRevalidatingAuthenticationStateProviderTests
{
    private static readonly DateTimeOffset Now = new(2026, 6, 6, 12, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset Expiry = Now.AddHours(8);

    private sealed class Harness : IDisposable
    {
        public required TestAuthDbContext Db { get; init; }
        public required FixedClock Clock { get; init; }
        public required ServiceProvider Services { get; init; }
        public required MaRevalidatingAuthenticationStateProvider Provider { get; init; }
        public required AuthUser User { get; init; }
        public required AuthSession Session { get; init; }

        /// <summary>The claims a sign-in issues for the seeded account and session.</summary>
        public Dictionary<string, string> Claims() => new()
        {
            [MaClaims.UserId] = User.Id.ToString(),
            [MaClaims.SecurityStamp] = User.SecurityStamp,
            [MaClaims.SessionId] = Session.Id.ToString(),
        };

        public Task<bool> ValidateAsync(Dictionary<string, string>? claims = null, bool authenticated = true)
        {
            var identity = new ClaimsIdentity((claims ?? Claims()).Select(c => new Claim(c.Key, c.Value)),
                authenticated ? MaSchemes.Cookie : null);
            var state = new AuthenticationState(new ClaimsPrincipal(identity));
            return (Task<bool>)Member("ValidateAuthenticationStateAsync").Invoke(Provider, [state, CancellationToken.None])!;
        }

        public void Dispose()
        {
            ((IDisposable)Provider).Dispose();
            Services.Dispose();
            Db.Dispose();
        }
    }

    // The framework calls these on its own timer and the class is sealed, so the tests reach the protected members directly.
    private static MethodInfo Member(string name) =>
        typeof(MaRevalidatingAuthenticationStateProvider).GetMethod(name, BindingFlags.Instance | BindingFlags.NonPublic)
        ?? throw new MissingMethodException(nameof(MaRevalidatingAuthenticationStateProvider), name);

    private static AuthUser NewUser(string userName) => new()
    {
        UserName = userName, NormalizedUserName = IUserStore.Normalize(userName),
        PasswordHash = "not-a-real-hash", Role = "User", IsActive = true, CreatedUtc = Now.UtcDateTime,
    };

    private static AuthSession NewSession(AuthUser user) => new()
    {
        AuthUserId = user.Id, CreatedUtc = Now.UtcDateTime, LastSeenUtc = Now.UtcDateTime, AbsoluteExpiryUtc = Expiry.UtcDateTime,
    };

    /// <summary>A harness whose account, session and claims all pass; checked here so no test starts from a refusal.</summary>
    private static async Task<Harness> NewValidAsync(AuthSessionOptions? options = null)
    {
        var db = TestAuthDbContext.NewInMemory();
        var clock = FixedClock.At(Now);
        var user = NewUser("alice");
        var session = NewSession(user);
        db.AuthUsers.Add(user);
        db.AuthSessions.Add(session);
        await db.SaveChangesAsync();

        var services = new ServiceCollection();
        services.AddSingleton<IAuthDataContext>(db);
        services.AddSingleton<TimeProvider>(clock);
        services.AddScoped<IUserStore, UserStore>();
        var sp = services.BuildServiceProvider();
        var provider = new MaRevalidatingAuthenticationStateProvider(NullLoggerFactory.Instance,
            sp.GetRequiredService<IServiceScopeFactory>(), Build.Opt(options ?? new AuthSessionOptions()));
        var h = new Harness { Db = db, Clock = clock, Services = sp, Provider = provider, User = user, Session = session };
        Assert.That(await h.ValidateAsync(), Is.True, "the starting point must be valid");
        return h;
    }

    [Test]
    public async Task UnauthenticatedPrincipal_IsRefused_EvenWithValidClaims()
    {
        using var h = await NewValidAsync();
        Assert.That(await h.ValidateAsync(authenticated: false), Is.False);
    }

    [TestCase(null)]
    [TestCase("")]
    [TestCase("not-a-guid")]
    public async Task MissingOrMalformedUserId_IsRefused(string? userId)
    {
        using var h = await NewValidAsync();
        Assert.That(await h.ValidateAsync(With(h, MaClaims.UserId, userId)), Is.False);
    }

    [TestCase(null)]
    [TestCase("")]
    public async Task MissingOrEmptyStamp_IsRefused_EvenIfTheStoredStampIsEmptyToo(string? stamp)
    {
        using var h = await NewValidAsync();
        h.User.SecurityStamp = "";   // otherwise the mismatch check would refuse an empty claim anyway
        await h.Db.SaveChangesAsync();
        Assert.That(await h.ValidateAsync(With(h, MaClaims.SecurityStamp, stamp)), Is.False);
    }

    [Test]
    public async Task UnknownUser_IsRefused()
    {
        using var h = await NewValidAsync();
        Assert.That(await h.ValidateAsync(With(h, MaClaims.UserId, Guid.NewGuid().ToString())), Is.False);
    }

    [Test]
    public async Task DeactivatedUser_IsRefused()
    {
        using var h = await NewValidAsync();
        h.User.IsActive = false;
        await h.Db.SaveChangesAsync();
        Assert.That(await h.ValidateAsync(), Is.False);
    }

    [Test]
    public async Task RotatedStamp_IsRefused()
    {
        using var h = await NewValidAsync();
        var issued = h.Claims();
        h.User.SecurityStamp = Guid.NewGuid().ToString("N");   // what a global logout or password change does
        await h.Db.SaveChangesAsync();
        Assert.That(await h.ValidateAsync(issued), Is.False);
        Assert.That(await h.ValidateAsync(), Is.True, "a principal issued with the new stamp still passes");
    }

    [Test]
    public async Task MissingSession_IsRefused()
    {
        using var h = await NewValidAsync();
        h.Db.AuthSessions.Remove(h.Session);
        await h.Db.SaveChangesAsync();
        Assert.That(await h.ValidateAsync(), Is.False);
    }

    [Test]
    public async Task RevokedSession_IsRefused_BeforeItExpires()
    {
        using var h = await NewValidAsync();
        h.Session.RevokedUtc = Now.UtcDateTime;
        await h.Db.SaveChangesAsync();
        Assert.That(await h.ValidateAsync(), Is.False);
    }

    [Test]
    public async Task Session_IsValidUpToItsExpiry_AndRefusedFromThatInstant()
    {
        using var h = await NewValidAsync();

        h.Clock.Set(Expiry.AddTicks(-1));
        Assert.That(await h.ValidateAsync(), Is.True, "one tick before expiry");
        h.Clock.Set(Expiry);
        Assert.That(await h.ValidateAsync(), Is.False, "exactly at expiry");
        h.Clock.Set(Expiry.AddTicks(1));
        Assert.That(await h.ValidateAsync(), Is.False, "after expiry");
    }

    [Test]
    public async Task NoSessionIdClaim_WithAValidStamp_IsAccepted()
    {
        using var h = await NewValidAsync();
        h.Db.AuthSessions.Remove(h.Session);   // no row to find either: the stamp alone carries it
        await h.Db.SaveChangesAsync();
        Assert.That(await h.ValidateAsync(With(h, MaClaims.SessionId, null)), Is.True);
    }

    [Test, Ignore("M.AUTH-T141: the session's owner isn't checked yet")]
    public async Task AnotherUsersSession_IsRefused()
    {
        using var h = await NewValidAsync();
        var other = NewUser("bob");
        var foreign = NewSession(other);
        h.Db.AuthUsers.Add(other);
        h.Db.AuthSessions.Add(foreign);
        await h.Db.SaveChangesAsync();
        Assert.That(await h.ValidateAsync(With(h, MaClaims.SessionId, foreign.Id.ToString())), Is.False);
    }

    [TestCase("")]
    [TestCase("not-a-guid")]
    [Ignore("M.AUTH-T141: a malformed SessionId claim skips the session check")]
    public async Task MalformedSessionId_IsRefused(string sessionId)
    {
        using var h = await NewValidAsync();
        Assert.That(await h.ValidateAsync(With(h, MaClaims.SessionId, sessionId)), Is.False);
    }

    [Test]
    public async Task RevalidationInterval_ComesFromTheSessionOptions()
    {
        using var h = await NewValidAsync(new AuthSessionOptions { RevalidationInterval = TimeSpan.FromSeconds(17) });
        Assert.That(Member("get_RevalidationInterval").Invoke(h.Provider, null), Is.EqualTo(TimeSpan.FromSeconds(17)));
    }

    /// <summary>The valid claims with one replaced, or left out when <paramref name="value"/> is null.</summary>
    private static Dictionary<string, string> With(Harness h, string type, string? value)
    {
        var claims = h.Claims();
        if (value is null) claims.Remove(type);
        else claims[type] = value;
        return claims;
    }
}
