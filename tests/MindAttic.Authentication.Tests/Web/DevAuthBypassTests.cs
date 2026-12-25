// The bypass only exists where MA_DEV_AUTH is defined: the library defines it in Debug (see its csproj), so a
// Release build of these tests has nothing to compile against.
#if DEBUG || MA_DEV_AUTH
using System.Net;
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using MindAttic.Authentication.Options;
using MindAttic.Authentication.Tests.TestSupport;
using MindAttic.Authentication.Web;
using AspNetAuth = Microsoft.AspNetCore.Authentication.IAuthenticationService;
using MaSvc = MindAttic.Authentication.Services;

namespace MindAttic.Authentication.Tests.WebSeam;

/// <summary>Reading the app's <c>.env</c>. Every file here is made up and lives in a temp folder.</summary>
[TestFixture]
public sealed class DevAuthBypassDotEnvTests
{
    private DirectoryInfo _root = null!;

    [SetUp]
    public void SetUp() => _root = Directory.CreateTempSubdirectory("ma-devauth-");

    [TearDown]
    public void TearDown() => _root.Delete(recursive: true);

    private DevAuthBypassOptions Read(params string[] lines)
    {
        File.WriteAllLines(Path.Combine(_root.FullName, ".env"), lines);
        return Resolve();
    }

    private DevAuthBypassOptions Resolve()
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            [HostDefaults.ContentRootKey] = _root.FullName,
        }).Build();
        using var provider = new ServiceCollection().AddDevAuthBypass(config).BuildServiceProvider();
        return provider.GetRequiredService<IOptions<DevAuthBypassOptions>>().Value;
    }

    [Test]
    public void ReadsTheThreeKeysFromTheContentRoot()
    {
        var o = Read("MA_DEV_AUTH_ENABLED=true", "MA_DEV_AUTH_USERNAME=made-up-user", "MA_DEV_AUTH_PASSWORD=made-up-password");

        Assert.That(o.Enabled, Is.True);
        Assert.That(o.UserName, Is.EqualTo("made-up-user"));
        Assert.That(o.Password, Is.EqualTo("made-up-password"));
    }

    [Test]
    public void SkipsCommentsBlankLinesAndLinesWithoutAKeyAndValue()
    {
        var o = Read(
            "# MA_DEV_AUTH_ENABLED=true",
            "   # MA_DEV_AUTH_PASSWORD=commented-out",
            "",
            "   ",
            "MA_DEV_AUTH_ENABLED",
            "=true",
            "MA_DEV_AUTH_USERNAME");

        Assert.That(o.Enabled, Is.False);
        Assert.That(o.UserName, Is.EqualTo("admin"));
        Assert.That(o.Password, Is.Empty);
    }

    [TestCase("\"made up password\"", "made up password")]
    [TestCase("'made up password'", "made up password")]
    [TestCase("  made-up-password  ", "made-up-password")]
    [TestCase("made=up=password", "made=up=password")]
    [TestCase("made#up", "made#up")]
    public void ReadsValuesWithSurroundingQuotesAndSpacesRemoved(string written, string expected)
    {
        var o = Read($"  MA_DEV_AUTH_PASSWORD = {written}");

        Assert.That(o.Password, Is.EqualTo(expected));
    }

    [Test]
    public void KeysAreCaseInsensitive()
    {
        var o = Read("ma_dev_auth_enabled=true", "Ma_Dev_Auth_UserName=made-up-user", "ma_DEV_auth_PASSWORD=made-up-password");

        Assert.That(o.Enabled, Is.True);
        Assert.That(o.UserName, Is.EqualTo("made-up-user"));
        Assert.That(o.Password, Is.EqualTo("made-up-password"));
    }

    [TestCase("true", true)]
    [TestCase("TRUE", true)]
    [TestCase("1", true)]
    [TestCase("yes", true)]
    [TestCase("Yes", true)]
    [TestCase("\"true\"", true)]
    [TestCase("false", false)]
    [TestCase("0", false)]
    [TestCase("no", false)]
    [TestCase("on", false)]
    [TestCase("enabled", false)]
    [TestCase("true # comment", false)]
    [TestCase("", false)]
    public void OnlyTrueOneOrYesEnables(string written, bool enabled)
    {
        var o = Read($"MA_DEV_AUTH_ENABLED={written}");

        Assert.That(o.Enabled, Is.EqualTo(enabled));
    }

    [TestCase("MA_DEV_AUTH_ENABLED=true")]
    [TestCase("MA_DEV_AUTH_USERNAME=")]
    [TestCase("MA_DEV_AUTH_USERNAME=\"\"")]
    public void UserNameDefaultsToAdmin(string line)
    {
        Assert.That(Read(line).UserName, Is.EqualTo("admin"));
    }

    [Test]
    public void MissingFileMeansDisabled()
    {
        // The reader falls back to these two folders; a .env in either would be read instead of "nothing".
        Assert.That(File.Exists(Path.Combine(Directory.GetCurrentDirectory(), ".env")), Is.False);
        Assert.That(File.Exists(Path.Combine(AppContext.BaseDirectory, ".env")), Is.False);

        var o = Resolve();

        Assert.That(o.Enabled, Is.False);
        Assert.That(o.UserName, Is.EqualTo("admin"));
        Assert.That(o.Password, Is.Empty);
    }
}

/// <summary>
/// The middleware on a plain <see cref="HttpContext"/>. The login service and the cookie sign-in are recording
/// fakes. Every refusal test is a request that would sign in except for the one thing under test.
/// </summary>
[TestFixture]
public sealed class DevAuthBypassMiddlewareTests
{
    private static readonly DateTimeOffset Now = new(2026, 6, 6, 12, 0, 0, TimeSpan.Zero);
    private static readonly TimeSpan Absolute = TimeSpan.FromHours(3);

    private FakeLogin _login = null!;
    private RecordingSignIn _signIn = null!;
    private DevAuthBypassOptions _options = null!;
    private List<IMaClaimsAugmentor> _augmentors = null!;

    [SetUp]
    public void SetUp()
    {
        _login = new FakeLogin();
        _signIn = new RecordingSignIn();
        _options = new DevAuthBypassOptions { Enabled = true, UserName = "made-up-user", Password = "made-up-password" };
        _augmentors = [];
    }

    private sealed record Outcome(HttpContext Context, ClaimsPrincipal Before, bool NextCalled);

    private async Task<Outcome> RunAsync(string environment = "Development", string? remoteIp = "127.0.0.1",
        string method = "GET", string path = "/", ClaimsPrincipal? user = null, Action<HttpRequest>? request = null)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<IHostEnvironment>(new FakeHostEnvironment { EnvironmentName = environment });
        services.AddSingleton<TimeProvider>(FixedClock.At(Now));
        services.AddSingleton(Build.Opt(_options));
        services.AddSingleton(Build.Opt(new AuthSessionOptions { AbsoluteTimeout = Absolute }));
        services.AddSingleton<MaSvc.IAuthenticationService>(_login);
        services.AddSingleton<AspNetAuth>(_signIn);
        foreach (var augmentor in _augmentors) services.AddSingleton(augmentor);
        await using var provider = services.BuildServiceProvider();

        var nextCalled = false;
        var app = new ApplicationBuilder(provider);
        app.UseDevAuthBypass();
        app.Run(_ => { nextCalled = true; return Task.CompletedTask; });

        var ctx = new DefaultHttpContext { RequestServices = provider };
        ctx.Connection.RemoteIpAddress = remoteIp is null ? null : IPAddress.Parse(remoteIp);
        ctx.Request.Method = method;
        ctx.Request.Path = path;
        if (user is not null) ctx.User = user;
        request?.Invoke(ctx.Request);
        var before = ctx.User;

        await app.Build()(ctx);
        return new Outcome(ctx, before, nextCalled);
    }

    private void AssertUntouched(Outcome outcome)
    {
        Assert.That(_login.Calls, Is.Empty, "the stored credentials must not be replayed");
        Assert.That(_signIn.SignIns, Is.Empty, "nothing may be signed in");
        Assert.That(outcome.Context.User, Is.SameAs(outcome.Before));
        Assert.That(outcome.NextCalled, Is.True, "the request still goes on down the pipeline");
    }

    private void AssertSignedIn(Outcome outcome)
    {
        Assert.That(_signIn.SignIns, Has.Count.EqualTo(1));
        Assert.That(outcome.Context.User.Identity?.IsAuthenticated, Is.True);
        Assert.That(outcome.NextCalled, Is.True);
    }

    // ── gates ────────────────────────────────────────────────────────────────────────────────

    [TestCase("Production")]
    [TestCase("Staging")]
    [TestCase("Testing")]
    [TestCase("")]
    public async Task OutsideDevelopment_DoesNothing(string environment)
    {
        AssertUntouched(await RunAsync(environment: environment));
    }

    [Test]
    public async Task Disabled_DoesNothing()
    {
        _options.Enabled = false;

        AssertUntouched(await RunAsync());
    }

    [TestCase(null, Description = "no remote address")]
    [TestCase("192.168.1.10")]
    [TestCase("10.0.0.1")]
    [TestCase("203.0.113.7")]
    [TestCase("0.0.0.0")]
    [TestCase("2001:db8::1")]
    [TestCase("::")]
    [TestCase("::ffff:192.168.1.10")]
    public async Task NonLoopbackAddress_DoesNothing(string? remoteIp)
    {
        AssertUntouched(await RunAsync(remoteIp: remoteIp));
    }

    [TestCase("X-Forwarded-For", "127.0.0.1")]
    [TestCase("X-Real-IP", "127.0.0.1")]
    [TestCase("Forwarded", "for=127.0.0.1")]
    public async Task ForwardedHeaderClaimingLoopback_DoesNothing(string header, string value)
    {
        AssertUntouched(await RunAsync(remoteIp: "203.0.113.7", request: r => r.Headers[header] = value));
    }

    [TestCase("127.0.0.1")]
    [TestCase("127.0.0.2")]
    [TestCase("::1")]
    [TestCase("::ffff:127.0.0.1", Description = "IPv4 loopback as a dual-stack socket reports it")]
    public async Task LoopbackAddress_SignsIn(string remoteIp)
    {
        AssertSignedIn(await RunAsync(remoteIp: remoteIp));
    }

    [TestCase("POST")]
    [TestCase("PUT")]
    [TestCase("PATCH")]
    [TestCase("DELETE")]
    [TestCase("HEAD")]
    [TestCase("OPTIONS")]
    public async Task NonGetRequest_DoesNothing(string method)
    {
        AssertUntouched(await RunAsync(method: method));
    }

    [Test]
    public async Task AlreadyAuthenticatedUser_IsKept()
    {
        var user = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.Name, "someone-else")], MaSchemes.Cookie));

        AssertUntouched(await RunAsync(user: user));
    }

    [TestCase("/login")]
    [TestCase("/LOGIN")]
    [TestCase("/login/")]
    [TestCase("/_ma-auth/logout")]
    [TestCase("/_MA-Auth/logout")]
    [TestCase("/mfa")]
    [TestCase("/account/change-password")]
    [TestCase("/_framework/resource")]
    [TestCase("/_Framework/resource")]
    [TestCase("/_blazor")]
    [TestCase("/_content/lib/resource")]
    [TestCase("/favicon.ico")]
    [TestCase("/css/site.css")]
    [TestCase("/SITE.CSS")]
    public async Task ExcludedPath_DoesNothing(string path)
    {
        AssertUntouched(await RunAsync(path: path));
    }

    [TestCase("/")]
    [TestCase("/admin/users")]
    [TestCase("/loginhistory", Description = "exclusions match whole segments")]
    public async Task OrdinaryPath_SignsIn(string path)
    {
        AssertSignedIn(await RunAsync(path: path));
    }

    // ── successful login ─────────────────────────────────────────────────────────────────────

    [Test]
    public async Task ReplaysTheStoredCredentialsThroughTheLoginService()
    {
        await RunAsync(remoteIp: "::1");

        Assert.That(_login.Calls, Is.EqualTo(new[] { ("made-up-user", "made-up-password", "127.0.0.1", "dev-auth-bypass") }));
    }

    [Test]
    public async Task SignsInTheCookieSchemeAndAuthenticatesThisRequest()
    {
        var outcome = await RunAsync();

        var (scheme, principal, _) = _signIn.SignIns.Single();
        Assert.That(scheme, Is.EqualTo(MaSchemes.Cookie));
        Assert.That(outcome.Context.User, Is.SameAs(principal));
        Assert.That(principal.Identity?.AuthenticationType, Is.EqualTo(MaSchemes.Cookie));
        Assert.That(principal.Identity?.Name, Is.EqualTo("made-up-user"));
    }

    [Test]
    public async Task StripsTheForcedStepClaims_AndAddsMfa()
    {
        _login.Claims.Add(new Claim(MaClaims.MustChangePassword, "1"));
        _login.Claims.Add(new Claim(MaClaims.MustEnrollMfa, "1"));
        _login.Claims.Add(new Claim(MaClaims.Amr, "pwd"));

        var outcome = await RunAsync();

        var user = outcome.Context.User;
        Assert.That(user.HasClaim(c => c.Type == MaClaims.MustChangePassword), Is.False);
        Assert.That(user.HasClaim(c => c.Type == MaClaims.MustEnrollMfa), Is.False);
        Assert.That(user.FindAll(MaClaims.Amr).Select(c => c.Value), Is.EquivalentTo(new[] { "pwd", "mfa" }));
    }

    [Test]
    public async Task DoesNotAddMfaASecondTime()
    {
        _login.Claims.Add(new Claim(MaClaims.Amr, "mfa"));

        var outcome = await RunAsync();

        Assert.That(outcome.Context.User.FindAll(MaClaims.Amr).Select(c => c.Value), Is.EqualTo(new[] { "mfa" }));
    }

    [Test]
    public async Task AppliesEveryAugmentorBeforeSigningIn()
    {
        _augmentors.Add(new AddClaim("made-up-first"));
        _augmentors.Add(new AddClaim("made-up-second"));

        await RunAsync();

        var (_, principal, _) = _signIn.SignIns.Single();
        Assert.That(_signIn.ClaimTypesAtSignIn, Does.Contain("made-up-first").And.Contain("made-up-second"));
        Assert.That(principal.HasClaim("made-up-first", "1") && principal.HasClaim("made-up-second", "1"), Is.True);
    }

    [Test]
    public async Task SetsTheActivityAndStampCheckTimes_OnASessionOnlyCookie()
    {
        await RunAsync();

        var props = _signIn.SignIns.Single().Properties!;
        Assert.That(props.Items["la"], Is.EqualTo(Now.ToString("O")));
        Assert.That(props.Items["sc"], Is.EqualTo(Now.ToString("O")));
        Assert.That(props.IsPersistent, Is.False);
        Assert.That(props.ExpiresUtc, Is.EqualTo(Now + Absolute));
    }

    // ── failed login ─────────────────────────────────────────────────────────────────────────

    private static IEnumerable<MaSvc.LoginStatus> UnsuccessfulStatuses() =>
        Enum.GetValues<MaSvc.LoginStatus>().Where(s => s != MaSvc.LoginStatus.Success);

    /// <summary>The result carries claims, so only its status keeps it from being signed in.</summary>
    [TestCaseSource(nameof(UnsuccessfulStatuses))]
    public async Task FailedLogin_LeavesTheRequestAnonymous(MaSvc.LoginStatus status)
    {
        _login.Status = status;

        AssertAnonymousAfterOneAttempt(await RunAsync());
    }

    [Test]
    public async Task SuccessWithoutClaims_LeavesTheRequestAnonymous()
    {
        _login.WithoutClaims = true;

        AssertAnonymousAfterOneAttempt(await RunAsync());
    }

    private void AssertAnonymousAfterOneAttempt(Outcome outcome)
    {
        Assert.That(_login.Calls, Has.Count.EqualTo(1));
        Assert.That(_signIn.SignIns, Is.Empty);
        Assert.That(outcome.Context.User.Identity?.IsAuthenticated, Is.Not.True);
        Assert.That(outcome.NextCalled, Is.True);
    }

    // ── fakes ────────────────────────────────────────────────────────────────────────────────

    private sealed class FakeLogin : MaSvc.IAuthenticationService
    {
        public MaSvc.LoginStatus Status { get; set; } = MaSvc.LoginStatus.Success;
        public bool WithoutClaims { get; set; }
        public List<Claim> Claims { get; } = [new(ClaimTypes.Name, "made-up-user")];
        public List<(string UserName, string Password, string SourceIp, string UserAgent)> Calls { get; } = [];

        public Task<MaSvc.LoginResult> LoginAsync(string userName, string password, string sourceIp, string userAgent,
            CancellationToken ct = default)
        {
            Calls.Add((userName, password, sourceIp, userAgent));
            return Task.FromResult(new MaSvc.LoginResult(Status, Guid.NewGuid(), WithoutClaims ? null : Claims));
        }

        public Task<MaSvc.LoginResult> ConfirmMfaAsync(Guid userId, string code, bool isRecoveryCode, string sourceIp,
            string userAgent, CancellationToken ct = default) => throw new NotSupportedException();
    }

    private sealed class RecordingSignIn : AspNetAuth
    {
        public List<(string? Scheme, ClaimsPrincipal Principal, AuthenticationProperties? Properties)> SignIns { get; } = [];
        public List<string> ClaimTypesAtSignIn { get; } = [];

        public Task SignInAsync(HttpContext context, string? scheme, ClaimsPrincipal principal, AuthenticationProperties? properties)
        {
            SignIns.Add((scheme, principal, properties));
            ClaimTypesAtSignIn.AddRange(principal.Claims.Select(c => c.Type));
            return Task.CompletedTask;
        }

        public Task<AuthenticateResult> AuthenticateAsync(HttpContext context, string? scheme) => throw new NotSupportedException();
        public Task ChallengeAsync(HttpContext context, string? scheme, AuthenticationProperties? properties) => throw new NotSupportedException();
        public Task ForbidAsync(HttpContext context, string? scheme, AuthenticationProperties? properties) => throw new NotSupportedException();
        public Task SignOutAsync(HttpContext context, string? scheme, AuthenticationProperties? properties) => throw new NotSupportedException();
    }

    private sealed class AddClaim(string type) : IMaClaimsAugmentor
    {
        public ValueTask AugmentAsync(ClaimsIdentity identity, IServiceProvider services, CancellationToken ct)
        {
            identity.AddClaim(new Claim(type, "1"));
            return ValueTask.CompletedTask;
        }
    }

    private sealed class FakeHostEnvironment : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = "Development";
        public string ApplicationName { get; set; } = "DevAuthBypassTests";
        public string ContentRootPath { get; set; } = "";
        public Microsoft.Extensions.FileProviders.IFileProvider ContentRootFileProvider { get; set; } = null!;
    }
}
#endif
