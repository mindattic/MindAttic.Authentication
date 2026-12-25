using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Reflection;
using System.Security.Claims;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Net.Http.Headers;
using MindAttic.Authentication.Entities;
using MindAttic.Authentication.Secrets;
using MindAttic.Authentication.Tests.TestSupport;
using MaSvc = MindAttic.Authentication.Services;   // MindAttic's IAuthenticationService wins over ASP.NET Core's

// Not "...Tests.Web": that would capture the "Web.MindAtticAuthOptions" reference in LampAuthSettingsTests.
namespace MindAttic.Authentication.Tests.WebSeam;

/// <summary>
/// The <c>/_ma-auth</c> endpoints over HTTP: which cookie each outcome issues, where it redirects, and that no
/// POST works without an antiforgery token or sends the browser to another site. The services behind them are stubs.
/// </summary>
[TestFixture]
public sealed class AuthEndpointsTests
{
    // Under /account, which the forced-step middleware lets through.
    private const string TokenPage = "/account/test-antiforgery";
    private static readonly Guid UserId = new("6f0a3c52-6f0e-4b1c-9a55-0d8c1d1f2a01");

    private const string NotExpected = " was called without an answer set up.";

    /// <summary>Stands in for a service: records every call and answers with the test's own function, or throws if there is none.</summary>
    public class Stub<T> : DispatchProxy where T : class
    {
        private Func<object?[], object> _answer = null!;
        public ConcurrentQueue<object?[]> Calls { get; } = new();

        public static (T Service, ConcurrentQueue<object?[]> Calls) Create(Func<object?[], object>? answer = null)
        {
            var service = Create<T, Stub<T>>();
            var stub = (Stub<T>)(object)service;
            stub._answer = answer ?? (_ => throw new InvalidOperationException(typeof(T).Name + NotExpected));
            return (service, stub.Calls);
        }

        protected override object? Invoke(MethodInfo? method, object?[]? args)
        {
            Calls.Enqueue(args ?? []);
            return _answer(args ?? []);
        }
    }

    // ---- requests -------------------------------------------------------------------------------------------

    private static Task<AuthTestHost> StartAsync(Action<IServiceCollection> services, Dictionary<string, string?>? settings = null) =>
        AuthTestHost.StartAsync(services, settings: settings, map: app =>
            app.MapGet(TokenPage, (HttpContext http, IAntiforgery antiforgery) => antiforgery.GetAndStoreTokens(http).RequestToken));

    private static Task<AuthTestHost> StartWithLoginAsync(MaSvc.LoginResult login, MaSvc.LoginResult? mfa = null) =>
        StartAsync(s => s.AddSingleton(Stub<MaSvc.IAuthenticationService>.Create(
            args => Task.FromResult(args[0] is Guid ? mfa ?? MaSvc.LoginResult.Failed : login)).Service));

    private static MaSvc.LoginResult Success() => new(MaSvc.LoginStatus.Success, UserId,
        [new Claim(MaClaims.UserId, UserId.ToString()), new Claim(MaClaims.SecurityStamp, "stamp-1")]);

    /// <summary>What a page rendered for this browser holds: its antiforgery cookie and the matching form field.</summary>
    private static async Task<(string Cookie, string Field)> AntiforgeryAsync(AuthTestHost host, string? cookie)
    {
        using var page = await host.GetAsync(TokenPage, cookie);
        Assert.That(page.StatusCode, Is.EqualTo(HttpStatusCode.OK));
        var issued = Cookies(page).Single(c => c.Name.Value!.Contains("Antiforgery"));
        return ($"{issued.Name}={issued.Value}", await page.Content.ReadAsStringAsync());
    }

    private static async Task<HttpResponseMessage> PostAsync(AuthTestHost host, string path, Dictionary<string, string> form, string? cookie = null)
    {
        var (antiforgeryCookie, field) = await AntiforgeryAsync(host, cookie);
        var request = new HttpRequestMessage(HttpMethod.Post, path)
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>(form) { ["__RequestVerificationToken"] = field }),
        };
        request.Headers.Add("Cookie", cookie is null ? antiforgeryCookie : $"{cookie}; {antiforgeryCookie}");
        return await host.Client.SendAsync(request);
    }

    // ---- responses ------------------------------------------------------------------------------------------

    private static IList<SetCookieHeaderValue> Cookies(HttpResponseMessage response) =>
        response.Headers.TryGetValues("Set-Cookie", out var values) ? SetCookieHeaderValue.ParseList(values.ToList()) : [];

    /// <summary>The Location header exactly as sent, before any URL parser touches it.</summary>
    private static string Location(HttpResponseMessage response)
    {
        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Found));
        return response.Headers.NonValidated["Location"].ToString();
    }

    private static CookieAuthenticationOptions Scheme(AuthTestHost host, string scheme) =>
        host.Services.GetRequiredService<IOptionsMonitor<CookieAuthenticationOptions>>().Get(scheme);

    private static SetCookieHeaderValue? Issued(AuthTestHost host, HttpResponseMessage response, string scheme) =>
        Cookies(response).SingleOrDefault(c => c.Name == Scheme(host, scheme).Cookie.Name);

    private static AuthenticationTicket Open(AuthTestHost host, string scheme, string? cookieValue) =>
        Scheme(host, scheme).TicketDataFormat.Unprotect(cookieValue)
        ?? throw new AssertionException($"not a readable {scheme} cookie");

    /// <summary>Signs in as far as the MFA step and returns that response's pending cookie, ready to send back.</summary>
    private static async Task<string> PendingCookieAsync(AuthTestHost host)
    {
        using var login = await PostAsync(host, "/_ma-auth/login", new() { ["userName"] = "alice", ["password"] = "Made-Up-Passphrase-1" });
        var pending = Issued(host, login, MaSchemes.MfaPending)!;
        return $"{pending.Name}={pending.Value}";
    }

    // ---- antiforgery ----------------------------------------------------------------------------------------

    [Test]
    public async Task EveryStateChangingEndpoint_WithoutAnAntiforgeryToken_Returns400_AndCallsNothing()
    {
        // Optional features are registered too, or their endpoints would answer 404 before the check.
        var auth = Stub<MaSvc.IAuthenticationService>.Create();
        var change = Stub<MaSvc.IPasswordChangeService>.Create();
        var reset = Stub<MaSvc.IPasswordResetService>.Create();
        var invite = Stub<MaSvc.IInvitationService>.Create();
        var external = Stub<MaSvc.IExternalSignInService>.Create();
        await using var host = await StartAsync(s => s.AddSingleton(auth.Service).AddSingleton(change.Service)
            .AddSingleton(reset.Service).AddSingleton(invite.Service).AddSingleton(external.Service));

        // From the routing table, not a list kept here: an endpoint added later without the check fails this test.
        string[] safe = ["GET", "HEAD", "OPTIONS", "TRACE"];
        var targets = new List<(string Method, string Path)>();
        foreach (var endpoint in host.Services.GetRequiredService<EndpointDataSource>().Endpoints.OfType<RouteEndpoint>())
        {
            var path = Regex.Replace("/" + endpoint.RoutePattern.RawText!.TrimStart('/'), @"\{[^}]+\}", "google");
            if (!path.StartsWith("/_ma-auth/")) continue;
            var methods = endpoint.Metadata.GetMetadata<IHttpMethodMetadata>()?.HttpMethods;
            if (methods is null || methods.Count == 0) methods = ["POST"];   // mapped for every method
            targets.AddRange(methods.Except(safe).Select(m => (m, path)));
        }
        Assert.That(targets.Select(t => t.Path), Is.SupersetOf(new[]
        {
            "/_ma-auth/login", "/_ma-auth/mfa-challenge", "/_ma-auth/logout", "/_ma-auth/change-password",
            "/_ma-auth/reset/request", "/_ma-auth/reset/confirm", "/_ma-auth/invite/accept", "/_ma-auth/invite/accept-existing",
            "/_ma-auth/external/google/link", "/_ma-auth/external/google/unlink",
        }), "the routing table must be the real one");

        // A forged form on another site: the browser may send every cookie, but the attacker can't read the field.
        var session = host.SignedInCookie();
        var (antiforgeryCookie, field) = await AntiforgeryAsync(host, session);
        var form = new Dictionary<string, string>
        {
            ["userName"] = "alice", ["userNameOrEmail"] = "alice", ["password"] = "Made-Up-Passphrase-1", ["code"] = "123456",
            ["currentPassword"] = "Made-Up-Passphrase-1", ["newPassword"] = "Made-Up-Passphrase-2", ["token"] = "made-up", ["returnUrl"] = "/",
        };
        async Task<HttpStatusCode> SendAsync(string method, string path)
        {
            var request = new HttpRequestMessage(new HttpMethod(method), path) { Content = new FormUrlEncodedContent(form) };
            request.Headers.Add("Cookie", $"{session}; {antiforgeryCookie}");
            using var response = await host.Client.SendAsync(request);
            return response.StatusCode;
        }

        foreach (var (method, path) in targets)
            Assert.That(await SendAsync(method, path), Is.EqualTo(HttpStatusCode.BadRequest), $"{method} {path}");
        Assert.That(auth.Calls.Concat(change.Calls).Concat(reset.Calls).Concat(invite.Calls).Concat(external.Calls), Is.Empty);

        // The same requests with the field get past the check, so the missing field is what was refused above.
        form["__RequestVerificationToken"] = field;
        foreach (var (method, path) in targets)
        {
            try { Assert.That(await SendAsync(method, path), Is.Not.EqualTo(HttpStatusCode.BadRequest), $"{method} {path} with a token"); }
            catch (InvalidOperationException e) when (e.Message.EndsWith(NotExpected)) { }   // it reached its service: past the check
        }
    }

    // ---- login ----------------------------------------------------------------------------------------------

    [Test]
    public async Task Login_Success_IssuesTheSessionCookie_AndGoesToTheLocalReturnUrl()
    {
        await using var host = await StartWithLoginAsync(Success());

        using var response = await PostAsync(host, "/_ma-auth/login",
            new() { ["userName"] = "alice", ["password"] = "Made-Up-Passphrase-1", ["returnUrl"] = "/page?x=1#top" });

        Assert.That(Location(response), Is.EqualTo("/page?x=1#top"));
        var cookie = Issued(host, response, MaSchemes.Cookie)!;
        var ticket = Open(host, MaSchemes.Cookie, cookie.Value.Value);
        var now = host.Clock.GetUtcNow();
        Assert.Multiple(() =>
        {
            Assert.That(cookie.HttpOnly, Is.True);
            Assert.That(cookie.Secure, Is.True);
            Assert.That(cookie.SameSite, Is.EqualTo(Microsoft.Net.Http.Headers.SameSiteMode.Lax));
            Assert.That(cookie.Expires, Is.Null, "a session cookie: gone when the browser closes");
            Assert.That(ticket.Principal.FindFirst(MaClaims.UserId)?.Value, Is.EqualTo(UserId.ToString()));
            Assert.That(ticket.Principal.FindFirst(MaClaims.SecurityStamp)?.Value, Is.EqualTo("stamp-1"));
            Assert.That(ticket.Properties.Items["la"], Is.EqualTo(now.ToString("O")), "starts the idle timeout");
            Assert.That(ticket.Properties.Items["sc"], Is.EqualTo(now.ToString("O")), "starts the stamp-check interval");
            Assert.That(ticket.Properties.ExpiresUtc, Is.EqualTo(now.AddHours(8)));
            Assert.That(Issued(host, response, MaSchemes.MfaPending), Is.Null);
        });
    }

    // What a browser would take to another site, plus values that aren't a local path at all.
    private static readonly string[] ForeignReturnUrls =
    [
        "", "//evil.example", "///evil.example", "/\\evil.example", "\\/evil.example", "\\\\evil.example",
        "https:evil.example", "https://evil.example/page", "javascript:alert(1)", "evil.example",
        "/\t/evil.example", "/\n/evil.example", "/\r/evil.example", "\t//evil.example", " //evil.example",
        "~//evil.example", "~/\\evil.example",
        "%2f%2fevil.example",                              // still encoded after the form is decoded: no leading slash
        "//evil.example/" + new string('a', 8000),
    ];

    // These stay on this site: a browser resolves each against the site's own origin.
    private static readonly string[] LocalReturnUrls =
    [
        "/page?next=https://evil.example",
        "/%2f%2fevil.example",                             // browsers don't decode a path before resolving it
        "/https://evil.example",
        "/login",
        "/_ma-auth/logout",
        "/" + new string('a', 8000),
    ];

    [Test]
    public async Task ReturnUrl_AfterSignIn_NeverLeavesTheSite()
    {
        await using var host = await StartWithLoginAsync(Success());

        // Together, not one by one: each sign-in waits out the timing floor.
        async Task<string> TargetAsync(string returnUrl)
        {
            using var response = await PostAsync(host, "/_ma-auth/login", new() { ["userName"] = "alice", ["returnUrl"] = returnUrl });
            return Location(response);
        }
        var foreign = await Task.WhenAll(ForeignReturnUrls.Select(TargetAsync));
        var local = await Task.WhenAll(LocalReturnUrls.Select(TargetAsync));

        Assert.That(foreign, Is.All.EqualTo("/"));
        Assert.That(local, Is.EqualTo(LocalReturnUrls));
    }

    [Test]
    public async Task ReturnUrlAtLogout_DoesNotSignTheUserOut()
    {
        await using var host = await StartAsync(_ => { });
        using var followed = await host.GetAsync("/_ma-auth/logout", host.SignedInCookie());   // a redirect is followed with GET
        Assert.That(followed.StatusCode, Is.EqualTo(HttpStatusCode.MethodNotAllowed));
        Assert.That(Issued(host, followed, MaSchemes.Cookie)?.Value.Value, Is.Not.EqualTo(""), "the cookie must not be deleted");
    }

    [TestCase("/page?x=1", "/login?error=1&returnUrl=%2Fpage%3Fx%3D1")]
    [TestCase("//evil.example", "/login?error=1")]
    public async Task Login_Failed_GoesBackToTheForm_WithoutACookie(string returnUrl, string expected)
    {
        await using var host = await StartWithLoginAsync(MaSvc.LoginResult.Failed);
        using var response = await PostAsync(host, "/_ma-auth/login",
            new() { ["userName"] = "alice", ["password"] = "Made-Up-Passphrase-1", ["returnUrl"] = returnUrl });
        Assert.That(Location(response), Is.EqualTo(expected), "neither the name nor the password goes into the URL");
        Assert.That(Cookies(response), Is.Empty);
    }

    [TestCase("/page?x=1", "/mfa?returnUrl=%2Fpage%3Fx%3D1")]
    [TestCase("//evil.example", "/mfa")]
    public async Task Login_MfaRequired_IssuesOnlyThePendingCookie_AndCarriesTheReturnUrl(string returnUrl, string expected)
    {
        await using var host = await StartWithLoginAsync(new(MaSvc.LoginStatus.MfaRequired, UserId));

        using var response = await PostAsync(host, "/_ma-auth/login", new() { ["userName"] = "alice", ["returnUrl"] = returnUrl });

        Assert.That(Location(response), Is.EqualTo(expected));
        Assert.That(Issued(host, response, MaSchemes.Cookie), Is.Null, "the password alone must not start a session");
        var ticket = Open(host, MaSchemes.MfaPending, Issued(host, response, MaSchemes.MfaPending)!.Value.Value);
        var claim = ticket.Principal.Claims.Single();
        Assert.That(claim.Type, Is.EqualTo(MaClaims.UserId));
        Assert.That(claim.Value, Is.EqualTo(UserId.ToString()));
        Assert.That(ticket.Properties.ExpiresUtc, Is.EqualTo(host.Clock.GetUtcNow().AddMinutes(5)));
    }

    // ---- MFA challenge --------------------------------------------------------------------------------------

    [Test]
    public async Task MfaChallenge_WithoutALivePendingCookie_GoesToLogin_AndChecksNoCode()
    {
        var auth = Stub<MaSvc.IAuthenticationService>.Create(args => Task.FromResult(args[0] is Guid
            ? Success() : new MaSvc.LoginResult(MaSvc.LoginStatus.MfaRequired, UserId)));
        await using var host = await StartAsync(s => s.AddSingleton(auth.Service));
        var form = new Dictionary<string, string> { ["code"] = "123456", ["returnUrl"] = "/page" };
        var pending = await PendingCookieAsync(host);

        using var without = await PostAsync(host, "/_ma-auth/mfa-challenge", form);
        host.Clock.Advance(TimeSpan.FromMinutes(5) + TimeSpan.FromSeconds(1));
        using var expired = await PostAsync(host, "/_ma-auth/mfa-challenge", form, pending);

        Assert.That(Location(without), Is.EqualTo("/login?error=1"));
        Assert.That(Location(expired), Is.EqualTo("/login?error=1"), "the password step is good for five minutes");
        Assert.That(Issued(host, without, MaSchemes.Cookie), Is.Null);
        Assert.That(Issued(host, expired, MaSchemes.Cookie), Is.Null);
        Assert.That(auth.Calls.Count(c => c[0] is Guid), Is.Zero);
    }

    [TestCase("/page", "/page")]
    [TestCase("//evil.example", "/")]
    public async Task MfaChallenge_Success_SwapsThePendingCookieForASession(string returnUrl, string expected)
    {
        var auth = Stub<MaSvc.IAuthenticationService>.Create(args => Task.FromResult(args[0] is Guid
            ? Success() : new MaSvc.LoginResult(MaSvc.LoginStatus.MfaRequired, UserId)));
        await using var host = await StartAsync(s => s.AddSingleton(auth.Service));
        var pending = await PendingCookieAsync(host);

        using var response = await PostAsync(host, "/_ma-auth/mfa-challenge", new() { ["code"] = "123456", ["returnUrl"] = returnUrl }, pending);

        Assert.That(Location(response), Is.EqualTo(expected));
        var checkedCode = auth.Calls.Single(c => c[0] is Guid);
        Assert.That(checkedCode.Take(3), Is.EqualTo(new object[] { UserId, "123456", false }), "the user comes from the pending cookie");
        var ticket = Open(host, MaSchemes.Cookie, Issued(host, response, MaSchemes.Cookie)!.Value.Value);
        Assert.That(ticket.Principal.FindFirst(MaClaims.UserId)?.Value, Is.EqualTo(UserId.ToString()));
        var dropped = Issued(host, response, MaSchemes.MfaPending)!;
        Assert.That(dropped.Value.Value, Is.Empty);
        Assert.That(dropped.Expires, Is.LessThan(host.Clock.GetUtcNow()));
    }

    [Test]
    public async Task MfaChallenge_WrongCode_GoesBackToTheChallenge_WithoutASession()
    {
        await using var host = await StartWithLoginAsync(new(MaSvc.LoginStatus.MfaRequired, UserId), mfa: MaSvc.LoginResult.Failed);
        var pending = await PendingCookieAsync(host);

        using var response = await PostAsync(host, "/_ma-auth/mfa-challenge", new() { ["code"] = "000000", ["returnUrl"] = "/page" }, pending);

        Assert.That(Location(response), Is.EqualTo("/mfa?error=1&returnUrl=%2Fpage"));
        Assert.That(Issued(host, response, MaSchemes.Cookie), Is.Null);
    }

    // ---- change password ------------------------------------------------------------------------------------

    [Test]
    public async Task ChangePassword_Success_ReissuesThisSessionWithTheNewStamp()
    {
        var change = Stub<MaSvc.IPasswordChangeService>.Create(_ => Task.FromResult(new MaSvc.PasswordChangeResult(true, null)));
        await using var host = await StartAsync(s => s.AddSingleton(change.Service));
        var session = host.SignedInCookie(new Claim(MaClaims.MustChangePassword, "1"), new Claim(MaClaims.Amr, "mfa"));
        var uid = Guid.Parse(Open(host, MaSchemes.Cookie, session[(session.IndexOf('=') + 1)..]).Principal.FindFirst(MaClaims.UserId)!.Value);
        await SeedAsync(host, new AuthUser { Id = uid, UserName = "alice", NormalizedUserName = "ALICE", PasswordHash = "unused", SecurityStamp = "rotated-stamp" });

        using var response = await PostAsync(host, "/_ma-auth/change-password",
            new() { ["currentPassword"] = "Made-Up-Passphrase-1", ["newPassword"] = "Made-Up-Passphrase-2" }, session);

        Assert.That(Location(response), Is.EqualTo("/account?changed=1"));
        Assert.That(change.Calls.Single().Take(3), Is.EqualTo(new object[] { uid, "Made-Up-Passphrase-1", "Made-Up-Passphrase-2" }));
        var principal = Open(host, MaSchemes.Cookie, Issued(host, response, MaSchemes.Cookie)!.Value.Value).Principal;
        Assert.That(principal.FindAll(MaClaims.SecurityStamp).Select(c => c.Value), Is.EqualTo(new[] { "rotated-stamp" }));
        Assert.That(principal.HasClaim(c => c.Type == MaClaims.MustChangePassword), Is.False);
        Assert.That(principal.HasClaim(MaClaims.Amr, "mfa"), Is.True, "the rest of the session is kept");
    }

    [Test]
    public async Task ChangePassword_Failure_GoesToTheErrorPage()
    {
        var change = Stub<MaSvc.IPasswordChangeService>.Create(_ => Task.FromResult(new MaSvc.PasswordChangeResult(false, "Made-up reason.")));
        await using var host = await StartAsync(s => s.AddSingleton(change.Service));
        using var response = await PostAsync(host, "/_ma-auth/change-password",
            new() { ["currentPassword"] = "Made-Up-Passphrase-1", ["newPassword"] = "Made-Up-Passphrase-2" }, host.SignedInCookie());
        Assert.That(Location(response), Is.EqualTo("/account/change-password?error=1"));
    }

    // ---- reset ----------------------------------------------------------------------------------------------

    [Test]
    public async Task ResetRequest_AnswersTheSame_ForAKnownAndAnUnknownAccount()
    {
        // The real service, so the two requests really do different work behind the same answer.
        var email = new FakeEmailSender();
        await using var host = await StartAsync(
            s => s.AddSingleton<IAuthSecrets>(new FakeAuthSecrets()).AddSingleton<MaSvc.IAuthEmailSender>(email),
            new() { ["MindAttic:Auth:Reset:PublicBaseUrl"] = "https://app.example.com" });
        await SeedAsync(host, new AuthUser
        {
            UserName = "alice", NormalizedUserName = "ALICE", Email = "alice@example.com", NormalizedEmail = "ALICE@EXAMPLE.COM", PasswordHash = "unused",
        });

        using var known = await PostAsync(host, "/_ma-auth/reset/request", new() { ["userNameOrEmail"] = "alice" });
        Assert.That(email.Resets, Has.Count.EqualTo(1), "the known account gets its link");
        var start = Stopwatch.GetTimestamp();
        using var unknown = await PostAsync(host, "/_ma-auth/reset/request", new() { ["userNameOrEmail"] = "nobody" });
        var elapsed = Stopwatch.GetElapsedTime(start);
        Assert.That(email.Resets, Has.Count.EqualTo(1), "the unknown one gets none");

        Assert.That(Location(known), Is.EqualTo("/login?reset=sent"));
        Assert.That(Location(unknown), Is.EqualTo(Location(known)));
        Assert.That(unknown.Headers.Select(h => h.Key), Is.EquivalentTo(known.Headers.Select(h => h.Key)));
        Assert.That(await unknown.Content.ReadAsStringAsync(), Is.EqualTo(await known.Content.ReadAsStringAsync()));
        Assert.That(elapsed, Is.GreaterThan(TimeSpan.FromMilliseconds(700)), "the quick answer waits for the timing floor (750 ms)");
    }

    [Test]
    public async Task ResetConfirm_Failure_GoesBackToTheResetPage_WithTheTokenEscaped()
    {
        var reset = Stub<MaSvc.IPasswordResetService>.Create(_ => Task.FromResult(new MaSvc.ResetConfirmResult(false, "Made-up reason.")));
        await using var host = await StartAsync(s => s.AddSingleton(reset.Service),
            new() { ["MindAttic:Auth:Reset:ResetPath"] = "/account/new-password" });
        const string token = "a+b/c=d&error=0#x y\r\nSet-Cookie: z=1";

        using var response = await PostAsync(host, "/_ma-auth/reset/confirm", new() { ["token"] = token, ["newPassword"] = "Made-Up-Passphrase-2" });

        Assert.That(Location(response), Is.EqualTo(
            "/account/new-password?error=1&token=a%2Bb%2Fc%3Dd%26error%3D0%23x%20y%0D%0ASet-Cookie%3A%20z%3D1"));
        Assert.That(reset.Calls.Single().Take(2), Is.EqualTo(new object[] { token, "Made-Up-Passphrase-2" }));
        Assert.That(Cookies(response), Is.Empty);
    }

    [Test]
    public async Task ResetConfirm_Success_GoesToLogin_WithoutSigningIn()
    {
        var reset = Stub<MaSvc.IPasswordResetService>.Create(_ => Task.FromResult(new MaSvc.ResetConfirmResult(true, null)));
        await using var host = await StartAsync(s => s.AddSingleton(reset.Service));
        using var response = await PostAsync(host, "/_ma-auth/reset/confirm", new() { ["token"] = "made-up-token", ["newPassword"] = "Made-Up-Passphrase-2" });
        Assert.That(Location(response), Is.EqualTo("/login?reset=ok"));
        Assert.That(Cookies(response), Is.Empty, "a reset never signs in: the next login still asks for MFA");
    }

    // ---- external unlink ------------------------------------------------------------------------------------

    [TestCase("/account", "/account?unlinked=google")]
    [TestCase("//evil.example", "/?unlinked=google")]
    public async Task ExternalUnlink_ReturnsOnlyToThisSite(string returnUrl, string expected)
    {
        var external = Stub<MaSvc.IExternalSignInService>.Create(_ => Task.FromResult(true));
        await using var host = await StartAsync(s => s.AddSingleton(external.Service));
        using var response = await PostAsync(host, "/_ma-auth/external/google/unlink", new() { ["returnUrl"] = returnUrl }, host.SignedInCookie());
        Assert.That(Location(response), Is.EqualTo(expected));
    }

    // ---- logs -----------------------------------------------------------------------------------------------

    [Test]
    public async Task PasswordsAndCodes_AreNeverLogged()
    {
        var log = new CapturingLoggerProvider();
        var auth = Stub<MaSvc.IAuthenticationService>.Create(args => Task.FromResult(args[0] is Guid
            ? MaSvc.LoginResult.Failed : new MaSvc.LoginResult(MaSvc.LoginStatus.MfaRequired, UserId)));
        var change = Stub<MaSvc.IPasswordChangeService>.Create(_ => Task.FromResult(new MaSvc.PasswordChangeResult(false, "Made-up reason.")));
        var reset = Stub<MaSvc.IPasswordResetService>.Create(_ => Task.FromResult(new MaSvc.ResetConfirmResult(false, "Made-up reason.")));
        await using var host = await StartAsync(s => LogEverything(s, log)
            .AddSingleton(auth.Service).AddSingleton(change.Service).AddSingleton(reset.Service));

        var pending = await PendingCookieAsync(host);   // posts Made-Up-Passphrase-1
        (await PostAsync(host, "/_ma-auth/mfa-challenge", new() { ["code"] = "Made-Up-Code-3" }, pending)).Dispose();
        (await PostAsync(host, "/_ma-auth/change-password",
            new() { ["currentPassword"] = "Made-Up-Passphrase-1", ["newPassword"] = "Made-Up-Passphrase-2" }, host.SignedInCookie())).Dispose();
        (await PostAsync(host, "/_ma-auth/reset/confirm", new() { ["token"] = "t", ["newPassword"] = "Made-Up-Passphrase-2" })).Dispose();

        Assert.That(auth.Calls.Count + change.Calls.Count + reset.Calls.Count, Is.EqualTo(4), "every form was really handled");
        Assert.That(log.AllText, Does.Contain("/_ma-auth/reset/confirm"), "the log must be capturing the requests");
        Assert.That(log.AllText, Does.Not.Contain("Made-Up-"));
    }

    [Test, Ignore("M.AUTH-T143: the redirect after a failure logs its URL, token included")]
    public async Task RejectedTokens_AreNotLogged()
    {
        var log = new CapturingLoggerProvider();
        var reset = Stub<MaSvc.IPasswordResetService>.Create(_ => Task.FromResult(new MaSvc.ResetConfirmResult(false, "Made-up reason.")));
        var invite = Stub<MaSvc.IInvitationService>.Create(_ => Task.FromResult(new MaSvc.AcceptInviteResult(false, "Made-up reason.")));
        await using var host = await StartAsync(s => LogEverything(s, log).AddSingleton(reset.Service).AddSingleton(invite.Service));

        (await PostAsync(host, "/_ma-auth/reset/confirm", new() { ["token"] = "made-up-reset-token" })).Dispose();
        (await PostAsync(host, "/_ma-auth/invite/accept", new() { ["token"] = "made-up-invite-token" })).Dispose();

        Assert.That(log.AllText, Does.Contain("/_ma-auth/invite/accept"), "the log must be capturing the requests");
        Assert.That(log.AllText, Does.Not.Contain("made-up-reset-token").And.Not.Contain("made-up-invite-token"));
    }

    private static IServiceCollection LogEverything(IServiceCollection services, CapturingLoggerProvider log) =>
        services.AddLogging(b => b.SetMinimumLevel(LogLevel.Trace).AddProvider(log));

    private static async Task SeedAsync(AuthTestHost host, AuthUser user)
    {
        using var scope = host.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TestAuthDbContext>();
        db.AuthUsers.Add(user);
        await db.SaveChangesAsync();
    }
}
