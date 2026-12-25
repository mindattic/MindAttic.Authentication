using System.Net;
using System.Security.Claims;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using MindAttic.Authentication.Tests.TestSupport;
using MindAttic.Authentication.Web;

// Not "...Tests.Web": that would hide MindAttic.Authentication.Web from the tests that write it as "Web.".
namespace MindAttic.Authentication.Tests.WebSeam;

/// <summary>
/// <c>UseMindAtticAuthentication</c> over HTTP: an account that owes an MFA enrollment or a password change is
/// sent there from every host page, but never from the pages it needs to get there (that would lock it out);
/// and the strict CSP covers the auth pages only, so a host's own pages keep theirs.
/// </summary>
[TestFixture]
public sealed class ForcedStepMiddlewareTests
{
    private const string MfaSetup = "/account/mfa/setup";
    private const string ChangePassword = "/account/change-password";
    private const string Csp = "Content-Security-Policy";
    private const string NoNonce = "no nonce";

    private static readonly Claim MustEnroll = new(MaClaims.MustEnrollMfa, "1");
    private static readonly Claim MustChange = new(MaClaims.MustChangePassword, "1");
    private static readonly Claim OrgMfa = new(MaClaims.OrgMfaRequired, "1");
    private static readonly Claim Admin = new(ClaimTypes.Role, MaRoles.Admin);
    private static readonly Claim AmrPwd = new(MaClaims.Amr, "pwd");
    private static readonly Claim AmrMfa = new(MaClaims.Amr, "mfa");

    /// <summary>A host with one page at <paramref name="route"/> that answers with the nonce it was given.</summary>
    private static Task<AuthTestHost> HostAsync(string route, bool requireForAdmin = true, string? hostCsp = null) =>
        AuthTestHost.StartAsync(
            before: app => app.Use(async (ctx, next) =>
            {
                if (hostCsp is not null) ctx.Response.Headers[Csp] = hostCsp;
                await next();
            }),
            map: app => app.MapGet(route, (HttpContext ctx) => ctx.Items["ma-csp-nonce"] as string ?? NoNonce),
            settings: new() { ["MindAttic:Auth:Mfa:RequireForAdmin"] = requireForAdmin.ToString() });

    private static async Task<HttpResponseMessage> GetSignedInAsync(string route, string url, bool requireForAdmin, params Claim[] claims)
    {
        await using var host = await HostAsync(route, requireForAdmin);
        return await host.GetAsync(url, host.SignedInCookie(claims));
    }

    private static void AssertRedirected(HttpResponseMessage response, string to)
    {
        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Redirect));
        Assert.That(response.Headers.Location?.OriginalString, Is.EqualTo(to));
    }

    private static void AssertReached(HttpResponseMessage response) =>
        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK), $"must reach the page, not {response.Headers.Location}");

    // ── forced step: who ─────────────────────────────────────────────────────────────────────

    [Test]
    public async Task MustEnrollMfa_IsSentToMfaSetup_OnlyWhileMfaIsRequired()
    {
        AssertRedirected(await GetSignedInAsync("/home", "/home", requireForAdmin: true, MustEnroll, AmrPwd), MfaSetup);
        AssertReached(await GetSignedInAsync("/home", "/home", requireForAdmin: false, MustEnroll, AmrPwd));
    }

    [Test]
    public async Task AdminSignedInWithoutMfa_IsSentToMfaSetup_OnlyWhileMfaIsRequired()
    {
        AssertRedirected(await GetSignedInAsync("/home", "/home", requireForAdmin: true, Admin, AmrPwd), MfaSetup);
        AssertReached(await GetSignedInAsync("/home", "/home", requireForAdmin: false, Admin, AmrPwd));
    }

    [Test]
    public async Task AdminSignedInWithMfa_ReachesTheHost() =>
        AssertReached(await GetSignedInAsync("/home", "/home", requireForAdmin: true, Admin, AmrPwd, AmrMfa));

    [TestCase(true)]
    [TestCase(false)]
    public async Task MembershipThatRequiresMfa_IsSentToMfaSetup_WhateverTheAdminOption(bool requireForAdmin)
    {
        AssertRedirected(await GetSignedInAsync("/home", "/home", requireForAdmin, OrgMfa, AmrPwd), MfaSetup);
        AssertReached(await GetSignedInAsync("/home", "/home", requireForAdmin, OrgMfa, AmrPwd, AmrMfa));
    }

    [TestCase(true)]
    [TestCase(false)]
    public async Task MustChangePassword_IsSentToChangePassword_WhateverTheAdminOption(bool requireForAdmin) =>
        AssertRedirected(await GetSignedInAsync("/home", "/home", requireForAdmin, MustChange, AmrPwd), ChangePassword);

    [Test]
    public async Task OwingBothSteps_EnrollsMfaFirst() =>
        AssertRedirected(await GetSignedInAsync("/home", "/home", requireForAdmin: true, MustEnroll, MustChange, AmrPwd), MfaSetup);

    [Test]
    public async Task UserWhoOwesNothing_AndAnonymousVisitor_ReachTheHost()
    {
        AssertReached(await GetSignedInAsync("/home", "/home", requireForAdmin: true, AmrPwd));

        await using var host = await HostAsync("/home");
        AssertReached(await host.GetAsync("/home"));
    }

    // ── forced step: where ───────────────────────────────────────────────────────────────────

    /// <summary>Both steps are owed, so either one alone would show up as a redirect loop here.</summary>
    [TestCase("/_ma-auth/anything")]
    [TestCase("/login")]
    [TestCase("/LOGIN", Description = "routes ignore case, so the exclusion must too")]
    [TestCase("/mfa")]
    [TestCase(MfaSetup)]
    [TestCase("/Account/Mfa/Setup")]
    [TestCase(ChangePassword)]
    [TestCase("/_framework/anything")]
    [TestCase("/_blazor")]
    [TestCase("/_content/anything")]
    public async Task ExcludedPath_IsNeverRedirected(string path) =>
        AssertReached(await GetSignedInAsync(path, path, requireForAdmin: true, MustEnroll, MustChange));

    [Test]
    public async Task StaticFilePath_IsNeverRedirected()
    {
        // No page is mapped there, so getting past the forced step ends in 404.
        var response = await GetSignedInAsync("/home", "/css/site.css", requireForAdmin: true, MustEnroll, MustChange);
        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.NotFound));
    }

    [TestCase("/accounting")]
    [TestCase("/loginfoo")]
    [TestCase("/mfa-help")]
    [TestCase("/_contention")]
    [TestCase("/admin/login", Description = "an excluded name further down the path")]
    public async Task PathThatOnlyResemblesAnExcludedOne_IsRedirected(string path) =>
        AssertRedirected(await GetSignedInAsync(path, path, requireForAdmin: true, MustEnroll), MfaSetup);

    [Test]
    public async Task DotInTheQueryString_DoesNotSkipTheForcedStep() =>
        AssertRedirected(await GetSignedInAsync("/admin/x", "/admin/x?y=a.b", requireForAdmin: true, MustEnroll), MfaSetup);

    [Test, Ignore("M.AUTH-T144: any dot in the path skips the forced step, also on a routed host page")]
    public async Task RoutedHostPageWithADot_IsRedirected()
    {
        AssertRedirected(await GetSignedInAsync("/users/{name}", "/users/first.last", requireForAdmin: true, MustEnroll), MfaSetup);
        AssertRedirected(await GetSignedInAsync("/users/{name}", "/users/first.last", requireForAdmin: true, MustChange), ChangePassword);
    }

    // ── content security policy ──────────────────────────────────────────────────────────────

    private static string StrictPolicy(string nonce) =>
        $"default-src 'self'; script-src 'self' 'nonce-{nonce}'; style-src 'self' 'nonce-{nonce}'; " +
        "object-src 'none'; base-uri 'self'; frame-ancestors 'none'";

    [TestCase("/login")]
    [TestCase("/LOGIN")]
    [TestCase("/mfa")]
    [TestCase(MfaSetup)]
    [TestCase("/_ma-auth/anything")]
    public async Task AuthPage_GetsTheStrictPolicy_WithTheNonceThePageSees_FreshOnEveryRequest(string path)
    {
        await using var host = await HostAsync(path);

        var nonces = new List<string>();
        for (var i = 0; i < 2; i++)
        {
            var response = await host.GetAsync(path);
            var nonce = await response.Content.ReadAsStringAsync();
            Assert.That(nonce, Is.Not.EqualTo(NoNonce));
            Assert.That(Convert.FromBase64String(nonce), Has.Length.EqualTo(16), "128 bits");
            Assert.That(response.Headers.GetValues(Csp), Is.EqualTo(new[] { StrictPolicy(nonce) }));
            nonces.Add(nonce);
        }
        Assert.That(nonces, Is.Unique, "a reused nonce could be replayed by injected script");
    }

    [TestCase("/")]
    [TestCase("/home")]
    [TestCase("/accounting")]
    [TestCase("/loginfoo")]
    public async Task HostPageWithoutAPolicy_GetsNone(string path)
    {
        await using var host = await HostAsync(path);
        var response = await host.GetAsync(path);
        AssertReached(response);
        Assert.That(response.Headers.Contains(Csp), Is.False);
        Assert.That(await response.Content.ReadAsStringAsync(), Is.EqualTo(NoNonce));
    }

    [Test]
    public async Task HostPagesOwnPolicy_IsLeftAsItIs()
    {
        const string hostCsp = "default-src 'self'; script-src 'self' 'unsafe-inline'";
        await using var host = await HostAsync("/home", hostCsp: hostCsp);
        var response = await host.GetAsync("/home");
        AssertReached(response);
        Assert.That(response.Headers.GetValues(Csp), Is.EqualTo(new[] { hostCsp }));
    }

    [Test]
    public async Task HostWidePolicy_IsReplacedByTheStrictOne_OnAnAuthPage()
    {
        await using var host = await HostAsync("/login", hostCsp: "script-src 'unsafe-inline'");
        var response = await host.GetAsync("/login");
        var nonce = await response.Content.ReadAsStringAsync();
        Assert.That(response.Headers.GetValues(Csp), Is.EqualTo(new[] { StrictPolicy(nonce) }));
    }
}
