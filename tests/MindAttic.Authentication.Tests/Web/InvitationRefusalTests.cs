using System.Security.Claims;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Components.Forms;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using MindAttic.Authentication.Components;
using MindAttic.Authentication.Internal;
using MindAttic.Authentication.Tests.TestSupport;
using MaSvc = MindAttic.Authentication.Services;

namespace MindAttic.Authentication.Tests.WebSeam;

/// <summary>A host's refusal of an invitation (M.AUTH-T38) gets from the endpoint to the accept page, and nothing else can.</summary>
[TestFixture]
public sealed class InvitationRefusalTests
{
    private const string Message = "No free seat <b>today</b>.";
    private const string Generic = "This invitation is invalid or has expired";

    /// <summary>Answers both accept calls with one result; the token "live" has a preview.</summary>
    private sealed class Invitations(MaSvc.AcceptInviteResult result) : MaSvc.IInvitationService
    {
        public Task<MaSvc.AcceptInviteResult> AcceptAsync(string token, string? userName, string password, string sourceIp, string userAgent, CancellationToken ct = default) => Task.FromResult(result);
        public Task<MaSvc.AcceptInviteResult> AcceptExistingAsync(string token, Guid signedInUserId, string sourceIp, string userAgent, CancellationToken ct = default) => Task.FromResult(result);
        public Task<MaSvc.InvitationPreview?> PreviewAsync(string token, CancellationToken ct = default) =>
            Task.FromResult(token == "live" ? new MaSvc.InvitationPreview("Acme", "Student", "pat@example.com", false, false) : null);

        public Task<MaSvc.InviteResult> InviteAsync(Guid organizationId, string email, string role, Guid? invitedByUserId = null, string? actingRole = null, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<MaSvc.BulkInviteResult> InviteBulkCsvAsync(Guid organizationId, string csv, string defaultRole, Guid? invitedByUserId = null, string? actingRole = null, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<MaSvc.InviteResult> ResendAsync(Guid organizationId, Guid invitationId, Guid? actorUserId = null, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<MaSvc.InviteResult> RevokeAsync(Guid organizationId, Guid invitationId, Guid? actorUserId = null, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<IReadOnlyList<MaSvc.InvitationSummary>> ListAsync(Guid organizationId, CancellationToken ct = default) => throw new NotSupportedException();
    }

    private sealed class Navigation : NavigationManager
    {
        public Navigation(string uri) => Initialize("https://localhost/", uri);
    }

    private sealed class SignedOut : AuthenticationStateProvider
    {
        public override Task<AuthenticationState> GetAuthenticationStateAsync() => Task.FromResult(new AuthenticationState(new ClaimsPrincipal(new ClaimsIdentity())));
    }

    private sealed class NoAntiforgery : AntiforgeryStateProvider
    {
        public override AntiforgeryRequestToken? GetAntiforgeryToken() => null;
    }

    /// <summary>Posts the accept form and returns where it redirects to, with the provider that can read a refusal in it.</summary>
    private static async Task<(Uri Location, string? Refusal)> AcceptAsync(string path, MaSvc.AcceptInviteResult result)
    {
        await using var host = await AuthTestHost.StartAsync(
            s => s.AddSingleton<MaSvc.IInvitationService>(new Invitations(result)),
            map: app => app.MapGet("/account/test-antiforgery", (HttpContext http, IAntiforgery af) => af.GetAndStoreTokens(http).RequestToken));
        var session = host.SignedInCookie();
        using var page = await host.GetAsync("/account/test-antiforgery", session);
        var antiforgery = page.Headers.GetValues("Set-Cookie").Single(c => c.Contains("Antiforgery")).Split(';')[0];
        var request = new HttpRequestMessage(HttpMethod.Post, path)
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["token"] = "live", ["newPassword"] = "Made-Up-Passphrase-2", ["__RequestVerificationToken"] = await page.Content.ReadAsStringAsync(),
            }),
        };
        request.Headers.Add("Cookie", $"{session}; {antiforgery}");
        using var response = await host.Client.SendAsync(request);
        var location = new Uri(new Uri("https://localhost"), response.Headers.Location!);
        var value = QueryHelpers.ParseQuery(location.Query).TryGetValue(InvitationRefusal.QueryKey, out var v) ? v.ToString() : null;
        return (location, InvitationRefusal.Read(host.Services.GetRequiredService<IDataProtectionProvider>(), "live", value));
    }

    private static async Task<string> RenderAsync(IDataProtectionProvider dp, string token, string? refusal)
    {
        var uri = $"https://localhost/account/accept-invite?error=1&token={token}" + (refusal is null ? "" : $"&{InvitationRefusal.QueryKey}={Uri.EscapeDataString(refusal)}");
        await using var services = new ServiceCollection().AddLogging()
            .AddSingleton<MaSvc.IInvitationService>(new Invitations(MaSvc.AcceptInviteResult.Fail()))
            .AddSingleton<AuthenticationStateProvider, SignedOut>()
            .AddSingleton<AntiforgeryStateProvider, NoAntiforgery>()
            .AddSingleton<NavigationManager>(new Navigation(uri))
            .AddSingleton(dp)
            .BuildServiceProvider();
        await using var renderer = new HtmlRenderer(services, services.GetRequiredService<Microsoft.Extensions.Logging.ILoggerFactory>());
        return await renderer.Dispatcher.InvokeAsync(async () => (await renderer.RenderComponentAsync<MaAcceptInvitation>(
            ParameterView.FromDictionary(new Dictionary<string, object?> { ["Token"] = token, ["Error"] = true }))).ToHtmlString());
    }

    [TestCase("/_ma-auth/invite/accept")]
    [TestCase("/_ma-auth/invite/accept-existing")]
    public async Task Endpoint_SendsBackOnlyAHostRefusal_Encrypted(string path)
    {
        var (location, refusal) = await AcceptAsync(path, MaSvc.AcceptInviteResult.Fail(Message) with { RefusedByHost = true });
        Assert.That(location.AbsolutePath, Is.EqualTo("/account/accept-invite"));
        Assert.That(refusal, Is.EqualTo(Message));
        Assert.That(Uri.UnescapeDataString(location.Query), Does.StartWith("?error=1&token=live").And.Not.Contain("No free seat"));

        var (other, _) = await AcceptAsync(path, MaSvc.AcceptInviteResult.Fail("Password is too common."));
        Assert.That(other.Query, Is.EqualTo("?error=1&token=live"), "any other failure redirects exactly as before");
    }

    [Test]
    public async Task Page_ShowsTheHostMessageEncoded_AndKeepsTheForm()
    {
        var dp = new EphemeralDataProtectionProvider();
        var html = await RenderAsync(dp, "live", InvitationRefusal.Protect(dp, "live", Message));
        Assert.That(html, Does.Contain("No free seat &lt;b&gt;today&lt;/b&gt;.").And.Contain("/_ma-auth/invite/accept").And.Not.Contain(Generic));
    }

    [Test]
    public async Task Page_IgnoresAForgedOrBorrowedMessage_AndADeadLink()
    {
        var dp = new EphemeralDataProtectionProvider();
        Assert.That(await RenderAsync(dp, "live", null), Does.Contain(Generic));
        Assert.That(await RenderAsync(dp, "live", "Call this number"), Does.Contain(Generic).And.Not.Contain("Call this number"));
        Assert.That(await RenderAsync(dp, "live", InvitationRefusal.Protect(dp, "other", Message)), Does.Contain(Generic).And.Not.Contain("No free seat"));
        Assert.That(await RenderAsync(dp, "dead", InvitationRefusal.Protect(dp, "dead", Message)), Does.Contain(Generic).And.Not.Contain("No free seat"));
    }

    [Test]
    public void LongMessage_IsCut_WithoutSplittingAnEmoji()
    {
        var dp = new EphemeralDataProtectionProvider();
        var text = new string('a', InvitationRefusal.MaxMessageLength - 1);
        Assert.That(InvitationRefusal.Read(dp, "live", InvitationRefusal.Protect(dp, "live", text + "😀 more")), Is.EqualTo(text));
    }
}
