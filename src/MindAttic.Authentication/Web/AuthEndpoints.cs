using System.Diagnostics;
using System.Security.Claims;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using MindAttic.Authentication.Data;
using MindAttic.Authentication.Internal;
using MindAttic.Authentication.Options;
using MaSvc = MindAttic.Authentication.Services;   // MindAttic's IAuthenticationService wins the bare name

namespace MindAttic.Authentication.Web;

/// <summary>
/// The HTTP endpoints that OWN sign-in (components never call SignInAsync). All POSTs validate
/// antiforgery and apply the uniform timing floor before responding.
/// </summary>
public static class AuthEndpoints
{
    public static IEndpointRouteBuilder MapMindAtticAuthEndpoints(
        this IEndpointRouteBuilder endpoints,
        Action<RouteGroupBuilder>? configureGroup = null)
    {
        var group = endpoints.MapGroup("/_ma-auth");
        configureGroup?.Invoke(group);
        group.MapPost("/login", LoginAsync);
        group.MapPost("/mfa-challenge", MfaChallengeAsync);
        group.MapPost("/logout", LogoutAsync);
        group.MapPost("/change-password", ChangePasswordAsync).RequireAuthorization();
        group.MapPost("/reset/request", ResetRequestAsync);
        group.MapPost("/reset/confirm", ResetConfirmAsync);
        // Opt-in organizations (M.AUTH-T35): the invitee sets a password, or an existing account takes the invitation.
        group.MapPost("/invite/accept", InviteAcceptAsync);
        group.MapPost("/invite/accept-existing", InviteAcceptExistingAsync).RequireAuthorization();
        // Opt-in external sign-in (M.AUTH-T131): 404 unless AddMindAtticExternalSignIn ran and the provider has its keys.
        group.MapGet("/external/done", ExternalDoneAsync);
        group.MapGet("/external/{provider}", ExternalChallenge);
        // M.AUTH-T137: link a provider to the signed-in account, or unlink it (POST + antiforgery: never by a bare link).
        group.MapPost("/external/{provider}/link", ExternalLinkAsync).RequireAuthorization();
        group.MapPost("/external/{provider}/unlink", ExternalUnlinkAsync).RequireAuthorization();
        return endpoints;
    }

    private static async Task<IResult> LoginAsync(
        HttpContext http, IAntiforgery antiforgery, MaSvc.IAuthenticationService auth,
        IOptions<AuthSessionOptions> sessionOptions, TimeProvider clock)
    {
        var start = Stopwatch.GetTimestamp();
        if (!await ValidateAntiforgeryAsync(http, antiforgery)) return Results.BadRequest();

        var form = await http.Request.ReadFormAsync(http.RequestAborted);
        var userName = form["userName"].ToString();
        var password = form["password"].ToString();
        var returnUrl = UrlSafety.LocalOrDefault(form["returnUrl"].ToString());
        var (ip, ua) = ClientInfo(http);

        var result = await auth.LoginAsync(userName, password, ip, ua, http.RequestAborted);
        await TimingFloor.EnforceAsync(start);

        switch (result.Status)
        {
            case MaSvc.LoginStatus.Success:
                await SignInCookieAsync(http, result, sessionOptions.Value, clock);
                return Results.Redirect(returnUrl);
            case MaSvc.LoginStatus.MfaRequired:
                await SignInMfaPendingAsync(http, result.UserId!.Value, clock);
                return Results.Redirect(WithReturn("/mfa", returnUrl));
            default:
                return Results.Redirect(WithReturn("/login?error=1", returnUrl, '&'));
        }
    }

    private static async Task<IResult> MfaChallengeAsync(
        HttpContext http, IAntiforgery antiforgery, MaSvc.IAuthenticationService auth,
        IOptions<AuthSessionOptions> sessionOptions, TimeProvider clock)
    {
        var start = Stopwatch.GetTimestamp();
        if (!await ValidateAntiforgeryAsync(http, antiforgery)) return Results.BadRequest();

        var pending = await http.AuthenticateAsync(MaSchemes.MfaPending);
        var form = await http.Request.ReadFormAsync(http.RequestAborted);
        var code = form["code"].ToString();
        var isRecovery = form["recovery"].ToString() is "true" or "on";
        var returnUrl = UrlSafety.LocalOrDefault(form["returnUrl"].ToString());
        var (ip, ua) = ClientInfo(http);

        if (!pending.Succeeded || !Guid.TryParse(pending.Principal?.FindFirst(MaClaims.UserId)?.Value, out var uid))
        {
            await TimingFloor.EnforceAsync(start);
            return Results.Redirect("/login?error=1");
        }

        var result = await auth.ConfirmMfaAsync(uid, code, isRecovery, ip, ua, http.RequestAborted);
        await TimingFloor.EnforceAsync(start);

        if (result.Status == MaSvc.LoginStatus.Success)
        {
            await http.SignOutAsync(MaSchemes.MfaPending);
            await SignInCookieAsync(http, result, sessionOptions.Value, clock);
            return Results.Redirect(returnUrl);
        }
        return Results.Redirect(WithReturn("/mfa?error=1", returnUrl, '&'));
    }

    private static async Task<IResult> LogoutAsync(
        HttpContext http, IAntiforgery antiforgery, IAuthDataContext db, TimeProvider clock)
    {
        if (!await ValidateAntiforgeryAsync(http, antiforgery)) return Results.BadRequest();

        if (Guid.TryParse(http.User.FindFirst(MaClaims.SessionId)?.Value, out var sessionId))
        {
            var session = await db.AuthSessions.FirstOrDefaultAsync(s => s.Id == sessionId, http.RequestAborted);
            if (session is { RevokedUtc: null })
            {
                session.RevokedUtc = clock.GetUtcNow().UtcDateTime;
                session.RevokedReason = "logout";
                await db.SaveChangesAsync(http.RequestAborted);
            }
        }
        await http.SignOutAsync(MaSchemes.Cookie);
        return Results.Redirect("/");
    }

    private static async Task<IResult> ChangePasswordAsync(
        HttpContext http, IAntiforgery antiforgery, MaSvc.IPasswordChangeService changer, MaSvc.IUserStore users)
    {
        if (!await ValidateAntiforgeryAsync(http, antiforgery)) return Results.BadRequest();
        if (!Guid.TryParse(http.User.FindFirst(MaClaims.UserId)?.Value, out var uid))
            return Results.Redirect("/login");

        var form = await http.Request.ReadFormAsync(http.RequestAborted);
        var current = form["currentPassword"].ToString();
        var next = form["newPassword"].ToString();
        var result = await changer.ChangeAsync(uid, current, next, http.RequestAborted);
        if (result.Ok) await RefreshCurrentSessionAsync(http, users, uid);
        return Results.Redirect(result.Ok ? "/account?changed=1" : "/account/change-password?error=1");
    }

    /// <summary>
    /// The change rotated the SecurityStamp so OTHER sessions die; re-issue THIS session's cookie with the new
    /// stamp (and without the must-change-password claim) so the current session survives (SECURITY_SPEC).
    /// </summary>
    private static async Task RefreshCurrentSessionAsync(HttpContext http, MaSvc.IUserStore users, Guid uid)
    {
        var auth = await http.AuthenticateAsync(MaSchemes.Cookie);
        var user = await users.FindByIdAsync(uid, http.RequestAborted);
        if (!auth.Succeeded || auth.Principal is null || auth.Properties is null || user is null) return;
        var claims = auth.Principal.Claims
            .Where(c => c.Type != MaClaims.SecurityStamp && c.Type != MaClaims.MustChangePassword)
            .Select(c => new Claim(c.Type, c.Value, c.ValueType, c.Issuer, c.OriginalIssuer))
            .Append(new Claim(MaClaims.SecurityStamp, user.SecurityStamp));
        var identity = new ClaimsIdentity(claims, MaSchemes.Cookie);
        await http.SignInAsync(MaSchemes.Cookie, new ClaimsPrincipal(identity), auth.Properties);
    }

    private static async Task<IResult> ResetRequestAsync(
        HttpContext http, IAntiforgery antiforgery, MaSvc.IPasswordResetService reset)
    {
        var start = Stopwatch.GetTimestamp();
        if (!await ValidateAntiforgeryAsync(http, antiforgery)) return Results.BadRequest();
        var form = await http.Request.ReadFormAsync(http.RequestAborted);
        var (ip, ua) = ClientInfo(http);
        await reset.RequestAsync(form["userNameOrEmail"].ToString(), ip, ua, http.RequestAborted);
        await TimingFloor.EnforceAsync(start);          // uniform timing — never reveal account existence
        return Results.Redirect("/login?reset=sent");
    }

    private static async Task<IResult> ResetConfirmAsync(
        HttpContext http, IAntiforgery antiforgery, MaSvc.IPasswordResetService reset, IOptions<AuthResetOptions> resetOptions)
    {
        if (!await ValidateAntiforgeryAsync(http, antiforgery)) return Results.BadRequest();
        var form = await http.Request.ReadFormAsync(http.RequestAborted);
        var token = form["token"].ToString();
        var result = await reset.ConfirmAsync(token, form["newPassword"].ToString(), http.RequestAborted);
        return Results.Redirect(result.Ok
            ? "/login?reset=ok"
            : $"{resetOptions.Value.ResetPath}?error=1&token={Uri.EscapeDataString(token)}");   // back to the host's reset page
    }

    private static async Task<IResult> InviteAcceptAsync(
        HttpContext http, IAntiforgery antiforgery, IOptions<AuthInvitationOptions> inviteOptions, MaSvc.IInvitationService? invitations = null)
    {
        var start = Stopwatch.GetTimestamp();
        if (invitations is null) return Results.NotFound();
        if (!await ValidateAntiforgeryAsync(http, antiforgery)) return Results.BadRequest();
        var form = await http.Request.ReadFormAsync(http.RequestAborted);
        var token = form["token"].ToString();
        var (ip, ua) = ClientInfo(http);
        var result = await invitations.AcceptAsync(token, form["userName"].ToString(), form["newPassword"].ToString(), ip, ua, http.RequestAborted);
        await TimingFloor.EnforceAsync(start);          // uniform timing: a bad, used or expired link looks the same
        // No auto-login (like reset): the invitee signs in fresh, which also routes them through MFA enrollment when their role requires it.
        return Results.Redirect(result.Ok
            ? "/login?invite=ok"
            : AcceptPageAfterFailure(http, inviteOptions.Value, token, result));
    }

    /// <summary>Back to the accept page, carrying the host's own refusal message (encrypted) when there is one. Every other failure looks the same.</summary>
    private static string AcceptPageAfterFailure(HttpContext http, AuthInvitationOptions options, string token, MaSvc.AcceptInviteResult result)
    {
        var url = $"{options.AcceptPath}?error=1&token={Uri.EscapeDataString(token)}";
        if (!result.RefusedByHost || string.IsNullOrWhiteSpace(result.Error)) return url;
        var refusal = InvitationRefusal.Protect(http.RequestServices.GetRequiredService<IDataProtectionProvider>(), token, result.Error);
        return $"{url}&{InvitationRefusal.QueryKey}={Uri.EscapeDataString(refusal)}";
    }

    private static async Task<IResult> InviteAcceptExistingAsync(
        HttpContext http, IAntiforgery antiforgery, IOptions<AuthInvitationOptions> inviteOptions, MaSvc.IInvitationService? invitations = null)
    {
        var start = Stopwatch.GetTimestamp();
        if (invitations is null) return Results.NotFound();
        if (!await ValidateAntiforgeryAsync(http, antiforgery)) return Results.BadRequest();
        if (!Guid.TryParse(http.User.FindFirst(MaClaims.UserId)?.Value, out var uid)) return Results.Redirect("/login");
        var form = await http.Request.ReadFormAsync(http.RequestAborted);
        var token = form["token"].ToString();
        var (ip, ua) = ClientInfo(http);
        var result = await invitations.AcceptExistingAsync(token, uid, ip, ua, http.RequestAborted);
        await TimingFloor.EnforceAsync(start);
        if (!result.Ok) return Results.Redirect(AcceptPageAfterFailure(http, inviteOptions.Value, token, result));
        // The membership claim is baked at sign-in and the account's stamp was rotated: end this session and sign in again.
        await http.SignOutAsync(MaSchemes.Cookie);
        return Results.Redirect("/login?invite=ok");
    }

    /// <summary>Starts the provider round-trip. A GET so a plain link works; the provider's state check guards the return.</summary>
    private static IResult ExternalChallenge(HttpContext http, string provider, string? returnUrl)
    {
        var keys = http.RequestServices.GetService<ExternalProviderKeys>();
        var name = provider.ToLowerInvariant();
        if (keys is null || !keys.IsEnabled(name)) return Results.NotFound();
        var back = UrlSafety.LocalOrDefault(returnUrl);
        var props = new AuthenticationProperties { RedirectUri = "/_ma-auth/external/done?returnUrl=" + Uri.EscapeDataString(back) };
        props.Items["ma_provider"] = name;
        return Results.Challenge(props, [SchemeFor(name)]);
    }

    /// <summary>
    /// Starts a provider round-trip whose identity is linked to the signed-in account instead of signing in. The account
    /// id rides in the handler's protected state, and <see cref="ExternalDoneAsync"/> links only when the same account is
    /// still signed in when it comes back.
    /// </summary>
    private static async Task<IResult> ExternalLinkAsync(HttpContext http, IAntiforgery antiforgery, string provider)
    {
        if (!await ValidateAntiforgeryAsync(http, antiforgery)) return Results.BadRequest();
        var keys = http.RequestServices.GetService<ExternalProviderKeys>();
        var name = provider.ToLowerInvariant();
        if (keys is null || !keys.IsEnabled(name)) return Results.NotFound();
        if (!Guid.TryParse(http.User.FindFirst(MaClaims.UserId)?.Value, out var uid)) return Results.Redirect("/login");
        var form = await http.Request.ReadFormAsync(http.RequestAborted);
        var back = UrlSafety.LocalOrDefault(form["returnUrl"].ToString());
        var props = new AuthenticationProperties { RedirectUri = "/_ma-auth/external/done?returnUrl=" + Uri.EscapeDataString(back) };
        props.Items["ma_provider"] = name;
        props.Items["ma_link"] = uid.ToString("N");
        return Results.Challenge(props, [SchemeFor(name)]);
    }

    /// <summary>Unlinks the signed-in account's identity at a provider; back to returnUrl with <c>unlinked=</c> or <c>link_error=last</c>.</summary>
    private static async Task<IResult> ExternalUnlinkAsync(HttpContext http, IAntiforgery antiforgery, string provider)
    {
        if (!await ValidateAntiforgeryAsync(http, antiforgery)) return Results.BadRequest();
        var signIn = http.RequestServices.GetService<MaSvc.IExternalSignInService>();
        if (signIn is null) return Results.NotFound();
        if (!Guid.TryParse(http.User.FindFirst(MaClaims.UserId)?.Value, out var uid)) return Results.Redirect("/login");
        var form = await http.Request.ReadFormAsync(http.RequestAborted);
        var back = UrlSafety.LocalOrDefault(form["returnUrl"].ToString());
        var name = provider.ToLowerInvariant();
        var ok = await signIn.UnlinkAsync(uid, name, http.RequestAborted);
        return Results.Redirect(ok ? AddQuery(back, "unlinked", name) : AddQuery(back, "link_error", "last"));
    }

    private static string SchemeFor(string provider) => provider switch
    {
        ExternalProviderKeys.Google => MaSchemes.Google,
        ExternalProviderKeys.Facebook => MaSchemes.Facebook,
        ExternalProviderKeys.Steam => MaSchemes.Steam,
        ExternalProviderKeys.Amazon => MaSchemes.Amazon,
        _ => MaSchemes.GitHub,
    };

    private static string AddQuery(string url, string key, string value) =>
        $"{url}{(url.Contains('?') ? '&' : '?')}{key}={Uri.EscapeDataString(value)}";

    /// <summary>
    /// The provider handler has checked state and signed the outside identity into the short-lived external cookie: turn
    /// it into a real session (or an MFA step-up) through <see cref="MaSvc.IExternalSignInService"/>, and drop the cookie.
    /// </summary>
    private static async Task<IResult> ExternalDoneAsync(
        HttpContext http, IOptions<AuthSessionOptions> sessionOptions, TimeProvider clock, string? returnUrl)
    {
        var keys = http.RequestServices.GetService<ExternalProviderKeys>();
        if (keys is null) return Results.NotFound();
        var options = http.RequestServices.GetRequiredService<IOptions<AuthExternalOptions>>().Value;
        var back = UrlSafety.LocalOrDefault(returnUrl);

        var ext = await http.AuthenticateAsync(MaSchemes.External);
        await http.SignOutAsync(MaSchemes.External);
        if (!ext.Succeeded || ext.Principal is null || ext.Properties is null
            || !ext.Properties.Items.TryGetValue("ma_provider", out var provider) || provider is null || !keys.IsEnabled(provider))
            return Results.Redirect(options.FailurePath);

        var p = ext.Principal;
        var identity = new MaSvc.ExternalIdentity(provider,
            p.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? "",
            p.FindFirst(ClaimTypes.Email)?.Value,
            p.FindFirst(MaExternalClaims.EmailVerified)?.Value == "true",
            p.FindFirst(ClaimTypes.Name)?.Value);
        var signIn = http.RequestServices.GetRequiredService<MaSvc.IExternalSignInService>();

        if (ext.Properties.Items.TryGetValue("ma_link", out var linkTo) && linkTo is not null)
        {
            // Linking (M.AUTH-T137): only for the account that asked, and only if it is still the one signed in.
            if (!Guid.TryParse(linkTo, out var target) || !Guid.TryParse(http.User.FindFirst(MaClaims.UserId)?.Value, out var current) || target != current)
                return Results.Redirect(AddQuery(back, "link_error", "failed"));
            var status = await signIn.LinkAsync(current, identity, http.RequestAborted);
            return Results.Redirect(status switch
            {
                MaSvc.ExternalLinkStatus.Linked or MaSvc.ExternalLinkStatus.AlreadyLinked => AddQuery(back, "linked", provider),
                MaSvc.ExternalLinkStatus.InUseElsewhere => AddQuery(back, "link_error", "elsewhere"),
                MaSvc.ExternalLinkStatus.ProviderTaken => AddQuery(back, "link_error", "taken"),
                _ => AddQuery(back, "link_error", "failed"),
            });
        }

        var (ip, ua) = ClientInfo(http);
        var result = await signIn.SignInAsync(identity, ip, ua, http.RequestAborted);

        switch (result.Login.Status)
        {
            case MaSvc.LoginStatus.Success:
                await SignInCookieAsync(http, result.Login, sessionOptions.Value, clock);
                return Results.Redirect(result.IsNewAccount && options.NewUserPath is not null ? WithReturn(options.NewUserPath, back) : back);
            case MaSvc.LoginStatus.MfaRequired:
                await SignInMfaPendingAsync(http, result.Login.UserId!.Value, clock);
                return Results.Redirect(WithReturn("/mfa", back));
            default:
                return Results.Redirect(options.FailurePath);
        }
    }

    private static async Task<bool> ValidateAntiforgeryAsync(HttpContext http, IAntiforgery antiforgery)
    {
        try { await antiforgery.ValidateRequestAsync(http); return true; }
        catch (AntiforgeryValidationException) { return false; }
    }

    private static (string ip, string ua) ClientInfo(HttpContext http) =>
        (http.Connection.RemoteIpAddress?.ToString() ?? "", http.Request.Headers.UserAgent.ToString());

    private static async Task SignInCookieAsync(HttpContext http, MaSvc.LoginResult result, AuthSessionOptions session, TimeProvider clock)
    {
        var now = clock.GetUtcNow();
        var identity = new ClaimsIdentity(result.Claims!, MaSchemes.Cookie);
        // App claims (e.g. Ideas AuthorRawMarkup) baked in once, here, before the ticket is issued.
        foreach (var augmentor in http.RequestServices.GetServices<IMaClaimsAugmentor>())
            await augmentor.AugmentAsync(identity, http.RequestServices, http.RequestAborted);
        var principal = new ClaimsPrincipal(identity);
        var props = new AuthenticationProperties { IsPersistent = false, ExpiresUtc = now + session.AbsoluteTimeout };
        props.Items["la"] = now.ToString("O");
        props.Items["sc"] = now.ToString("O");
        await http.SignInAsync(MaSchemes.Cookie, principal, props);
    }

    private static async Task SignInMfaPendingAsync(HttpContext http, Guid userId, TimeProvider clock)
    {
        var principal = new ClaimsPrincipal(new ClaimsIdentity([new Claim(MaClaims.UserId, userId.ToString())], MaSchemes.MfaPending));
        var props = new AuthenticationProperties { IsPersistent = false, ExpiresUtc = clock.GetUtcNow().AddMinutes(5) };
        await http.SignInAsync(MaSchemes.MfaPending, principal, props);
    }

    private static string WithReturn(string path, string returnUrl, char sep = '?') =>
        returnUrl == "/" ? path : $"{path}{sep}returnUrl={Uri.EscapeDataString(returnUrl)}";
}
