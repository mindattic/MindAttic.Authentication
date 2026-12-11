using System.Net.Http.Headers;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OAuth;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using MindAttic.Authentication.Data;
using MindAttic.Authentication.Options;
using MindAttic.Authentication.Services;

namespace MindAttic.Authentication.Web;

/// <summary>Claim the provider handlers add when the provider vouches for the address ("true").</summary>
public static class MaExternalClaims
{
    public const string EmailVerified = "ma_email_verified";
}

public static class MindAtticExternalSignInExtensions
{
    /// <summary>
    /// OPT-IN external sign-in with Google, Facebook, GitHub, Amazon (M.AUTH-T136) and Steam (M.AUTH-T131). Call after <c>AddMindAtticAuthentication</c>.
    /// <typeparamref name="TContext"/> must implement <see cref="IExternalLoginDataContext"/> and apply the external-login
    /// model (<c>ApplyMindAtticAuthConfiguration(externalLogins: true)</c>) with its own migration. Each provider is on only
    /// when its client id and secret are configured (<see cref="ExternalProviderKeys"/>); the callbacks are
    /// <c>/_ma-auth/signin-google</c>, <c>-facebook</c>, <c>-github</c>, <c>-amazon</c> and <c>-steam</c> on the site's origin. Google, Facebook,
    /// GitHub and Amazon use the server-side authorization-code flow (the browser never sees a token or the secret; state and
    /// correlation are checked; PKCE where the provider supports it); Steam uses OpenID 2.0, whose assertion the handler
    /// verifies with Steam directly. No provider token is kept.
    /// </summary>
    public static IServiceCollection AddMindAtticExternalSignIn<TContext>(
        this IServiceCollection services, IConfiguration config, Action<AuthExternalOptions>? configure = null)
        where TContext : DbContext, IExternalLoginDataContext
    {
        var settingsSection = (services.LastOrDefault(d => d.ServiceType == typeof(MindAtticAuthOptions))?.ImplementationInstance as MindAtticAuthOptions)?.SettingsSection
                              ?? MindAtticAuthSettings.LegacySection;
        var bound = services.AddOptions<AuthExternalOptions>().Bind(config.GetSection($"{settingsSection}:{AuthExternalOptions.SectionName}"));
        if (configure is not null) bound.Configure(configure);
        bound.Validate(o => o.Valid(), "Invalid AuthExternalOptions: paths must be local").ValidateOnStart();

        services.AddScoped<IExternalLoginDataContext>(sp => sp.GetRequiredService<TContext>());
        services.AddScoped<IExternalSignInService, ExternalSignInService>();
        var keys = ExternalProviderKeys.From(config);
        services.AddSingleton(keys);

        var auth = services.AddAuthentication();
        auth.AddCookie(MaSchemes.External, c =>
        {
            c.Cookie.Name = "__Host-MindAttic.External";
            c.Cookie.HttpOnly = true;
            c.Cookie.SecurePolicy = CookieSecurePolicy.Always;
            c.Cookie.SameSite = SameSiteMode.Lax;
            c.Cookie.Path = "/";
            c.ExpireTimeSpan = TimeSpan.FromMinutes(5);
            c.SlidingExpiration = false;
        });

        if (keys.Enabled.TryGetValue(ExternalProviderKeys.Google, out var g))
            auth.AddGoogle(MaSchemes.Google, o =>
            {
                o.ClientId = g.ClientId;
                o.ClientSecret = g.ClientSecret;
                o.SignInScheme = MaSchemes.External;
                o.CallbackPath = "/_ma-auth/signin-google";
                o.UsePkce = true;
                o.ClaimActions.MapCustomJson(MaExternalClaims.EmailVerified,
                    u => u.TryGetProperty("email_verified", out var v) && v.ValueKind == JsonValueKind.True ? "true" : null);
                o.Events.OnRemoteFailure = FailAsync;
            });

        if (keys.Enabled.TryGetValue(ExternalProviderKeys.Facebook, out var f))
            auth.AddFacebook(MaSchemes.Facebook, o =>
            {
                o.AppId = f.ClientId;
                o.AppSecret = f.ClientSecret;
                o.SignInScheme = MaSchemes.External;
                o.CallbackPath = "/_ma-auth/signin-facebook";
                o.Fields.Clear();
                o.Fields.Add("id"); o.Fields.Add("name"); o.Fields.Add("email");
                // Graph returns an address only once its owner has confirmed it with Facebook.
                o.ClaimActions.MapCustomJson(MaExternalClaims.EmailVerified,
                    u => u.TryGetProperty("email", out var v) && v.ValueKind == JsonValueKind.String ? "true" : null);
                o.Events.OnRemoteFailure = FailAsync;
            });

        if (keys.Enabled.TryGetValue(ExternalProviderKeys.GitHub, out var h))
            auth.AddOAuth(MaSchemes.GitHub, "GitHub", o =>
            {
                o.ClientId = h.ClientId;
                o.ClientSecret = h.ClientSecret;
                o.SignInScheme = MaSchemes.External;
                o.CallbackPath = "/_ma-auth/signin-github";
                o.AuthorizationEndpoint = "https://github.com/login/oauth/authorize";
                o.TokenEndpoint = "https://github.com/login/oauth/access_token";
                o.UserInformationEndpoint = "https://api.github.com/user";
                o.UsePkce = true;
                o.Scope.Add("read:user");
                o.Scope.Add("user:email");
                o.Events.OnCreatingTicket = GitHubTicketAsync;
                o.Events.OnRemoteFailure = FailAsync;
            });

        if (keys.Enabled.TryGetValue(ExternalProviderKeys.Amazon, out var am))
            auth.AddOAuth(MaSchemes.Amazon, "Amazon", o =>
            {
                o.ClientId = am.ClientId;
                o.ClientSecret = am.ClientSecret;
                o.SignInScheme = MaSchemes.External;
                o.CallbackPath = "/_ma-auth/signin-amazon";
                o.AuthorizationEndpoint = "https://www.amazon.com/ap/oa";
                o.TokenEndpoint = "https://api.amazon.com/auth/o2/token";
                o.UserInformationEndpoint = "https://api.amazon.com/user/profile";
                o.UsePkce = true;
                o.Scope.Add("profile");
                o.Events.OnCreatingTicket = AmazonTicketAsync;
                o.Events.OnRemoteFailure = FailAsync;
            });

        if (keys.Enabled.TryGetValue(ExternalProviderKeys.Steam, out var st))
            auth.AddSteam(MaSchemes.Steam, "Steam", o =>
            {
                if (st.ClientSecret.Length > 0) o.ApplicationKey = st.ClientSecret;
                o.SignInScheme = MaSchemes.External;
                o.CallbackPath = "/_ma-auth/signin-steam";
                o.Events.OnTicketReceived = ctx =>
                {
                    // Steam's claimed id is "https://steamcommunity.com/openid/id/<SteamID64>": keep only the number as the key.
                    var id = (ClaimsIdentity)ctx.Principal!.Identity!;
                    var claimed = id.FindFirst(ClaimTypes.NameIdentifier);
                    if (claimed is not null)
                    {
                        id.RemoveClaim(claimed);
                        id.AddClaim(new Claim(ClaimTypes.NameIdentifier, claimed.Value.TrimEnd('/').Split('/')[^1]));
                    }
                    return Task.CompletedTask;
                };
                o.Events.OnRemoteFailure = FailAsync;
            });

        return services;
    }

    /// <summary>A cancelled or failed provider round-trip goes to the host's failure page, never to an exception page.</summary>
    static Task FailAsync(RemoteFailureContext ctx)
    {
        var path = ctx.HttpContext.RequestServices.GetRequiredService<IOptions<AuthExternalOptions>>().Value.FailurePath;
        ctx.Response.Redirect(path);
        ctx.HandleResponse();
        return Task.CompletedTask;
    }

    /// <summary>
    /// Amazon: the profile's <c>user_id</c> ("amzn1.account....") is the key. Amazon does not say whether the address was
    /// confirmed, so it is never marked verified: it can't link an existing account, and a new account keeps no address.
    /// </summary>
    static async Task AmazonTicketAsync(OAuthCreatingTicketContext ctx)
    {
        using var req = new HttpRequestMessage(HttpMethod.Get, ctx.Options.UserInformationEndpoint);
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", ctx.AccessToken);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        using var res = await ctx.Backchannel.SendAsync(req, ctx.HttpContext.RequestAborted);
        res.EnsureSuccessStatusCode();
        using var doc = JsonDocument.Parse(await res.Content.ReadAsStringAsync(ctx.HttpContext.RequestAborted));
        var u = doc.RootElement;
        var id = ctx.Identity!;
        id.AddClaim(new Claim(ClaimTypes.NameIdentifier, u.GetProperty("user_id").GetString()!));
        if (u.TryGetProperty("name", out var n) && n.ValueKind == JsonValueKind.String) id.AddClaim(new Claim(ClaimTypes.Name, n.GetString()!));
        if (u.TryGetProperty("email", out var e) && e.ValueKind == JsonValueKind.String) id.AddClaim(new Claim(ClaimTypes.Email, e.GetString()!));
    }

    /// <summary>GitHub: the numeric user id is the key; the address is the primary one GitHub marks verified (it may be private).</summary>
    static async Task GitHubTicketAsync(OAuthCreatingTicketContext ctx)
    {
        async Task<JsonDocument> GetAsync(string url)
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, url);
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", ctx.AccessToken);
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
            req.Headers.UserAgent.ParseAdd("MindAttic.Authentication");
            req.Headers.Add("X-GitHub-Api-Version", "2022-11-28");
            using var res = await ctx.Backchannel.SendAsync(req, ctx.HttpContext.RequestAborted);
            res.EnsureSuccessStatusCode();
            return JsonDocument.Parse(await res.Content.ReadAsStringAsync(ctx.HttpContext.RequestAborted));
        }

        var id = ctx.Identity!;
        using (var user = await GetAsync(ctx.Options.UserInformationEndpoint))
        {
            var u = user.RootElement;
            id.AddClaim(new Claim(ClaimTypes.NameIdentifier, u.GetProperty("id").GetRawText()));
            if (u.TryGetProperty("name", out var n) && n.ValueKind == JsonValueKind.String) id.AddClaim(new Claim(ClaimTypes.Name, n.GetString()!));
            else if (u.TryGetProperty("login", out var l) && l.ValueKind == JsonValueKind.String) id.AddClaim(new Claim(ClaimTypes.Name, l.GetString()!));
        }
        using var emails = await GetAsync("https://api.github.com/user/emails");
        foreach (var e in emails.RootElement.EnumerateArray())
        {
            if (e.TryGetProperty("primary", out var p) && p.ValueKind == JsonValueKind.True
                && e.TryGetProperty("verified", out var v) && v.ValueKind == JsonValueKind.True
                && e.TryGetProperty("email", out var a) && a.ValueKind == JsonValueKind.String)
            {
                id.AddClaim(new Claim(ClaimTypes.Email, a.GetString()!));
                id.AddClaim(new Claim(MaExternalClaims.EmailVerified, "true"));
                break;
            }
        }
    }
}
