using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using MindAttic.Authentication.Crypto;
using MindAttic.Authentication.Data;
using MindAttic.Authentication.Options;
using MindAttic.Authentication.Secrets;
using MindAttic.Authentication.Services;

namespace MindAttic.Authentication.Web;

/// <summary>Host-supplied wiring knobs for <see cref="MindAtticAuthExtensions.AddMindAtticAuthentication{TContext}"/>.</summary>
public sealed class MindAtticAuthOptions
{
    /// <summary>Per-app trust boundary: scopes the Data Protection app name so a cookie can't cross apps.</summary>
    public string AppName { get; set; } = "App";
    /// <summary>Extra app policies (never redefine the canonical ones).</summary>
    public Action<AuthorizationBuilder>? ConfigureAdditionalPolicies { get; set; }
    /// <summary>PROD persistence + at-rest protection of the DP key ring (Azure Blob + Key Vault). Required in prod.</summary>
    public Action<IDataProtectionBuilder>? ConfigureDataProtection { get; set; }
    /// <summary>Dev-only key-ring directory. Default %APPDATA%\MindAttic\DataProtection\{AppName}.</summary>
    public string? DevKeyRingPath { get; set; }
    /// <summary>True in production → fail-closed if <see cref="ConfigureDataProtection"/> wasn't supplied.</summary>
    public bool IsProduction { get; set; }

    /// <summary>
    /// Configuration section holding Crypto/Policy/Mfa/Session/Reset. Hosts whose settings live in MindAttic Vault
    /// embed <see cref="MindAtticAuthSettings"/> as an <c>Auth</c> property and point this at
    /// <c>MindAttic:Settings:{AppId}:auth</c> (with <c>AddMindAtticVaultConfiguration()</c> in the host).
    /// </summary>
    public string SettingsSection { get; set; } = MindAtticAuthSettings.LegacySection;
}

public static class MindAtticAuthExtensions
{
    /// <summary>
    /// Registers the full MindAttic.Authentication stack over the app's <typeparamref name="TContext"/>
    /// (which implements <see cref="IAuthDataContext"/>). Secure-by-default: options are floor-validated
    /// at startup (fail-closed), the cookie is <c>__Host-</c> prefixed, and Admin requires MFA.
    /// </summary>
    public static IServiceCollection AddMindAtticAuthentication<TContext>(
        this IServiceCollection services, IConfiguration config, Action<MindAtticAuthOptions> configure)
        where TContext : DbContext, IAuthDataContext
    {
        var o = new MindAtticAuthOptions();
        configure(o);
        services.AddSingleton(o);

        // The app's DbContext is the auth data seam.
        services.AddScoped<IAuthDataContext>(sp => sp.GetRequiredService<TContext>());

        // Options (non-secret) — floor-validated at startup, fail-closed.
        var section = o.SettingsSection;
        services.AddOptions<AuthCryptoOptions>().Bind(config.GetSection($"{section}:Crypto"))
            .Validate(c => { c.ValidateOrThrow(); return true; }, "Invalid AuthCryptoOptions").ValidateOnStart();
        services.AddOptions<AuthPolicyOptions>().Bind(config.GetSection($"{section}:Policy"))
            .Validate(c => { c.ValidateOrThrow(); return true; }, "Invalid AuthPolicyOptions").ValidateOnStart();
        services.AddOptions<MfaOptions>().Bind(config.GetSection($"{section}:Mfa"))
            .Validate(c => { c.ValidateOrThrow(); return true; }, "Invalid MfaOptions").ValidateOnStart();
        services.AddOptions<AuthSessionOptions>().Bind(config.GetSection($"{section}:Session"))
            .Validate(c => { c.ValidateOrThrow(); return true; }, "Invalid AuthSessionOptions").ValidateOnStart();
        services.AddOptions<AuthResetOptions>().Bind(config.GetSection($"{section}:Reset"))
            .Validate(c => { c.ValidateOrThrow(); return true; }, "Invalid AuthResetOptions").ValidateOnStart();
        var session = config.GetSection($"{section}:Session").Get<AuthSessionOptions>() ?? new AuthSessionOptions();
        var mfaOptions = config.GetSection($"{section}:Mfa").Get<MfaOptions>() ?? new MfaOptions();
        var policyOptions = config.GetSection($"{section}:Policy").Get<AuthPolicyOptions>() ?? new AuthPolicyOptions();
        services.AddSingleton(PasswordPolicyDescriptor.From(policyOptions));   // UI-facing policy description

        services.TryAddSingleton(TimeProvider.System);

        // Crypto + secrets (fail-closed; hasher precomputes a decoy at construction).
        services.TryAddSingleton<IAuthSecrets, ConfigAuthSecrets>();
        services.TryAddSingleton<IPasswordHasher, Argon2idPasswordHasher>();
        services.TryAddSingleton<ITotpService, TotpService>();
        services.TryAddSingleton<IAuthAuditWriter, AuthAuditWriter>();

        // Per-request services.
        services.AddScoped<IUserStore, UserStore>();
        services.AddScoped<IAccountLockoutService, AccountLockoutService>();
        services.AddScoped<IPasswordPolicy, PasswordPolicy>();
        services.AddScoped<IAuthenticationService, AuthenticationService>();
        services.AddScoped<IMfaEnrollmentService, MfaEnrollmentService>();
        services.AddScoped<IPasswordChangeService, PasswordChangeService>();
        services.AddScoped<IPasswordResetService, PasswordResetService>();
        services.AddScoped<IUserAdminService, UserAdminService>();
        services.AddScoped<AuthBootstrapper>();

        services.AddHttpClient(AuthPolicyOptions.HibpHttpClient, c =>
        {
            c.DefaultRequestHeaders.UserAgent.ParseAdd("MindAttic.Authentication");
            c.Timeout = TimeSpan.FromSeconds(10);
        });

        services.AddHttpContextAccessor();

        // Data Protection — per-app isolated key ring. Dev → file system; prod → host-supplied (Blob+KV),
        // fail-closed if absent so cookies are never protected with an ephemeral in-memory key.
        var dp = services.AddDataProtection()
            .SetApplicationName($"MindAttic.Auth:{o.AppName}")
            .SetDefaultKeyLifetime(TimeSpan.FromDays(90));
        if (o.IsProduction)
        {
            if (o.ConfigureDataProtection is null)
                throw new InvalidOperationException(
                    "MindAttic.Authentication: in production you must supply ConfigureDataProtection " +
                    "(persist + protect the Data Protection key ring via Azure Blob + Key Vault). Fail-closed.");
            o.ConfigureDataProtection(dp);
        }
        else
        {
            var path = o.DevKeyRingPath ?? Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                "MindAttic", "DataProtection", o.AppName);
            Directory.CreateDirectory(path);
            dp.PersistKeysToFileSystem(new DirectoryInfo(path));
            o.ConfigureDataProtection?.Invoke(dp);
        }

        // Cookie schemes.
        services.AddAuthentication(MaSchemes.Cookie)
            .AddCookie(MaSchemes.Cookie, c =>
            {
                c.Cookie.Name = "__Host-MindAttic.Auth";
                c.Cookie.HttpOnly = true;
                c.Cookie.SecurePolicy = CookieSecurePolicy.Always;
                c.Cookie.SameSite = SameSiteMode.Lax;
                c.Cookie.Path = "/";
                c.ExpireTimeSpan = session.AbsoluteTimeout;
                c.SlidingExpiration = false;
                c.LoginPath = "/login";
                c.LogoutPath = "/_ma-auth/logout";
                c.AccessDeniedPath = "/";
                c.Events.OnValidatePrincipal = CookieValidation.ValidateAsync;
            })
            .AddCookie(MaSchemes.MfaPending, c =>
            {
                c.Cookie.Name = "__Host-MindAttic.MfaPending";
                c.Cookie.HttpOnly = true;
                c.Cookie.SecurePolicy = CookieSecurePolicy.Always;
                c.Cookie.SameSite = SameSiteMode.Lax;
                c.Cookie.Path = "/";
                c.ExpireTimeSpan = TimeSpan.FromMinutes(5);
                c.SlidingExpiration = false;
            });

        // Authorization — canonical Admin policy (role + MFA), plus app extensions.
        // Admin policy: role + (MFA step-up, only when MFA is required). With MFA off, Admin = role only.
        var authz = services.AddAuthorizationBuilder()
            .AddPolicy(MaPolicies.Admin, p =>
            {
                p.RequireRole(MaRoles.Admin);
                if (mfaOptions.RequireForAdmin) p.RequireClaim(MaClaims.Amr, "mfa");
            });
        o.ConfigureAdditionalPolicies?.Invoke(authz);

        // Blazor Server auth state with 1-minute revalidation.
        services.AddCascadingAuthenticationState();
        services.AddScoped<AuthenticationStateProvider, MaRevalidatingAuthenticationStateProvider>();

        // Auth email: SMTP when MindAttic:Vault:Notifications:email is complete, else the log-only
        // fallback with a loud startup warning. A host-registered IAuthEmailSender wins (TryAdd).
        // Registered after the fail-closed checks above so a throw never leaves a half-wired email stack.
        services.AddMindAtticAuthEmail(config, o.AppName);

#if MA_DEV_AUTH
        // DEV ONLY (Debug-built packages only; compiled out of Release). Reads the
        // app's .env so a consumer needs no code — just drop a .env. See DevAuthBypass.
        services.AddDevAuthBypass(config);
#endif

        return services;
    }

    /// <summary>
    /// Registers auth email delivery (called by <see cref="AddMindAtticAuthentication{TContext}"/>; public so a
    /// host that wires services by hand can call it). The choice is made when the sender is first resolved:
    /// complete SMTP settings under <see cref="AuthEmailSettings.SectionPath"/> → <see cref="SmtpAuthEmailSender"/>;
    /// otherwise <see cref="LoggingAuthEmailSender"/>. <see cref="AuthEmailStartup"/> logs which one is active
    /// and warns loudly when email will not be delivered. Every registration is TryAdd, so a host's own
    /// <see cref="IAuthEmailSender"/> (or a test's <see cref="IAuthMailTransport"/>) takes precedence.
    /// </summary>
    public static IServiceCollection AddMindAtticAuthEmail(this IServiceCollection services, IConfiguration config, string appName)
    {
        services.TryAddSingleton(_ => AuthEmailStatus.From(config));
        services.TryAddSingleton(sp => sp.GetRequiredService<AuthEmailStatus>().Settings
            ?? throw new InvalidOperationException($"Auth email SMTP settings are not configured at {AuthEmailSettings.SectionPath}."));
        services.TryAddSingleton<IAuthMailTransport>(sp => new MailKitAuthMailTransport(sp.GetRequiredService<AuthEmailSettings>()));
        services.TryAddSingleton<LoggingAuthEmailSender>();
        services.TryAddSingleton(sp => new SmtpAuthEmailSender(
            sp.GetRequiredService<IAuthMailTransport>(),
            sp.GetRequiredService<AuthEmailSettings>(),
            sp.GetRequiredService<IOptions<AuthResetOptions>>(),
            sp.GetRequiredService<Microsoft.Extensions.Logging.ILogger<SmtpAuthEmailSender>>(),
            appName));
        services.TryAddSingleton<IAuthEmailSender>(sp => sp.GetRequiredService<AuthEmailStatus>().Settings is null
            ? sp.GetRequiredService<LoggingAuthEmailSender>()
            : sp.GetRequiredService<SmtpAuthEmailSender>());
        services.TryAddEnumerable(ServiceDescriptor.Singleton<Microsoft.Extensions.Hosting.IHostedService, AuthEmailStartup>());
        // Security alerts (password changed, MFA enabled, lockout, new device, ...) go through the same sender.
        services.TryAddSingleton<IAuthSecurityAlerts, AuthSecurityAlerts>();
        return services;
    }
}
