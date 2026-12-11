# Integrating MindAttic.Authentication into an app

A consuming app keeps its own `DbContext`, connection string, and deployment. It gains hardened auth by
(1) referencing the package, (2) implementing `IAuthDataContext` on its `DbContext`, (3) wiring DI +
middleware + endpoints, (4) adding login/MFA/account pages, and (5) provisioning Vault secrets.

> Every consuming app (today MindAttic.Ideas, IdiotProof, Prose and Tutor) is a **separate trust boundary** —
> each picks a unique `AppName`, so a cookie from one app can never authenticate to another.

---

## 1. Reference the package

`nuget.config` must include the local feed:

```xml
<add key="LocalNuGet" value="C:\LocalNuGet" />
```
```xml
<PackageReference Include="MindAttic.Authentication" Version="6.0.0" />
<PackageReference Include="MindAttic.Vault" Version="5.0.0" />   <!-- only if the host fills config through Vault; the library itself does not depend on it -->
```

## 2. Implement `IAuthDataContext` on your DbContext

```csharp
using MindAttic.Authentication.Data;
using MindAttic.Authentication.Entities;

public sealed class AppDbContext(DbContextOptions<AppDbContext> o) : DbContext(o), IAuthDataContext
{
    // ... your app's DbSets ...
    public DbSet<AuthUser> AuthUsers => Set<AuthUser>();
    public DbSet<AuthUserMfa> AuthUserMfa => Set<AuthUserMfa>();
    public DbSet<AuthRecoveryCode> AuthRecoveryCodes => Set<AuthRecoveryCode>();
    public DbSet<AuthSession> AuthSessions => Set<AuthSession>();
    public DbSet<AuthLoginThrottle> AuthLoginThrottles => Set<AuthLoginThrottle>();
    public DbSet<AuthAuditLog> AuthAuditLog => Set<AuthAuditLog>();
    public DbSet<AuthPasswordHistory> AuthPasswordHistory => Set<AuthPasswordHistory>();
    public DbSet<AuthPasswordResetToken> AuthPasswordResetTokens => Set<AuthPasswordResetToken>();

    protected override void OnModelCreating(ModelBuilder b)
    {
        base.OnModelCreating(b);
        // ... your app's config ...
        b.ApplyMindAtticAuthConfiguration();   // tables in the isolated `auth` schema
    }
}
```
Then `dotnet ef migrations add AddMindAtticAuth` and deploy the migration (the `auth` schema is created
alongside your existing tables; no FKs cross into app tables).

## 3. Wire DI + middleware + endpoints (`Program.cs`)

```csharp
builder.Configuration.AddMindAtticVaultFiles().AddEnvironmentVariables();
builder.Services.AddMindAtticVault(builder.Configuration);

builder.Services.AddDbContextFactory<AppDbContext>(o => o.UseSqlServer(conn));   // your existing setup
builder.Services.AddScoped<AppDbContext>(sp => sp.GetRequiredService<IDbContextFactory<AppDbContext>>().CreateDbContext());

builder.Services.AddMindAtticAuthentication<AppDbContext>(builder.Configuration, o =>
{
    o.AppName       = "Ideas";                       // per-app trust boundary
    o.IsProduction  = !builder.Environment.IsDevelopment();
    o.ConfigureDataProtection = dp =>                // PROD only — fail-closed if omitted in prod
    {
        dp.PersistKeysToAzureBlobStorage(blobUri, cred)
          .ProtectKeysWithAzureKeyVault(kvKeyUri, cred);
    };
    // o.ConfigureAdditionalPolicies = ab => ab.AddPolicy("MyPolicy", p => ...);
});

builder.Services.AddRazorComponents().AddInteractiveServerComponents();

var app = builder.Build();

using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
    await db.Database.MigrateAsync();
    await scope.ServiceProvider.GetRequiredService<AuthBootstrapper>().SeedAdminAsync();   // needs Vault bootstrap-token
}

app.UseForwardedHeaders();                 // configure KnownProxies/KnownNetworks (security-critical)
app.UseMindAtticAuthentication();          // authn → authz → scoped CSP nonce
app.UseAntiforgery();
app.MapMindAtticAuthEndpoints();           // /_ma-auth/*
app.MapRazorComponents<App>().AddInteractiveServerRenderMode();
app.Run();
```

## 4. Add the pages

```razor
@* /login *@
@page "/login"
@inject NavigationManager Nav
<MaLogin ReturnUrl="@_returnUrl" Error="@_error" />
@code {
    string? _returnUrl; bool _error;
    protected override void OnParametersSet() {
        var q = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(new Uri(Nav.Uri).Query);
        _returnUrl = q.TryGetValue("returnUrl", out var r) ? r.ToString() : null;
        _error = q.ContainsKey("error");
    }
}
```
Add `/mfa` (`<MaMfaChallenge/>`), `/account/change-password` (`<MaChangePassword/>`), and
`/account/mfa/setup` (`<MaMfaSetup/>`, rendered `@rendermode InteractiveServer`). For self-service reset, add an
anonymous static page at `/forgot-password` hosting `<MaForgotPassword/>` (link it from `/login`) and one at the
`ResetPath` (default `/account/reset`) hosting `<MaResetPassword Token="@Token" Error="@(Error == 1)"/>` with
`Token`/`Error` bound by `[SupplyParameterFromQuery]`; show `?reset=sent` / `?reset=ok` on `/login`; and set
`MindAttic:Auth:Reset:PublicBaseUrl` to the app's public https origin. Protect admin pages with
`@attribute [Authorize(Policy = MaPolicies.Admin)]` (role **+** MFA).

## 5. Email channel

`AddMindAtticAuthentication` registers auth email for you; there is no code to write. It reads SMTP settings
in the MindAttic.Vault `Notifications` format (the same shape MindAttic.Psst uses):

```
MindAttic:Vault:Notifications:email:smtpHost / smtpPort / username / password / from
MindAttic:Auth:Reset:PublicBaseUrl      e.g. https://ideas.mindattic.com  (reset links must be absolute)
```

- **Dev:** `%APPDATA%\MindAttic\Notifications\providers.json` — include `"Notifications"` in the
  `AddMindAtticVaultFiles` bucket list if you pass one (it is in Vault's default list).
- **Prod:** app settings `MindAttic__Vault__Notifications__email__smtpHost` (etc.), or Key Vault references.

All five SMTP fields present ⇒ `SmtpAuthEmailSender` (queued, MailKit, TLS required). Anything less ⇒ the
log-only `LoggingAuthEmailSender`, and a startup **warning** says email will not be delivered and names any
missing field. Register your own `IAuthEmailSender` to override either. See [`OPERATIONS.md`](OPERATIONS.md#5-email-password-reset--security-alerts).

## 6. Provision secrets

Before first run, provision the Vault `Security` bucket: `pepper.v1`, `bootstrap-token` (and prod
`dp-kek`/`reset-token-key`). See [`OPERATIONS.md`](OPERATIONS.md). The hasher and bootstrap are
**fail-closed** — the app will not start without them.

## 7. Migrating existing users

Run a one-time data migration mapping your old user rows → `AuthUser`, carrying the old hash with
`LegacyHashScheme = "bcrypt"` (or `"sha256"`), so they upgrade to Argon2id+pepper on next login. Force a
reset for any known-bad/hardcoded/dormant accounts. Map your old admin role onto `MaRoles.Admin` (the one
canonical admin role name; the library has no option to rename it).

## 8. Optional: Google, Facebook, GitHub, Amazon and Steam sign-in

External sign-in (M.AUTH-T131) puts each provider on the same footing as a password: it ends in the same session row,
claims (`amr` = `ext` and the provider name), MFA step-up and audit entries.

1. Have the DbContext implement `IExternalLoginDataContext` (`DbSet<AuthExternalLogin> AuthExternalLogins`), apply
   `ApplyMindAtticAuthConfiguration(externalLogins: true)` and add a migration (table `auth.AuthExternalLogins`,
   fingerprint `AuthModel.ExternalLoginModelFingerprint`).
2. After `AddMindAtticAuthentication`, call
   `builder.Services.AddMindAtticExternalSignIn<AppDbContext>(builder.Configuration, o => { o.SignUpRole = "User"; o.NewUserPath = "/welcome"; });`
   `MapMindAtticAuthEndpoints` already maps `/_ma-auth/external/{provider}` and `/_ma-auth/external/done`.
3. Put `<MaExternalSignIn ReturnUrl="@ReturnUrl" />` on the sign-in (and sign-up) page. It renders one same-size
   button per switched-on provider and nothing when none is on. Each button is also its own component for use alone:
   `<MaGoogleButton />`, `<MaFacebookButton />`, `<MaGitHubButton />`, `<MaAmazonButton />`, `<MaSteamButton />` (or `<MaProviderButton
   Provider="google" />`): the provider's 32x32 logo (Simple Icons, CC0, in `currentColor`) with "Sign in with Google" to
   its right; `Label` changes the words before the name (null: the name alone) and `Class` adds the host's classes (M.AUTH-T135). Style `.ma-ext`,
   `.ma-ext-icon` and `.ma-ext-google`, `-facebook`, `-github`, `-amazon`, `-steam`.
4. Optionally, `<MaLoginModal ButtonClass="btn" />` puts a sign-in button anywhere (a header, say) that opens a popup
   with the provider buttons above the email-and-password form (M.AUTH-T134). It is an HTML popover, so it needs no
   JavaScript; it uses MindAttic.Components' Modal classes (`ma-modal__dialog`, `__header`, `__title`, `__close`,
   `__footer`); style its container `.ma-login-pop` and `.ma-login-pop::backdrop`. Footer links go in its child content.
   Pass the app's own sign-up form as `<SignUp>` and the popup gains a "Create an account" panel (provider buttons over
   that form) with links to switch between the two.
5. Optionally, `<MaLinkedSignIns ButtonClass="btn" />` on the account page lists each switched-on provider with Link or
   Unlink (M.AUTH-T137). Link is a POST (`/_ma-auth/external/{provider}/link`, antiforgery) that runs the provider
   round-trip and attaches that identity to the signed-in account, so a provider with no address (Steam), or one under
   a different address, can sign in to an existing account. It comes back with `?linked={provider}`, or
   `?link_error=elsewhere` (that identity already signs in to another account), `taken` (the account already has a
   different identity there) or `failed`. Unlink (`/unlink`) answers `?unlinked={provider}`, or `?link_error=last` when
   it would leave an account with no address and no other linked identity, i.e. no way back in.
6. Add the provider keys (CONFIGURATION.md, "External provider keys") and register each callback URL with its provider.

How an identity finds its account: first by its stored link (provider + the provider's own stable user id, never the
address); else by an address the provider has verified, which links that account; else, when `SignUpRole` is set, a
new account is made, keeping the address only if verified (Steam gives none; Amazon's is never treated as verified, since Amazon doesn't say). A new account has a random password no
one knows, so the owner can set one later through reset once it has an address. An account holds at most one identity
per provider; no provider token is stored. Deleting the account deletes its links (cascade).

