# Configuration reference

Everything is **secure-by-default**: the only things you *must* supply are the Vault secrets and (in prod)
the Data Protection key-ring wiring. All config keys below are optional overrides with the defaults shown.

---

## Vault secrets — `MindAttic:Vault:Security:<name>` (REQUIRED)

Resolved through the fail-closed `IAuthSecrets` (a blank value throws; the app won't start). Dev:
`%APPDATA%\MindAttic\Security`. Prod: env vars / Azure Key Vault (read-only).

| Secret name | Required | What it is |
|---|---|---|
| `pepper.v1` | **yes** | ≥32 random bytes, base64. HMAC key for the password pre-hash. Different trust domain than the DB. |
| `bootstrap-token` | **yes (first run)** | ≥12-char string — the initial admin password (forced-change on first login). **Rotate immediately after seeding.** |
| `dp-kek` | dev / non-Azure prod | Key-encryption key for the dev Data Protection ring (AES). |
| `reset-token-key` | when reset enabled | HMAC key for password-reset tokens at rest. |
| `captcha-secret` | when CAPTCHA enabled | Server-side CAPTCHA verification secret. |

Pepper rotation adds `pepper.v2`, … and sets `Crypto:CurrentPepperKeyId`; older ids stay readable until
all rows re-hash. See [`OPERATIONS.md`](OPERATIONS.md).

## `MindAttic:Auth:Crypto` (`AuthCryptoOptions`)

| Key | Default | Notes |
|---|---|---|
| `MemoryKiB` | `65536` | 64 MiB. Floor 19456. |
| `Iterations` | `3` | **Calibrate on prod hardware** to ~250–500 ms/verify. Floor 2. |
| `Parallelism` | `4` | ≤ 2× physical cores. Floor 1. |
| `SaltBytes` / `HashBytes` | `16` / `32` | Floors 16 / 32. |
| `MinPasswordChars` / `MaxPasswordChars` | `12` / `128` | Max caps Argon2/HMAC input (DoS guard). |
| `CurrentPepperKeyId` | `"v1"` | New hashes use `pepper.<id>`. |
| `MaxConcurrentHashes` | `0` | `0` ⇒ `ProcessorCount`. Caps peak Argon2 RAM = N × MemoryKiB. |

Invalid values **fail startup** (`ValidateOrThrow`).

## `MindAttic:Auth:Session` (`AuthSessionOptions`)

| Key | Default |
|---|---|
| `AbsoluteTimeout` | `08:00:00` (8 h) |
| `IdleTimeout` | `00:30:00` (30 m) |
| `RevalidationInterval` | `00:01:00` (1 m) — cookie + circuit stamp recheck cadence |

## `MindAttic:Auth:Mfa` (`MfaOptions`)

| Key | Default |
|---|---|
| `Issuer` | `"MindAttic"` |
| `Digits` / `PeriodSeconds` / `WindowSteps` | `6` / `30` / `1` |
| `SecretBytes` | `20` (160-bit) |
| `RecoveryCodeCount` / `RecoveryCodeBytes` | `10` / `10` |
| `PendingEnrollmentMinutes` | `10` |
| `RequireForAdmin` | `true` |

## `MindAttic:Auth:Policy` (`AuthPolicyOptions`)

| Key | Default |
|---|---|
| `MinLength` / `MaxLength` | `12` / `128` |
| `CheckHibp` | `true` |
| `HibpRangeBaseUrl` | `https://api.pwnedpasswords.com/range/` |
| `HibpTimeoutMs` | `2000` |
| `HibpFailOpen` | `true` (offline corpus still applies; skip is audited) |
| `HistoryDepth` | `5` |

## `MindAttic:Auth:Reset` (`AuthResetOptions`)

| Key | Default | Notes |
|---|---|---|
| `PublicBaseUrl` | `""` | Absolute origin for reset links (e.g. `https://ideas.mindattic.com`); never derived from `Request.Host`. Required for reset email: the SMTP sender refuses a relative link. |
| `ResetPath` | `/account/reset` | Page the link points at; the token is appended as `?token=`. |
| `TokenTtlMinutes` | `15` | |
| `MaxEmailsPerHour` | `3` | Per account. |

## `MindAttic:Auth:Organizations` (`AuthOrganizationOptions`, opt-in)

Read only when the host calls `AddMindAtticOrganizations`; the host's configure callback runs after binding.

| Key | Default | Notes |
|---|---|---|
| `OwnerRole` | `Owner` | The protected role: only an owner (or platform/system code passing no acting role) grants, changes or removes it, and an organization keeps at least one active holder. Empty disables the protection. |
| `Roles` | `[]` | Roles an organization may assign. Empty accepts any well-formed role name (letters, digits, `.`, `_`, `-`, up to 64); set it to refuse typos. |
| `MfaRequiredRoles` | `[]` | Roles that require MFA (see docs/ORGANIZATIONS.md). |
| `MembershipClaimType` | `ma:org` | Claim type of the per-membership claim, `{organizationId:N}|{role}`. |

## `MindAttic:Auth:Organizations:Invitations` (`AuthInvitationOptions`, opt-in)

| Key | Default | Notes |
|---|---|---|
| `PublicBaseUrl` | `""` | Absolute origin for invitation links; empty falls back to `Reset:PublicBaseUrl`; invitations are refused without an absolute URL. |
| `AcceptPath` | `/account/accept-invite` | Page that renders `MaAcceptInvitation`; token appended as `?token=`. |
| `TtlHours` | `72` | Link lifetime from each send. |
| `MaxSendsPerInvitation` | `5` | First send plus resends. |
| `MinResendIntervalSeconds` | `60` | |
| `MaxInvitationsPerOrganizationPerHour` | `500` | |
| `MaxBulkRows` | `200` | Per CSV upload. |
| `AccountRole` | `User` | Library role of accounts created by accepting. |

## `MindAttic:Auth:External` (`AuthExternalOptions`, opt-in)

Read only when the host calls `AddMindAtticExternalSignIn` (M.AUTH-T131); the host's configure callback runs after binding.

| Key | Default | Notes |
|---|---|---|
| `SignUpRole` | `null` | Role of an account made by a first external sign-in. Empty: external sign-in only reaches accounts that already exist. |
| `NewUserPath` | `null` | Local page a brand-new account lands on (with `?returnUrl=`), e.g. one asking for a display name. Empty: the return URL. |
| `FailurePath` | `/login?error=external` | Where a cancelled or failed external sign-in lands. |

## External provider keys — `MindAttic:Vault:External:<provider>` (secrets, opt-in)

A provider is on only when its keys are present; otherwise it has no handler, no button and its endpoints answer 404.

| Provider | Keys | Callback URL to register with the provider |
|---|---|---|
| `google` | `clientId`, `clientSecret` (Google Cloud Console, OAuth client, Web application) | `https://<site>/_ma-auth/signin-google` |
| `facebook` | `clientId` (App ID), `clientSecret` (App Secret) | `https://<site>/_ma-auth/signin-facebook` |
| `github` | `clientId`, `clientSecret` (GitHub, Developer settings, OAuth Apps) | `https://<site>/_ma-auth/signin-github` |
| `amazon` | `clientId`, `clientSecret` (Login with Amazon console, Security Profile, Web Settings; add the site's origin to Allowed Origins) | `https://<site>/_ma-auth/signin-amazon` (Allowed Return URLs) |
| `steam` | `enabled` = `true`; optional `apiKey` (Steam Web API key, adds the Steam name) | none: Steam OpenID returns to `https://<site>/_ma-auth/signin-steam` and needs no registration |

## Auth email — `MindAttic:Vault:Notifications:email` (optional)

MindAttic.Vault `Notifications` format, shared with MindAttic.Psst. Dev: `%APPDATA%\MindAttic\Notifications\providers.json`.
Prod: `MindAttic__Vault__Notifications__email__<key>` app settings or Key Vault references. Never appsettings/git.

| Key | Required | Notes |
|---|---|---|
| `smtpHost` | yes | |
| `smtpPort` | no | Default `587`. `465` = implicit TLS; every other port requires STARTTLS. |
| `username` / `password` | yes | SMTP login. The password is never logged. |
| `from` | yes | `addr@example.com` or `Name <addr@example.com>`. |

All required keys present ⇒ mail is delivered (`SmtpAuthEmailSender`). None ⇒ log-only fallback with a startup
warning. Some ⇒ the same fallback, and the warning names the missing keys.

## Host code options (`MindAtticAuthOptions`, set in `AddMindAtticAuthentication`)

| Member | Default | Notes |
|---|---|---|
| `AppName` | `"App"` | Per-app Data-Protection isolation. Set per app (`"Ideas"`, `"Prose"`, `"Tutor"`). |
| `IsProduction` | `false` | `true` ⇒ requires `ConfigureDataProtection` (fail-closed). |
| `ConfigureDataProtection` | — | PROD: persist + protect the key ring (Azure Blob + Key Vault). |
| `DevKeyRingPath` | `%APPDATA%\MindAttic\DataProtection\{AppName}` | Dev key ring location. |
| `ConfigureAdditionalPolicies` | — | App-specific authorization policies (never redefine `MaPolicies.Admin`). |

## Connection string

The library does **not** own a connection string — it operates over the app's `DbContext`. Configure your
context's connection as you already do (Vault/`IConfiguration`/env). The `auth` schema is created by your
app's EF migration.

## Example `appsettings.json`

```jsonc
{
  "MindAttic": {
    "Auth": {
      "Crypto":  { "Iterations": 3, "CurrentPepperKeyId": "v1" },
      "Session": { "AbsoluteTimeout": "08:00:00", "IdleTimeout": "00:30:00" },
      "Mfa":     { "Issuer": "MindAttic Ideas" },
      "Policy":  { "CheckHibp": true }
    }
    // Vault:Security:* secrets come from %APPDATA% (dev) or Key Vault/env (prod), never appsettings/git.
  }
}
```
