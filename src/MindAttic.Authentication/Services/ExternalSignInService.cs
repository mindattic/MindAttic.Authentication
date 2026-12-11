using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using MindAttic.Authentication.Crypto;
using MindAttic.Authentication.Data;
using MindAttic.Authentication.Entities;
using MindAttic.Authentication.Options;

namespace MindAttic.Authentication.Services;

/// <summary>Who an outside provider says signed in. <see cref="ProviderKey"/> is the provider's own stable user id.</summary>
public sealed record ExternalIdentity(string Provider, string ProviderKey, string? Email, bool EmailVerified, string? Name);

/// <summary>The sign-in step's outcome, plus whether the account was created just now (the app may ask for a profile).</summary>
public sealed record ExternalSignInResult(LoginResult Login, bool IsNewAccount = false)
{
    public static readonly ExternalSignInResult Failed = new(LoginResult.Failed);
}

public interface IExternalSignInService
{
    Task<ExternalSignInResult> SignInAsync(ExternalIdentity identity, string sourceIp, string userAgent, CancellationToken ct = default);
}

/// <summary>
/// External sign-in (M.AUTH-T131), the same footing as a password: it ends in the same session row, claims, MFA
/// step-up and audit entries as <see cref="AuthenticationService.LoginAsync"/>. The account is found by its stored link
/// (provider + provider key); failing that, by an address the provider has verified, which links that account; failing
/// that, a new account is made when the host allows sign-up (<see cref="AuthExternalOptions.SignUpRole"/>), with the
/// verified address if there is one (Steam never gives one). A new account gets a random password nobody knows, so a
/// password can later be set through reset once it has an address.
/// </summary>
public sealed class ExternalSignInService(
    IExternalLoginDataContext db,
    IPasswordHasher hasher,
    IAuthAuditWriter audit,
    IOptions<AuthSessionOptions> sessionOptions,
    IOptions<AuthExternalOptions> externalOptions,
    TimeProvider clock,
    IAuthSecurityAlerts? alerts = null) : IExternalSignInService
{
    public async Task<ExternalSignInResult> SignInAsync(ExternalIdentity identity, string sourceIp, string userAgent, CancellationToken ct = default)
    {
        var now = clock.GetUtcNow().UtcDateTime;
        var provider = (identity.Provider ?? "").Trim().ToLowerInvariant();
        var key = (identity.ProviderKey ?? "").Trim();
        var label = $"{provider}:{key}";
        if (provider.Length is 0 or > 32 || key.Length is 0 or > 256) return await FailAsync(AuthReasonCode.UnknownUser, null, label, sourceIp, userAgent, ct);

        var link = await db.AuthExternalLogins.FirstOrDefaultAsync(l => l.Provider == provider && l.ProviderKey == key, ct);
        AuthUser? user;
        var isNew = false;
        if (link is not null)
        {
            user = await db.AuthUsers.FirstOrDefaultAsync(u => u.Id == link.UserId, ct);
        }
        else
        {
            // No link yet. Only an address the provider vouches for can find an existing account (and is kept on a new
            // one); an unverified or missing address (Steam gives none) can still make a new account, without an address.
            var email = identity.Email?.Trim();
            var verified = identity.EmailVerified && !string.IsNullOrEmpty(email) && email.Length <= 256 && email.Contains('@');
            if (!verified) email = null;
            var normalized = email?.Normalize(NormalizationForm.FormKC).ToUpperInvariant();
            user = null;
            if (normalized is not null)
            {
                var matches = await db.AuthUsers.Where(u => u.NormalizedEmail == normalized).Take(2).ToListAsync(ct);
                if (matches.Count > 1) return await FailAsync(AuthReasonCode.UnknownUser, null, label, sourceIp, userAgent, ct);
                user = matches.SingleOrDefault();
            }

            if (user is null)
            {
                var role = externalOptions.Value.SignUpRole;
                if (string.IsNullOrWhiteSpace(role)) return await FailAsync(AuthReasonCode.UnknownUser, null, label, sourceIp, userAgent, ct);
                var userNameRaw = email ?? $"{provider}-{key}";
                var userName = IUserStore.Normalize(userNameRaw);
                if (await db.AuthUsers.AnyAsync(u => u.NormalizedUserName == userName, ct))
                    return await FailAsync(AuthReasonCode.UnknownUser, null, label, sourceIp, userAgent, ct);
                var hash = hasher.Hash(Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)));
                user = new AuthUser
                {
                    UserName = userNameRaw, NormalizedUserName = userName,
                    Email = email, NormalizedEmail = normalized, EmailVerified = email is not null,
                    PasswordHash = hash.Phc, PasswordPepperKeyId = hash.PepperKeyId, PasswordUpdatedUtc = now,
                    Role = role, MustChangePassword = false, IsActive = true, CreatedUtc = now,
                };
                db.AuthUsers.Add(user);
                isNew = true;
            }
            else if (!user.IsActive)
            {
                return await FailAsync(AuthReasonCode.Disabled, user.Id, label, sourceIp, userAgent, ct);
            }
            else if (await db.AuthExternalLogins.AnyAsync(l => l.UserId == user.Id && l.Provider == provider, ct))
            {
                // The account already has a different identity at this provider: never swap it silently.
                return await FailAsync(AuthReasonCode.UnknownUser, user.Id, label, sourceIp, userAgent, ct);
            }
            else
            {
                if (!user.EmailVerified)
                {
                    // Nobody had proved this address before: whoever made the account may not own it (pre-account
                    // takeover). The provider has just proved who does, so the old password and every session end here.
                    var fresh = hasher.Hash(Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)));
                    user.PasswordHash = fresh.Phc;
                    user.PasswordPepperKeyId = fresh.PepperKeyId;
                    user.LegacyHashScheme = null;
                    user.PasswordUpdatedUtc = now;
                    user.SecurityStamp = Guid.NewGuid().ToString("N");
                }
                user.EmailVerified = true;   // the provider has just vouched for this address
            }

            link = new AuthExternalLogin { UserId = user.Id, Provider = provider, ProviderKey = key, Email = email, CreatedUtc = now };
            db.AuthExternalLogins.Add(link);
        }

        if (user is null || !user.IsActive) return await FailAsync(AuthReasonCode.Disabled, user?.Id, label, sourceIp, userAgent, ct);

        link.LastUsedUtc = now;
        user.LastLoginUtc = now;
        try { await db.SaveChangesAsync(ct); }
        catch (DbUpdateException)
        {
            // A second tab won the race to link or create: let this attempt fail cleanly; trying again finds the link.
            return await FailAsync(AuthReasonCode.UnknownUser, null, label, sourceIp, userAgent, ct);
        }
        if (isNew) await audit.WriteAsync(new AuthAuditEntry(AuthEventType.Register, AuthOutcome.Success, AuthReasonCode.Ok, user.Id, label), ct);

        if (user.MfaEnabled)
        {
            await audit.WriteAsync(new AuthAuditEntry(AuthEventType.Login, AuthOutcome.StepUpRequired, AuthReasonCode.MfaRequired,
                user.Id, label, label, sourceIp, userAgent), ct);
            return new ExternalSignInResult(new LoginResult(LoginStatus.MfaRequired, user.Id), isNew);
        }

        var sid = await AuthenticationService.CreateSessionAsync(db, sessionOptions.Value, alerts, user, sourceIp, userAgent, now, ct);
        await audit.WriteAsync(new AuthAuditEntry(AuthEventType.Login, AuthOutcome.Success, AuthReasonCode.Ok,
            user.Id, label, label, sourceIp, userAgent), ct);
        return new ExternalSignInResult(new LoginResult(LoginStatus.Success, user.Id, AuthenticationService.BuildClaims(user, sid, ["ext", provider])), isNew);
    }

    private async Task<ExternalSignInResult> FailAsync(AuthReasonCode reason, Guid? userId, string label, string ip, string ua, CancellationToken ct)
    {
        await audit.WriteAsync(new AuthAuditEntry(AuthEventType.Login, AuthOutcome.Failure, reason, userId, label, label, ip, ua), ct);
        return ExternalSignInResult.Failed;
    }
}
