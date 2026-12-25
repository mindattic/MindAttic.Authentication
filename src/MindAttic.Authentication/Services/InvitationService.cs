using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using MimeKit;
using MindAttic.Authentication.Crypto;
using MindAttic.Authentication.Data;
using MindAttic.Authentication.Entities;
using MindAttic.Authentication.Internal;
using MindAttic.Authentication.Options;
using MindAttic.Authentication.Secrets;

namespace MindAttic.Authentication.Services;

public enum InvitationStatus { Pending, Accepted, Revoked, Expired }

public sealed record InvitationSummary(Guid Id, string Email, string Role, InvitationStatus Status,
    DateTime CreatedUtc, DateTime ExpiresUtc, DateTime LastSentUtc, int SendCount);

public sealed record InviteResult(bool Ok, string Message, Guid? InvitationId = null);

/// <summary>One CSV row's outcome. The message never says whether the address already has an account.</summary>
public sealed record BulkInviteRow(int Line, string Email, bool Ok, string Message);

public sealed record BulkInviteResult(IReadOnlyList<BulkInviteRow> Rows)
{
    public int Invited => Rows.Count(r => r.Ok);
}

/// <summary>What the accept page may show a holder of a valid link.</summary>
public sealed record InvitationPreview(string OrganizationName, string Role, string Email, bool AccountExists, bool MfaRequired);

public sealed record AcceptInviteResult(bool Ok, string? Error)
{
    public const string Generic = "This invitation is invalid or has expired, or the details were rejected.";
    public static AcceptInviteResult Success { get; } = new(true, null);
    public static AcceptInviteResult Fail(string? error = null) => new(false, error ?? Generic);
    /// <summary>True when <see cref="Error"/> is the host's own message (<see cref="IInvitationAcceptGate"/>), which the accept page shows.</summary>
    public bool RefusedByHost { get; init; }
}

/// <summary>
/// Email invitations to an organization (M.AUTH-T35). Tokens are 256-bit CSPRNG, single-use, expiring, and stored only as an
/// HMAC-SHA256 (Vault key, domain-separated from reset tokens). The caller's authorization decides who may invite; this service
/// enforces role validity, owner protection, caps and audit. Creating or re-sending an invitation reports the same outcome whether
/// or not the address already has an account (the inviter learns nothing about outside accounts); the accept side answers every
/// failure with one generic message and, like the reset flow, never signs the invitee in. The one exception is a refusal by the
/// host's own <see cref="IInvitationAcceptGate"/>, whose message reaches only the holder of a valid link.
/// </summary>
public interface IInvitationService
{
    Task<InviteResult> InviteAsync(Guid organizationId, string email, string role, Guid? invitedByUserId = null, string? actingRole = null, CancellationToken ct = default);
    /// <summary>Rows of <c>email[,role]</c>; an optional header row; blank and '#' lines skipped. Rows without a role use <paramref name="defaultRole"/>.</summary>
    Task<BulkInviteResult> InviteBulkCsvAsync(Guid organizationId, string csv, string defaultRole, Guid? invitedByUserId = null, string? actingRole = null, CancellationToken ct = default);
    /// <summary>Issues a fresh token (the old link stops working) and re-sends, within the per-invitation caps.</summary>
    Task<InviteResult> ResendAsync(Guid organizationId, Guid invitationId, Guid? actorUserId = null, CancellationToken ct = default);
    Task<InviteResult> RevokeAsync(Guid organizationId, Guid invitationId, Guid? actorUserId = null, CancellationToken ct = default);
    Task<IReadOnlyList<InvitationSummary>> ListAsync(Guid organizationId, CancellationToken ct = default);

    /// <summary>Null unless the token is a live invitation.</summary>
    Task<InvitationPreview?> PreviewAsync(string token, CancellationToken ct = default);
    /// <summary>The invitee has no account: creates it with the chosen password (and flags MFA enrollment when the role requires it) and the membership. No sign-in.</summary>
    Task<AcceptInviteResult> AcceptAsync(string token, string? userName, string password, string sourceIp, string userAgent, CancellationToken ct = default);
    /// <summary>The invitee already has an account (the signed-in user, whose email must match the invitation): adds the membership.</summary>
    Task<AcceptInviteResult> AcceptExistingAsync(string token, Guid signedInUserId, string sourceIp, string userAgent, CancellationToken ct = default);
}

public sealed class InvitationService(
    IOrganizationDataContext db,
    IPasswordHasher hasher,
    IPasswordPolicy policy,
    IAuthSecrets secrets,
    IAuthEmailSender email,
    IAuthAuditWriter audit,
    IOptions<AuthOrganizationOptions> orgOptions,
    IOptions<AuthInvitationOptions> inviteOptions,
    IOptions<AuthResetOptions> resetOptions,
    TimeProvider clock,
    ILogger<InvitationService> logger,
    IInvitationAcceptGate? acceptGate = null) : IInvitationService
{
    private readonly AuthOrganizationOptions _org = orgOptions.Value;
    private readonly AuthInvitationOptions _o = inviteOptions.Value;

    // ---- inviting ---------------------------------------------------------------------------------------------

    public async Task<InviteResult> InviteAsync(Guid organizationId, string email, string role, Guid? invitedByUserId = null, string? actingRole = null, CancellationToken ct = default)
    {
        if (BaseUrl() is null) return new(false, "Invitations are not configured (no absolute public base URL).");
        var roleError = _org.ValidateRole(role);
        if (roleError is not null) return new(false, roleError);
        if (_org.IsOwnerRole(role) && actingRole is not null && !_org.IsOwnerRole(actingRole)) return new(false, "Only an owner can invite another owner.");
        if (!TryNormalizeEmail(email, out var address, out var normalized)) return new(false, "That is not a valid email address.");

        var org = await db.AuthOrganizations.AsNoTracking().FirstOrDefaultAsync(o => o.Id == organizationId && o.IsActive, ct);
        if (org is null) return new(false, "That organization does not exist.");

        var now = clock.GetUtcNow().UtcDateTime;
        var since = now.AddHours(-1);
        if (await db.AuthInvitations.CountAsync(i => i.OrganizationId == organizationId && i.CreatedUtc >= since, ct) >= _o.MaxInvitationsPerOrganizationPerHour)
            return new(false, "Too many invitations were sent recently. Try again later.");

        // Already a member of THIS organization (its own admin may know that): nothing to invite.
        if (await (from m in db.AuthMemberships
                   join u in db.AuthUsers on m.UserId equals u.Id
                   where m.OrganizationId == organizationId && m.IsActive && u.NormalizedEmail == normalized
                   select m.Id).AnyAsync(ct))
            return new(false, "That person is already a member.");

        var pending = await db.AuthInvitations.FirstOrDefaultAsync(i => i.OrganizationId == organizationId && i.NormalizedEmail == normalized
            && i.ConsumedUtc == null && i.RevokedUtc == null && i.ExpiresUtc > now, ct);
        if (pending is not null)
        {
            // Inviting again is a resend, with the same caps; a new role replaces the old one.
            return await SendAsync(pending, org, invitedByUserId, now, "invite.resend", ct, role);
        }

        var invitation = new AuthInvitation
        {
            OrganizationId = organizationId, Email = address, NormalizedEmail = normalized, Role = role,
            InvitedByUserId = invitedByUserId, CreatedUtc = now, ExpiresUtc = now.AddHours(_o.TtlHours), LastSentUtc = DateTime.MinValue,
        };
        db.AuthInvitations.Add(invitation);
        return await SendAsync(invitation, org, invitedByUserId, now, "invite.create", ct);
    }

    public async Task<BulkInviteResult> InviteBulkCsvAsync(Guid organizationId, string csv, string defaultRole, Guid? invitedByUserId = null, string? actingRole = null, CancellationToken ct = default)
    {
        var rows = new List<BulkInviteRow>();
        var lines = (csv ?? "").Split('\n').Select((text, i) => (Line: i + 1, Text: text.Trim().TrimEnd('\r'))).Where(l => l.Text.Length > 0 && !l.Text.StartsWith('#')).ToList();
        if (lines.Count > 0 && Cells(lines[0].Text) is { } first && !first[0].Contains('@') && first[0].Equals("email", StringComparison.OrdinalIgnoreCase))
            lines.RemoveAt(0);
        if (lines.Count > _o.MaxBulkRows)
            return new([new BulkInviteRow(0, "", false, $"At most {_o.MaxBulkRows} rows per upload.")]);

        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var (line, text) in lines)
        {
            ct.ThrowIfCancellationRequested();
            var cells = Cells(text);
            var address = cells[0];
            var role = cells.Length > 1 && cells[1].Length > 0 ? cells[1] : defaultRole;
            if (!seen.Add(AuthKeys.NormalizeAccount(address))) { rows.Add(new(line, address, false, "Listed more than once.")); continue; }
            var r = await InviteAsync(organizationId, address, role, invitedByUserId, actingRole, ct);
            rows.Add(new(line, address, r.Ok, r.Message));
        }
        return new(rows);
    }

    private static string[] Cells(string line) => line.Split(',', ';').Select(c => c.Trim().Trim('"').Trim()).ToArray();

    public async Task<InviteResult> ResendAsync(Guid organizationId, Guid invitationId, Guid? actorUserId = null, CancellationToken ct = default)
    {
        if (BaseUrl() is null) return new(false, "Invitations are not configured (no absolute public base URL).");
        var now = clock.GetUtcNow().UtcDateTime;
        var inv = await db.AuthInvitations.FirstOrDefaultAsync(i => i.Id == invitationId && i.OrganizationId == organizationId, ct);
        if (inv is null || inv.ConsumedUtc is not null || inv.RevokedUtc is not null) return new(false, "That invitation is not pending.");
        var org = await db.AuthOrganizations.AsNoTracking().FirstOrDefaultAsync(o => o.Id == organizationId && o.IsActive, ct);
        if (org is null) return new(false, "That organization does not exist.");
        return await SendAsync(inv, org, actorUserId, now, "invite.resend", ct);
    }

    /// <summary>Applies the caps, mints a fresh token (replacing the old hash), saves, audits and emails. Expired but unused invitations may be re-sent.</summary>
    private async Task<InviteResult> SendAsync(AuthInvitation inv, AuthOrganization org, Guid? actor, DateTime now, string action, CancellationToken ct, string? newRole = null)
    {
        var isNew = inv.SendCount == 0;
        if (inv.SendCount >= _o.MaxSendsPerInvitation) { Detach(inv, isNew); return new(false, "This invitation was sent too many times. Revoke it and invite again."); }
        if (!isNew && (now - inv.LastSentUtc).TotalSeconds < _o.MinResendIntervalSeconds) { Detach(inv, isNew); return new(false, "It was just sent. Wait a minute before sending it again."); }

        if (newRole is not null) inv.Role = newRole;
        var token = Base64Url(RandomNumberGenerator.GetBytes(32));   // 256-bit
        inv.TokenHash = HashToken(token);
        inv.ExpiresUtc = now.AddHours(_o.TtlHours);
        inv.LastSentUtc = now;
        inv.SendCount++;
        db.AuthOrganizationAudit.Add(new AuthOrganizationAudit
        {
            TimestampUtc = now, OrganizationId = inv.OrganizationId, ActorUserId = actor, Action = action,
            Detail = $"{SmtpAuthEmailSender.Mask(inv.Email)} as {inv.Role}",
        });
        await db.SaveChangesAsync(ct);

        var link = $"{BaseUrl()!.TrimEnd('/')}{_o.AcceptPath}?token={Uri.EscapeDataString(token)}";
        try
        {
            await email.SendInvitationAsync(inv.Email, link, Clean(org.Name), inv.ExpiresUtc, ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogError(ex, "Invitation email to {Recipient} failed; revoking the invitation.", SmtpAuthEmailSender.Mask(inv.Email));
            inv.RevokedUtc = now;
            await db.SaveChangesAsync(ct);
            return new(false, "The invitation email could not be sent.");
        }
        return new(true, $"Invitation sent to {inv.Email}.", inv.Id);
    }

    private void Detach(AuthInvitation inv, bool isNew)
    {
        if (isNew) db.AuthInvitations.Remove(inv);   // never saved
    }

    public async Task<InviteResult> RevokeAsync(Guid organizationId, Guid invitationId, Guid? actorUserId = null, CancellationToken ct = default)
    {
        var inv = await db.AuthInvitations.FirstOrDefaultAsync(i => i.Id == invitationId && i.OrganizationId == organizationId, ct);
        if (inv is null || inv.ConsumedUtc is not null) return new(false, "That invitation is not pending.");
        if (inv.RevokedUtc is not null) return new(true, "Already revoked.", inv.Id);
        var now = clock.GetUtcNow().UtcDateTime;
        inv.RevokedUtc = now;
        db.AuthOrganizationAudit.Add(new AuthOrganizationAudit
        {
            TimestampUtc = now, OrganizationId = organizationId, ActorUserId = actorUserId, Action = "invite.revoke",
            Detail = SmtpAuthEmailSender.Mask(inv.Email),
        });
        await db.SaveChangesAsync(ct);
        return new(true, "Invitation revoked.", inv.Id);
    }

    public async Task<IReadOnlyList<InvitationSummary>> ListAsync(Guid organizationId, CancellationToken ct = default)
    {
        var now = clock.GetUtcNow().UtcDateTime;
        return (await db.AuthInvitations.AsNoTracking().Where(i => i.OrganizationId == organizationId).OrderByDescending(i => i.CreatedUtc).ToListAsync(ct))
            .Select(i => new InvitationSummary(i.Id, i.Email, i.Role,
                i.ConsumedUtc is not null ? InvitationStatus.Accepted : i.RevokedUtc is not null ? InvitationStatus.Revoked
                    : i.ExpiresUtc <= now ? InvitationStatus.Expired : InvitationStatus.Pending,
                i.CreatedUtc, i.ExpiresUtc, i.LastSentUtc, i.SendCount)).ToList();
    }

    // ---- accepting --------------------------------------------------------------------------------------------

    public async Task<InvitationPreview?> PreviewAsync(string token, CancellationToken ct = default)
    {
        var (inv, org) = await FindLiveAsync(token, ct);
        if (inv is null || org is null) return null;
        var exists = await db.AuthUsers.AnyAsync(u => u.NormalizedEmail == inv.NormalizedEmail && u.IsActive, ct);
        return new(org.Name, inv.Role, inv.Email, exists, _org.RequiresMfa(inv.Role));
    }

    public async Task<AcceptInviteResult> AcceptAsync(string token, string? userName, string password, string sourceIp, string userAgent, CancellationToken ct = default)
    {
        var (inv, org) = await FindLiveAsync(token, ct);
        if (inv is null || org is null || _org.ValidateRole(inv.Role) is not null) return await FailAsync(null, sourceIp, userAgent, ct);
        // The address already has an account: that person signs in and accepts (AcceptExistingAsync). Never reset or replace an account here.
        if (await db.AuthUsers.AnyAsync(u => u.NormalizedEmail == inv.NormalizedEmail, ct)) return await FailAsync(null, sourceIp, userAgent, ct);

        var name = string.IsNullOrWhiteSpace(userName) ? inv.Email : userName.Trim();
        if (name.Length is < 3 or > 256 || name.Any(char.IsControl) || name.Any(char.IsWhiteSpace)) return AcceptInviteResult.Fail();
        var normalizedName = IUserStore.Normalize(name);
        if (await db.AuthUsers.AnyAsync(u => u.NormalizedUserName == normalizedName, ct)) return AcceptInviteResult.Fail();

        var policyResult = await policy.ValidateAsync(password ?? "", null, ct);
        if (!policyResult.Ok) return AcceptInviteResult.Fail(policyResult.Reason);

        if (await AskHostAsync(inv, null, sourceIp, userAgent, ct) is { } refusal) return refusal;

        var now = clock.GetUtcNow().UtcDateTime;
        var hash = hasher.Hash(password!);
        var user = new AuthUser
        {
            UserName = name, NormalizedUserName = normalizedName,
            Email = inv.Email, NormalizedEmail = inv.NormalizedEmail, EmailVerified = true,   // they proved control of the inbox
            PasswordHash = hash.Phc, PasswordPepperKeyId = hash.PepperKeyId, PasswordUpdatedUtc = now,
            Role = _o.AccountRole, MustChangePassword = false, MustEnrollMfa = _org.RequiresMfa(inv.Role), IsActive = true, CreatedUtc = now,
        };

        // Single-use, atomically: of two concurrent redemptions exactly one claims the row.
        if (!await ClaimAsync(inv.Id, user.Id, now, ct)) return await FailAsync(null, sourceIp, userAgent, ct);
        try
        {
            db.AuthUsers.Add(user);
            db.AuthMemberships.Add(new AuthMembership { OrganizationId = inv.OrganizationId, UserId = user.Id, Role = inv.Role, CreatedUtc = now });
            db.AuthOrganizationAudit.Add(new AuthOrganizationAudit
            {
                TimestampUtc = now, OrganizationId = inv.OrganizationId, ActorUserId = user.Id, SubjectUserId = user.Id,
                Action = "invite.accept", Detail = $"{SmtpAuthEmailSender.Mask(inv.Email)} as {inv.Role}",
            });
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateException ex)
        {
            logger.LogWarning(ex, "Accepting invitation {InvitationId} failed while creating the account; releasing the token.", inv.Id);
            await UnclaimAsync(inv.Id, ct);
            return AcceptInviteResult.Fail();
        }

        await audit.WriteAsync(new AuthAuditEntry(AuthEventType.Invitation, AuthOutcome.Success, AuthReasonCode.Ok,
            user.Id, user.UserName, user.UserName, sourceIp, userAgent), ct);
        return AcceptInviteResult.Success;   // no auto-login: the invitee signs in fresh (and enrolls MFA when the role requires it)
    }

    public async Task<AcceptInviteResult> AcceptExistingAsync(string token, Guid signedInUserId, string sourceIp, string userAgent, CancellationToken ct = default)
    {
        var (inv, org) = await FindLiveAsync(token, ct);
        if (inv is null || org is null || _org.ValidateRole(inv.Role) is not null) return await FailAsync(signedInUserId, sourceIp, userAgent, ct);
        var user = await db.AuthUsers.FirstOrDefaultAsync(u => u.Id == signedInUserId && u.IsActive, ct);
        // The invitation is for an email address: only the account holding that address may take it.
        if (user is null || user.NormalizedEmail != inv.NormalizedEmail) return await FailAsync(signedInUserId, sourceIp, userAgent, ct);

        // An invitation never changes an active owner's role (owner protection and the last-owner rule live in OrganizationService).
        var current = await db.AuthMemberships.AsNoTracking().FirstOrDefaultAsync(m => m.OrganizationId == inv.OrganizationId && m.UserId == user.Id, ct);
        if (current is { IsActive: true } && _org.IsOwnerRole(current.Role) && !string.Equals(current.Role, inv.Role, StringComparison.Ordinal))
            return await FailAsync(signedInUserId, sourceIp, userAgent, ct);

        if (await AskHostAsync(inv, user.Id, sourceIp, userAgent, ct) is { } refusal) return refusal;

        var now = clock.GetUtcNow().UtcDateTime;
        if (!await ClaimAsync(inv.Id, user.Id, now, ct)) return await FailAsync(signedInUserId, sourceIp, userAgent, ct);
        try
        {
            var existing = await db.AuthMemberships.FirstOrDefaultAsync(m => m.OrganizationId == inv.OrganizationId && m.UserId == user.Id, ct);
            if (existing is null)
                db.AuthMemberships.Add(new AuthMembership { OrganizationId = inv.OrganizationId, UserId = user.Id, Role = inv.Role, CreatedUtc = now });
            else { existing.Role = inv.Role; existing.IsActive = true; }
            if (_org.RequiresMfa(inv.Role) && !user.MfaEnabled) user.MustEnrollMfa = true;
            user.SecurityStamp = Guid.NewGuid().ToString("N");   // the cookie in hand lacks the new membership: sign in again
            db.AuthOrganizationAudit.Add(new AuthOrganizationAudit
            {
                TimestampUtc = now, OrganizationId = inv.OrganizationId, ActorUserId = user.Id, SubjectUserId = user.Id,
                Action = "invite.accept", Detail = $"{SmtpAuthEmailSender.Mask(inv.Email)} as {inv.Role} (existing account)",
            });
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateException ex)
        {
            logger.LogWarning(ex, "Accepting invitation {InvitationId} failed; releasing the token.", inv.Id);
            await UnclaimAsync(inv.Id, ct);
            return AcceptInviteResult.Fail();
        }
        await audit.WriteAsync(new AuthAuditEntry(AuthEventType.Invitation, AuthOutcome.Success, AuthReasonCode.Ok,
            user.Id, user.UserName, user.UserName, sourceIp, userAgent), ct);
        return AcceptInviteResult.Success;
    }

    // ---- internals --------------------------------------------------------------------------------------------

    /// <summary>Null when the host has no gate or allows it; otherwise the refusal. Fails closed: a gate that throws refuses with the generic message.</summary>
    private async Task<AcceptInviteResult?> AskHostAsync(AuthInvitation inv, Guid? existingUserId, string sourceIp, string userAgent, CancellationToken ct)
    {
        if (acceptGate is null) return null;
        string? message = null;
        try
        {
            var decision = await acceptGate.CheckAsync(new(inv.OrganizationId, inv.Role, existingUserId), ct);
            if (decision.Allowed) return null;
            message = decision.Message;
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            logger.LogError(ex, "The host's invitation accept gate failed for invitation {InvitationId}; refusing.", inv.Id);
        }
        await audit.WriteAsync(new AuthAuditEntry(AuthEventType.Invitation, AuthOutcome.Failure, AuthReasonCode.PolicyRejected,
            existingUserId, SourceIpRaw: sourceIp, UserAgent: userAgent), ct);
        return string.IsNullOrWhiteSpace(message) ? AcceptInviteResult.Fail() : AcceptInviteResult.Fail(message.Trim()) with { RefusedByHost = true };
    }

    private async Task<AcceptInviteResult> FailAsync(Guid? userId, string sourceIp, string userAgent, CancellationToken ct)
    {
        await audit.WriteAsync(new AuthAuditEntry(AuthEventType.Invitation, AuthOutcome.Failure, AuthReasonCode.TokenInvalid,
            userId, SourceIpRaw: sourceIp, UserAgent: userAgent), ct);
        return AcceptInviteResult.Fail();
    }

    private async Task<(AuthInvitation? Inv, AuthOrganization? Org)> FindLiveAsync(string token, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(token) || token.Length > 256) return (null, null);
        var now = clock.GetUtcNow().UtcDateTime;
        var hash = HashToken(token);
        var inv = await db.AuthInvitations.AsNoTracking()
            .FirstOrDefaultAsync(i => i.TokenHash == hash && i.ConsumedUtc == null && i.RevokedUtc == null && i.ExpiresUtc > now, ct);
        if (inv is null) return (null, null);
        var org = await db.AuthOrganizations.AsNoTracking().FirstOrDefaultAsync(o => o.Id == inv.OrganizationId && o.IsActive, ct);
        return org is null ? (null, null) : (inv, org);
    }

    /// <summary>
    /// Atomic single-use claim: on a relational store one conditional UPDATE (so of two concurrent redemptions exactly one sees a
    /// row affected); non-relational stores (EF in-memory tests) fall back to a tracked save.
    /// </summary>
    private async Task<bool> ClaimAsync(Guid id, Guid acceptedUserId, DateTime now, CancellationToken ct)
    {
        if (db is DbContext ctx && ctx.Database.IsRelational())
        {
            return await db.AuthInvitations
                .Where(i => i.Id == id && i.ConsumedUtc == null && i.RevokedUtc == null && i.ExpiresUtc > now)
                .ExecuteUpdateAsync(s => s.SetProperty(i => i.ConsumedUtc, now).SetProperty(i => i.AcceptedUserId, acceptedUserId), ct) == 1;
        }
        var row = await db.AuthInvitations.FirstOrDefaultAsync(i => i.Id == id && i.ConsumedUtc == null && i.RevokedUtc == null && i.ExpiresUtc > now, ct);
        if (row is null) return false;
        row.ConsumedUtc = now;
        row.AcceptedUserId = acceptedUserId;
        await db.SaveChangesAsync(ct);
        return true;
    }

    private async Task UnclaimAsync(Guid id, CancellationToken ct)
    {
        if (db is DbContext ctx)
        {
            foreach (var e in ctx.ChangeTracker.Entries().Where(e => e.State is EntityState.Added or EntityState.Modified).ToList())
                e.State = EntityState.Detached;   // drop the failed batch
        }
        if (db is DbContext c && c.Database.IsRelational())
            await db.AuthInvitations.Where(i => i.Id == id).ExecuteUpdateAsync(s => s.SetProperty(i => i.ConsumedUtc, (DateTime?)null).SetProperty(i => i.AcceptedUserId, (Guid?)null), ct);
        else
        {
            var row = await db.AuthInvitations.FirstOrDefaultAsync(i => i.Id == id, ct);
            if (row is not null) { row.ConsumedUtc = null; row.AcceptedUserId = null; await db.SaveChangesAsync(ct); }
        }
    }

    private string? BaseUrl()
    {
        var b = string.IsNullOrWhiteSpace(_o.PublicBaseUrl) ? resetOptions.Value.PublicBaseUrl : _o.PublicBaseUrl;
        return Uri.TryCreate(b, UriKind.Absolute, out var u) && (u.Scheme == Uri.UriSchemeHttps || u.Scheme == Uri.UriSchemeHttp) ? b : null;
    }

    private string HashToken(string token)
    {
        var key = secrets.GetRequiredBytes("reset-token-key");   // same Vault key as reset tokens, domain-separated below
        try
        {
            using var hmac = new HMACSHA256(key);
            return Convert.ToHexStringLower(hmac.ComputeHash(Encoding.UTF8.GetBytes("invite:" + token)));
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    /// <summary>A bare, well-formed address (no display name, no list), at most 256 characters.</summary>
    internal static bool TryNormalizeEmail(string? input, out string address, out string normalized)
    {
        address = normalized = "";
        var s = (input ?? "").Normalize(NormalizationForm.FormKC).Trim();
        if (s.Length is 0 or > 256 || !MailboxAddress.TryParse(s, out var mb) || !string.Equals(mb.Address, s, StringComparison.Ordinal) || !s.Contains('@')) return false;
        address = s;
        normalized = s.ToUpperInvariant();   // same normalization as AuthUser.NormalizedEmail
        return true;
    }

    private static string Clean(string s) => new(s.Select(c => char.IsControl(c) ? ' ' : c).ToArray());

    private static string Base64Url(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
