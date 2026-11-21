using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using MindAttic.Authentication.Data;
using MindAttic.Authentication.Entities;
using MindAttic.Authentication.Options;

namespace MindAttic.Authentication.Services;

/// <summary>The outcome of an organization or membership change, in words an admin can read.</summary>
public sealed record OrganizationResult(bool Ok, string Message, Guid? Id = null)
{
    public static OrganizationResult Fail(string message) => new(false, message);
}

/// <summary>An active (or inactive) membership with its organization, as read for a user.</summary>
public sealed record UserMembership(AuthOrganization Organization, AuthMembership Membership)
{
    public string Role => Membership.Role;
}

/// <summary>A member of an organization with the account's user name and email (never the password hash).</summary>
public sealed record OrganizationMemberView(AuthMembership Membership, string UserName, string? Email);

/// <summary>
/// Organizations and memberships (M.AUTH-T34). The caller (the host's own authorization) decides WHO may manage an
/// organization; this service enforces the invariants: well-formed roles, owner protection (<see cref="AuthOrganizationOptions.OwnerRole"/>),
/// per-role MFA flagging, sign-out of the affected user's sessions on a role change or removal (the membership claims
/// ride on the cookie), and an audit entry in the same save as every change. Pass <c>actingRole</c> = the caller's role in
/// the organization, or null for platform staff and system code.
/// </summary>
public interface IOrganizationService
{
    Task<OrganizationResult> CreateAsync(string name, Guid? createdByUserId = null, Guid? ownerUserId = null, CancellationToken ct = default);
    Task<OrganizationResult> SetOrganizationActiveAsync(Guid organizationId, bool active, Guid? actorUserId = null, CancellationToken ct = default);
    Task<IReadOnlyList<AuthOrganization>> ListOrganizationsAsync(CancellationToken ct = default);
    Task<AuthOrganization?> GetOrganizationAsync(Guid organizationId, CancellationToken ct = default);

    /// <summary>Adds a member, restores a removed one, or changes the role of an existing one.</summary>
    Task<OrganizationResult> AddMemberAsync(Guid organizationId, Guid userId, string role, string? actingRole = null, Guid? actorUserId = null, CancellationToken ct = default);
    /// <summary>Changes the role of an existing member (fails if the user is not a member).</summary>
    Task<OrganizationResult> SetRoleAsync(Guid organizationId, Guid userId, string role, string? actingRole = null, Guid? actorUserId = null, CancellationToken ct = default);
    Task<OrganizationResult> RemoveMemberAsync(Guid organizationId, Guid userId, string? actingRole = null, Guid? actorUserId = null, CancellationToken ct = default);
    Task<OrganizationResult> RestoreMemberAsync(Guid organizationId, Guid userId, string? actingRole = null, Guid? actorUserId = null, CancellationToken ct = default);

    /// <summary>Active memberships of active organizations, by organization name.</summary>
    Task<IReadOnlyList<UserMembership>> MembershipsOfAsync(Guid userId, CancellationToken ct = default);
    Task<IReadOnlyList<OrganizationMemberView>> MembersAsync(Guid organizationId, CancellationToken ct = default);
    Task<AuthMembership?> FindMembershipAsync(Guid organizationId, Guid userId, CancellationToken ct = default);
}

public sealed partial class OrganizationService(
    IOrganizationDataContext db, IOptions<AuthOrganizationOptions> options, TimeProvider clock) : IOrganizationService
{
    private readonly AuthOrganizationOptions _o = options.Value;

    public async Task<OrganizationResult> CreateAsync(string name, Guid? createdByUserId = null, Guid? ownerUserId = null, CancellationToken ct = default)
    {
        name = (name ?? "").Trim();
        if (name.Length is < 2 or > 200) return OrganizationResult.Fail("Give the organization a name (2 to 200 characters).");
        var slug = Slug(name);
        if (await db.AuthOrganizations.AnyAsync(o => o.Slug == slug, ct))
            return OrganizationResult.Fail($"An organization named like '{name}' already exists.");

        AuthUser? owner = null;
        if (ownerUserId is { } ownerId)
        {
            if (string.IsNullOrEmpty(_o.OwnerRole)) return OrganizationResult.Fail("No owner role is configured.");
            owner = await db.AuthUsers.FirstOrDefaultAsync(u => u.Id == ownerId && u.IsActive, ct);
            if (owner is null) return OrganizationResult.Fail("The owner account was not found.");
        }

        var now = clock.GetUtcNow().UtcDateTime;
        var org = new AuthOrganization { Name = name, Slug = slug, CreatedByUserId = createdByUserId, CreatedUtc = now };
        db.AuthOrganizations.Add(org);
        Audit(org.Id, createdByUserId, null, "org.create", name);
        if (owner is not null)
        {
            db.AuthMemberships.Add(new AuthMembership { OrganizationId = org.Id, UserId = owner.Id, Role = _o.OwnerRole, CreatedUtc = now });
            FlagMfaIfRequired(owner, _o.OwnerRole);
            Audit(org.Id, createdByUserId, owner.Id, "member.add", _o.OwnerRole);
        }
        await db.SaveChangesAsync(ct);
        return new(true, $"Created {name}.", org.Id);
    }

    public async Task<OrganizationResult> SetOrganizationActiveAsync(Guid organizationId, bool active, Guid? actorUserId = null, CancellationToken ct = default)
    {
        var org = await db.AuthOrganizations.FirstOrDefaultAsync(o => o.Id == organizationId, ct);
        if (org is null) return OrganizationResult.Fail("That organization does not exist.");
        if (org.IsActive == active) return new(true, "No change.", org.Id);
        org.IsActive = active;
        Audit(org.Id, actorUserId, null, active ? "org.activate" : "org.deactivate", null);
        // Members' sessions carry this organization's claim: end them so the change bites now.
        if (!active)
        {
            var ids = await db.AuthMemberships.Where(m => m.OrganizationId == organizationId && m.IsActive).Select(m => m.UserId).ToListAsync(ct);
            foreach (var u in await db.AuthUsers.Where(u => ids.Contains(u.Id)).ToListAsync(ct)) Rotate(u);
        }
        await db.SaveChangesAsync(ct);
        return new(true, active ? "Organization restored." : "Organization deactivated.", org.Id);
    }

    public async Task<IReadOnlyList<AuthOrganization>> ListOrganizationsAsync(CancellationToken ct = default) =>
        await db.AuthOrganizations.AsNoTracking().OrderBy(o => o.Name).ToListAsync(ct);

    public Task<AuthOrganization?> GetOrganizationAsync(Guid organizationId, CancellationToken ct = default) =>
        db.AuthOrganizations.AsNoTracking().FirstOrDefaultAsync(o => o.Id == organizationId, ct);

    public Task<AuthMembership?> FindMembershipAsync(Guid organizationId, Guid userId, CancellationToken ct = default) =>
        db.AuthMemberships.AsNoTracking().FirstOrDefaultAsync(m => m.OrganizationId == organizationId && m.UserId == userId, ct);

    public async Task<OrganizationResult> AddMemberAsync(Guid organizationId, Guid userId, string role, string? actingRole = null, Guid? actorUserId = null, CancellationToken ct = default)
    {
        var roleError = ValidateRole(role);
        if (roleError is not null) return OrganizationResult.Fail(roleError);
        if (_o.IsOwnerRole(role) && !ActsAsOwner(actingRole)) return OrganizationResult.Fail("Only an owner can add another owner.");
        if (!await db.AuthOrganizations.AnyAsync(o => o.Id == organizationId && o.IsActive, ct))
            return OrganizationResult.Fail("That organization does not exist.");
        var user = await db.AuthUsers.FirstOrDefaultAsync(u => u.Id == userId && u.IsActive, ct);
        if (user is null) return OrganizationResult.Fail("That account was not found.");

        var existing = await db.AuthMemberships.FirstOrDefaultAsync(m => m.OrganizationId == organizationId && m.UserId == userId, ct);
        var sessionsAffected = false;
        if (existing is not null)
        {
            if (_o.IsOwnerRole(existing.Role) && !string.Equals(role, existing.Role, StringComparison.Ordinal))
            {
                if (!ActsAsOwner(actingRole)) return OrganizationResult.Fail("Only an owner can change an owner's role.");
                if (existing.IsActive && await ActiveOwnersAsync(organizationId, ct) <= 1)
                    return OrganizationResult.Fail("An organization keeps at least one active owner.");
            }
            sessionsAffected = existing.IsActive && !string.Equals(existing.Role, role, StringComparison.Ordinal);
            Audit(organizationId, actorUserId, userId, existing.IsActive ? "member.role" : "member.restore",
                existing.IsActive ? $"{existing.Role} -> {role}" : role);
            existing.Role = role;
            existing.IsActive = true;
        }
        else
        {
            db.AuthMemberships.Add(new AuthMembership { OrganizationId = organizationId, UserId = userId, Role = role, CreatedUtc = clock.GetUtcNow().UtcDateTime });
            Audit(organizationId, actorUserId, userId, "member.add", role);
        }
        FlagMfaIfRequired(user, role);
        if (sessionsAffected) Rotate(user);
        await db.SaveChangesAsync(ct);
        return new(true, existing is null ? $"Added as {role}." : $"Now {role}.", userId);
    }

    public async Task<OrganizationResult> SetRoleAsync(Guid organizationId, Guid userId, string role, string? actingRole = null, Guid? actorUserId = null, CancellationToken ct = default)
    {
        var m = await FindMembershipAsync(organizationId, userId, ct);
        if (m is null || !m.IsActive) return OrganizationResult.Fail("That member was not found.");
        return await AddMemberAsync(organizationId, userId, role, actingRole, actorUserId, ct);
    }

    public Task<OrganizationResult> RemoveMemberAsync(Guid organizationId, Guid userId, string? actingRole = null, Guid? actorUserId = null, CancellationToken ct = default) =>
        SetActiveAsync(organizationId, userId, false, actingRole, actorUserId, ct);

    public Task<OrganizationResult> RestoreMemberAsync(Guid organizationId, Guid userId, string? actingRole = null, Guid? actorUserId = null, CancellationToken ct = default) =>
        SetActiveAsync(organizationId, userId, true, actingRole, actorUserId, ct);

    private async Task<OrganizationResult> SetActiveAsync(Guid organizationId, Guid userId, bool active, string? actingRole, Guid? actorUserId, CancellationToken ct)
    {
        var m = await db.AuthMemberships.FirstOrDefaultAsync(x => x.OrganizationId == organizationId && x.UserId == userId, ct);
        if (m is null) return OrganizationResult.Fail("That member was not found.");
        if (_o.IsOwnerRole(m.Role) && !ActsAsOwner(actingRole)) return OrganizationResult.Fail("Only an owner can remove or restore an owner.");
        if (!active && _o.IsOwnerRole(m.Role) && m.IsActive && await ActiveOwnersAsync(organizationId, ct) <= 1)
            return OrganizationResult.Fail("An organization keeps at least one active owner.");
        if (m.IsActive == active) return new(true, "No change.", userId);
        m.IsActive = active;
        Audit(organizationId, actorUserId, userId, active ? "member.restore" : "member.remove", m.Role);
        var user = await db.AuthUsers.FirstOrDefaultAsync(u => u.Id == userId, ct);
        if (user is not null)
        {
            if (active) FlagMfaIfRequired(user, m.Role);
            else Rotate(user);
        }
        await db.SaveChangesAsync(ct);
        return new(true, active ? "Member restored." : "Member removed. Their open sessions end within a minute.", userId);
    }

    public async Task<IReadOnlyList<UserMembership>> MembershipsOfAsync(Guid userId, CancellationToken ct = default) =>
        (await (from m in db.AuthMemberships.AsNoTracking()
                join o in db.AuthOrganizations.AsNoTracking() on m.OrganizationId equals o.Id
                where m.UserId == userId && m.IsActive && o.IsActive
                orderby o.Name
                select new { o, m }).ToListAsync(ct))
        .Select(x => new UserMembership(x.o, x.m)).ToList();

    public async Task<IReadOnlyList<OrganizationMemberView>> MembersAsync(Guid organizationId, CancellationToken ct = default)
    {
        var members = await db.AuthMemberships.AsNoTracking().Where(m => m.OrganizationId == organizationId).ToListAsync(ct);
        var ids = members.Select(m => m.UserId).ToList();
        var accounts = await db.AuthUsers.AsNoTracking().Where(u => ids.Contains(u.Id))
            .ToDictionaryAsync(u => u.Id, u => (u.UserName, u.Email), ct);
        return members
            .Select(m => accounts.TryGetValue(m.UserId, out var a)
                ? new OrganizationMemberView(m, a.UserName, a.Email)
                : new OrganizationMemberView(m, "(missing account)", null))
            .OrderBy(x => x.Membership.Role, StringComparer.Ordinal).ThenBy(x => x.UserName, StringComparer.OrdinalIgnoreCase).ToList();
    }

    // ---- invariants -------------------------------------------------------------------------------------------

    /// <summary>Null when <paramref name="role"/> is acceptable; otherwise why not. Fail-closed: malformed or (when a list is configured) unknown roles are refused.</summary>
    internal string? ValidateRole(string? role)
    {
        if (string.IsNullOrEmpty(role) || !RoleName().IsMatch(role)) return "Roles use letters, digits, '.', '_' and '-' (up to 64 characters).";
        if (_o.Roles.Length > 0 && !_o.Roles.Contains(role, StringComparer.Ordinal)) return $"'{role}' is not a role.";
        return null;
    }

    private bool ActsAsOwner(string? actingRole) => actingRole is null || _o.IsOwnerRole(actingRole);

    private Task<int> ActiveOwnersAsync(Guid organizationId, CancellationToken ct) =>
        db.AuthMemberships.CountAsync(x => x.OrganizationId == organizationId && x.Role == _o.OwnerRole && x.IsActive, ct);

    private void FlagMfaIfRequired(AuthUser user, string role)
    {
        if (_o.RequiresMfa(role) && !user.MfaEnabled) user.MustEnrollMfa = true;
    }

    /// <summary>Membership claims ride on the sign-in cookie, so a role change or removal rotates the stamp: every session of the account signs out on the next revalidation and the next sign-in carries the current memberships.</summary>
    private static void Rotate(AuthUser user) => user.SecurityStamp = Guid.NewGuid().ToString("N");

    private void Audit(Guid organizationId, Guid? actor, Guid? subject, string action, string? detail) =>
        db.AuthOrganizationAudit.Add(new AuthOrganizationAudit
        {
            TimestampUtc = clock.GetUtcNow().UtcDateTime, OrganizationId = organizationId,
            ActorUserId = actor, SubjectUserId = subject, Action = action, Detail = Trunc(detail, 256),
        });

    internal static string Slug(string name)
    {
        var s = SlugChars().Replace(name.ToLowerInvariant(), "-").Trim('-');
        return s.Length == 0 ? "org" : s.Length > 80 ? s[..80].TrimEnd('-') : s;
    }

    private static string? Trunc(string? s, int max) => s is null ? null : (s.Length <= max ? s : s[..max]);

    [GeneratedRegex("[^a-z0-9]+")]
    private static partial Regex SlugChars();

    [GeneratedRegex("^[A-Za-z0-9._-]{1,64}$")]
    private static partial Regex RoleName();
}
