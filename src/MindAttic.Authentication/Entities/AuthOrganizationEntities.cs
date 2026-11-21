namespace MindAttic.Authentication.Entities;

// ============================================================================================
//  OPT-IN organization schema (M.AUTH-T34 / M.AUTH-T35). Applied only when a host asks for it
//  (ApplyMindAtticAuthConfiguration(organizations: true) or ApplyMindAtticOrganizationConfiguration), so an
//  app that does not use organizations gets no new tables and no migration. Same `auth` schema; foreign
//  keys only to the library's own tables, never into app tables.
// ============================================================================================

/// <summary>A customer organization (tenant). Never deleted by the library: deactivate instead.</summary>
public sealed class AuthOrganization
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = "";
    /// <summary>URL-safe unique name.</summary>
    public string Slug { get; set; } = "";
    public bool IsActive { get; set; } = true;
    public Guid? CreatedByUserId { get; set; }
    public DateTime CreatedUtc { get; set; }
}

/// <summary>A user's membership of one organization with an app-defined role string. Removal sets <see cref="IsActive"/> false.</summary>
public sealed class AuthMembership
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid OrganizationId { get; set; }
    public Guid UserId { get; set; }
    /// <summary>App-defined role (for example "Owner", "Instructor", "Student"); letters, digits, '.', '_' and '-' only.</summary>
    public string Role { get; set; } = "";
    public bool IsActive { get; set; } = true;
    public DateTime CreatedUtc { get; set; }
}

/// <summary>An organization-management audit entry (create, member add/remove/role change, invitation lifecycle). Written in the same save as the change.</summary>
public sealed class AuthOrganizationAudit
{
    public long Id { get; set; }
    public DateTime TimestampUtc { get; set; }
    public Guid OrganizationId { get; set; }
    public Guid? ActorUserId { get; set; }
    public Guid? SubjectUserId { get; set; }
    /// <summary>For example "org.create", "member.add", "member.role", "member.remove", "invite.create", "invite.accept".</summary>
    public string Action { get; set; } = "";
    /// <summary>Short detail (role names, masked email). Never a token, password or full email.</summary>
    public string? Detail { get; set; }
}
