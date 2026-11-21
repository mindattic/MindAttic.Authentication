namespace MindAttic.Authentication.Options;

/// <summary>
/// Settings for the opt-in organization feature (<c>AddMindAtticOrganizations</c>): bound from
/// <c>{SettingsSection}:Organizations</c> and then adjusted by the host's configure callback. Roles are
/// app-defined strings; the library only knows which one is the protected "owner" role and which roles require MFA.
/// </summary>
public sealed class AuthOrganizationOptions
{
    public const string SectionName = "Organizations";

    /// <summary>
    /// The role that is protected: only an owner (or platform/system code, which passes no acting role) may grant it,
    /// change it or remove it, and an organization always keeps at least one active holder. Empty disables the protection.
    /// </summary>
    public string OwnerRole { get; set; } = "Owner";

    /// <summary>Roles an organization may assign. Empty means any well-formed role name; set it to fail closed on typos.</summary>
    public string[] Roles { get; set; } = [];

    /// <summary>
    /// Roles that require MFA. A user granted one of these roles is flagged to enroll an authenticator, and a session
    /// holding such a membership without an MFA sign-in is funneled to MFA setup (independent of
    /// <see cref="MfaOptions.RequireForAdmin"/>).
    /// </summary>
    public string[] MfaRequiredRoles { get; set; } = [];

    /// <summary>Claim type that carries one claim per active membership, <c>{organizationId:N}|{role}</c>. Hosts that already read their own claim type set it here.</summary>
    public string MembershipClaimType { get; set; } = MaClaims.Membership;

    /// <summary>Null when <paramref name="role"/> is acceptable; otherwise why not. Fail-closed: malformed or (when <see cref="Roles"/> is set) unknown roles are refused.</summary>
    public string? ValidateRole(string? role)
    {
        if (string.IsNullOrEmpty(role) || role.Length > 64 || !role.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-'))
            return "Roles use letters, digits, '.', '_' and '-' (up to 64 characters).";
        if (Roles.Length > 0 && !Roles.Contains(role, StringComparer.Ordinal)) return $"'{role}' is not a role.";
        return null;
    }

    public bool RequiresMfa(string role) => MfaRequiredRoles.Contains(role, StringComparer.Ordinal);

    public bool IsOwnerRole(string? role) => !string.IsNullOrEmpty(OwnerRole) && string.Equals(role, OwnerRole, StringComparison.Ordinal);
}
