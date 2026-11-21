namespace MindAttic.Authentication.Options;

/// <summary>Invitation settings (M.AUTH-T35), bound from <c>{SettingsSection}:Organizations:Invitations</c>.</summary>
public sealed class AuthInvitationOptions
{
    public const string SectionName = "Organizations:Invitations";

    /// <summary>Absolute origin for invitation links. Empty falls back to <see cref="AuthResetOptions.PublicBaseUrl"/>. NEVER derived from Request.Host.</summary>
    public string PublicBaseUrl { get; set; } = "";

    /// <summary>Relative page the link points at (token appended as ?token=...). Under /account so the library's CSP nonce and forced-step exclusions apply.</summary>
    public string AcceptPath { get; set; } = "/account/accept-invite";

    /// <summary>How long an invitation link works, from each send.</summary>
    public int TtlHours { get; set; } = 72;

    /// <summary>Total emails one invitation may cause (the first send plus resends).</summary>
    public int MaxSendsPerInvitation { get; set; } = 5;

    /// <summary>Minimum seconds between two sends of the same invitation.</summary>
    public int MinResendIntervalSeconds { get; set; } = 60;

    /// <summary>Cap on invitations an organization may create per hour (anti-spam).</summary>
    public int MaxInvitationsPerOrganizationPerHour { get; set; } = 500;

    /// <summary>Most rows one bulk CSV may carry.</summary>
    public int MaxBulkRows { get; set; } = 200;

    /// <summary>The library role of an account created by accepting an invitation (organization roles live in memberships).</summary>
    public string AccountRole { get; set; } = "User";
}
