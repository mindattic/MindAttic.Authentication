namespace MindAttic.Authentication.Entities;

// Opt-in with the organization schema (M.AUTH-T35).

/// <summary>
/// An emailed invitation to join an organization in a role. The token is 256-bit, single-use and stored only as
/// an HMAC-SHA256 hash (keyed by a Vault secret); the plaintext exists only in the email link.
/// </summary>
public sealed class AuthInvitation
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid OrganizationId { get; set; }
    public string Email { get; set; } = "";
    public string NormalizedEmail { get; set; } = "";
    public string Role { get; set; } = "";
    public string TokenHash { get; set; } = "";   // HMAC-SHA256 hex; never plaintext
    public Guid? InvitedByUserId { get; set; }
    public DateTime CreatedUtc { get; set; }
    public DateTime ExpiresUtc { get; set; }
    public DateTime LastSentUtc { get; set; }
    public int SendCount { get; set; }
    /// <summary>Set when the invitation is accepted (single-use).</summary>
    public DateTime? ConsumedUtc { get; set; }
    public Guid? AcceptedUserId { get; set; }
    public DateTime? RevokedUtc { get; set; }
}
