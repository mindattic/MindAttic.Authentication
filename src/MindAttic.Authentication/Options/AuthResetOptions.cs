using MindAttic.Vault.Settings.Manifest;

namespace MindAttic.Authentication.Options;

/// <summary>Password-reset settings.</summary>
public sealed class AuthResetOptions
{
    /// <summary>Absolute base URL for reset links (e.g. https://ideas.mindattic.com). NEVER derived from Request.Host.</summary>
    [Setting("Reset link base URL", Help = "Absolute origin for emailed password-reset links, e.g. https://ideas.mindattic.com. Never derived from the request.")]
    [UrlSetting]
    public string PublicBaseUrl { get; set; } = "";
    /// <summary>Relative path the reset link points at (token appended as ?token=...).</summary>
    public string ResetPath { get; set; } = "/account/reset";
    [Setting("Reset link lifetime (minutes)", Help = "How long an emailed reset link works.")]
    public int TokenTtlMinutes { get; set; } = 15;
    /// <summary>Cap reset emails per account per hour (anti-spam / enumeration amplification).</summary>
    public int MaxEmailsPerHour { get; set; } = 3;

    /// <summary>Startup validation, fail-closed: a reset link must live at least a minute and at most a day.</summary>
    public void ValidateOrThrow()
    {
        if (TokenTtlMinutes is < 1 or > 1440) throw new InvalidOperationException($"Reset TokenTtlMinutes {TokenTtlMinutes} must be in [1, 1440].");
        if (MaxEmailsPerHour < 0) throw new InvalidOperationException("Reset MaxEmailsPerHour must not be negative.");
    }
}
