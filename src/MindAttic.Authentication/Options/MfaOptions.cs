using MindAttic.Vault.Settings.Manifest;

namespace MindAttic.Authentication.Options;

/// <summary>TOTP + recovery-code settings (RFC 6238 pinned values).</summary>
public sealed class MfaOptions
{
    /// <summary>Issuer shown in the authenticator app (otpauth label).</summary>
    public string Issuer { get; set; } = "MindAttic";
    public int Digits { get; set; } = 6;
    public int PeriodSeconds { get; set; } = 30;
    /// <summary>Allowed step drift on each side (±1 ⇒ 90s acceptance window).</summary>
    public int WindowSteps { get; set; } = 1;
    public int SecretBytes { get; set; } = 20;        // 160-bit
    public int RecoveryCodeCount { get; set; } = 10;
    public int RecoveryCodeBytes { get; set; } = 10;  // ~80 bits before formatting (>50-bit floor)
    public int PendingEnrollmentMinutes { get; set; } = 10;
    /// <summary>If true, accounts in the Admin role must enroll MFA before reaching admin surfaces.</summary>
    [Setting("Require MFA for admins", Help = "Admins must enroll an authenticator before reaching admin pages. Off makes admin role-only.")]
    public bool RequireForAdmin { get; set; } = true;

    /// <summary>Startup validation, fail-closed: values that divide by zero, overflow, or weaken TOTP / recovery codes are refused.</summary>
    public void ValidateOrThrow()
    {
        if (string.IsNullOrWhiteSpace(Issuer)) throw new InvalidOperationException("Mfa Issuer is required.");
        if (Digits is < 6 or > 8) throw new InvalidOperationException($"Mfa Digits {Digits} must be 6-8 (RFC 4226).");
        if (PeriodSeconds is < 10 or > 300) throw new InvalidOperationException($"Mfa PeriodSeconds {PeriodSeconds} must be in [10, 300].");
        if (WindowSteps is < 0 or > 2) throw new InvalidOperationException($"Mfa WindowSteps {WindowSteps} must be in [0, 2].");
        if (SecretBytes < 16) throw new InvalidOperationException($"Mfa SecretBytes {SecretBytes} < floor 16 (128-bit, RFC 4226).");
        if (RecoveryCodeCount < 1) throw new InvalidOperationException("Mfa RecoveryCodeCount must be at least 1.");
        if (RecoveryCodeBytes < 7) throw new InvalidOperationException($"Mfa RecoveryCodeBytes {RecoveryCodeBytes} < floor 7 (56 bits).");
        if (PendingEnrollmentMinutes < 1) throw new InvalidOperationException("Mfa PendingEnrollmentMinutes must be at least 1.");
    }
}
