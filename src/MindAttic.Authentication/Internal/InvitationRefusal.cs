using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.DataProtection;

namespace MindAttic.Authentication.Internal;

/// <summary>
/// Carries a host's refusal message (<c>IInvitationAcceptGate</c>) from the accept endpoint back to the accept page in the query
/// string. It is encrypted, short-lived and tied to one invitation token, so nobody can craft a link that puts words of their own
/// on the page.
/// </summary>
public static class InvitationRefusal
{
    public const string QueryKey = "refusal";
    /// <summary>Longer messages are cut, to keep the redirect URL within server limits.</summary>
    public const int MaxMessageLength = 500;

    private const string Purpose = "MindAttic.Authentication.InvitationRefusal.v1";
    private static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(10);

    public static string Protect(IDataProtectionProvider provider, string token, string message)
    {
        var length = Math.Min(message.Length, MaxMessageLength);
        if (length < message.Length && char.IsHighSurrogate(message[length - 1])) length--;   // never half an emoji: Protect rejects it
        var text = message[..length];
        return provider.CreateProtector(Purpose).ToTimeLimitedDataProtector().Protect(TokenHash(token) + text, Lifetime);
    }

    /// <summary>The message, or null when the value is missing, altered, expired or was issued for another invitation.</summary>
    public static string? Read(IDataProtectionProvider provider, string token, string? value)
    {
        if (string.IsNullOrEmpty(value)) return null;
        try
        {
            var payload = provider.CreateProtector(Purpose).ToTimeLimitedDataProtector().Unprotect(value);
            var hash = TokenHash(token);
            return payload.StartsWith(hash, StringComparison.Ordinal) ? payload[hash.Length..] : null;
        }
        catch (CryptographicException) { return null; }
    }

    private static string TokenHash(string token) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(token)));
}
