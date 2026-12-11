using Microsoft.Extensions.Configuration;

namespace MindAttic.Authentication.Options;

/// <summary>
/// Host knobs for opt-in external sign-in (M.AUTH-T131), bound from <c>{SettingsSection}:External</c> and the
/// <c>configure</c> callback of <c>AddMindAtticExternalSignIn</c>. The provider keys are secrets and live elsewhere:
/// see <see cref="ExternalProviderKeys"/>.
/// </summary>
public sealed class AuthExternalOptions
{
    public const string SectionName = "External";

    /// <summary>Role for an account made by a first external sign-in. Null or empty: external sign-in only reaches existing accounts.</summary>
    public string? SignUpRole { get; set; }
    /// <summary>Where a brand-new account goes after its first sign-in (e.g. a page that asks for a display name). Null: the return URL.</summary>
    public string? NewUserPath { get; set; }
    /// <summary>Where a failed or cancelled external sign-in lands.</summary>
    public string FailurePath { get; set; } = "/login?error=external";

    internal bool Valid() =>
        IsLocal(FailurePath) && (NewUserPath is null || IsLocal(NewUserPath));

    static bool IsLocal(string p) => Internal.UrlSafety.IsLocalUrl(p);
}

/// <summary>One provider's app registration: the client id and secret from the provider's developer console (Steam: no id; the secret is its optional Web API key).</summary>
public sealed record ExternalProviderKey(string ClientId, string ClientSecret);

/// <summary>
/// The providers that are switched on, read from <c>MindAttic:Vault:External:{google|facebook|github|amazon}:{clientId,clientSecret}</c>
/// (environment: <c>MindAttic__Vault__External__google__clientId</c>, ...). A provider without both values is off: no
/// handler, no button, and its endpoints answer 404. Steam (OpenID 2.0) has no app registration: it is on with
/// <c>steam:enabled=true</c>, and <c>steam:apiKey</c> (a Steam Web API key) optionally adds the player's Steam name.
/// </summary>
public sealed class ExternalProviderKeys
{
    public const string SectionPath = "MindAttic:Vault:External";
    public const string Google = "google", Facebook = "facebook", GitHub = "github", Amazon = "amazon", Steam = "steam";
    public static readonly IReadOnlyList<string> Known = [Google, Facebook, GitHub, Amazon, Steam];

    public IReadOnlyDictionary<string, ExternalProviderKey> Enabled { get; }

    public ExternalProviderKeys(IReadOnlyDictionary<string, ExternalProviderKey> enabled) => Enabled = enabled;

    public bool IsEnabled(string provider) => Enabled.ContainsKey(provider);

    public static ExternalProviderKeys From(IConfiguration config)
    {
        var enabled = new Dictionary<string, ExternalProviderKey>(StringComparer.Ordinal);
        var steam = config.GetSection($"{SectionPath}:{Steam}");
        if (string.Equals(steam["enabled"]?.Trim(), "true", StringComparison.OrdinalIgnoreCase))
            enabled[Steam] = new("", steam["apiKey"]?.Trim() ?? "");
        foreach (var name in Known.Where(n => n != Steam))
        {
            var s = config.GetSection($"{SectionPath}:{name}");
            var id = s["clientId"]?.Trim();
            var secret = s["clientSecret"]?.Trim();
            if (!string.IsNullOrEmpty(id) && !string.IsNullOrEmpty(secret)) enabled[name] = new(id, secret);
        }
        return new ExternalProviderKeys(enabled);
    }
}
