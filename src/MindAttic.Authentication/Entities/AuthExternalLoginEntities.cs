namespace MindAttic.Authentication.Entities;

// ============================================================================================
//  OPT-IN external sign-in schema (M.AUTH-T131). Applied only when a host asks for it
//  (ApplyMindAtticAuthConfiguration(externalLogins: true) or ApplyMindAtticExternalLoginConfiguration), so an
//  app that does not offer Google, Facebook or GitHub sign-in gets no new table and no migration.
// ============================================================================================

/// <summary>
/// One account's link to one identity at an outside provider (Google, Facebook, GitHub). The provider's own stable
/// user id (<see cref="ProviderKey"/>: Google's <c>sub</c>, Facebook's app-scoped id, GitHub's numeric id) is the key,
/// never the email, which can change hands. No provider tokens are stored: sign-in needs only who the person is.
/// </summary>
public sealed class AuthExternalLogin
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid UserId { get; set; }
    /// <summary>Lower-case provider name: <c>google</c>, <c>facebook</c> or <c>github</c>.</summary>
    public string Provider { get; set; } = "";
    public string ProviderKey { get; set; } = "";
    /// <summary>The verified address the provider gave when the link was made (for the owner's account page; not a key).</summary>
    public string? Email { get; set; }
    public DateTime CreatedUtc { get; set; }
    public DateTime LastUsedUtc { get; set; }
}
