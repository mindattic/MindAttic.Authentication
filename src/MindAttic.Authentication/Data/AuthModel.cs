using Microsoft.EntityFrameworkCore;
using MindAttic.Authentication.Entities;

namespace MindAttic.Authentication.Data;

/// <summary>
/// Applies the canonical MindAttic.Authentication EF model (all tables in the <c>auth</c> schema, no FKs
/// into app tables). Each consuming app calls this from its <c>DbContext.OnModelCreating</c> and runs its
/// own migration. The library embeds a model fingerprint (<see cref="ModelFingerprint"/>) so a host can
/// fail-fast on a stale migration.
/// </summary>
public static class AuthModel
{
    public const string DefaultSchema = "auth";

    /// <summary>Bumped whenever the auth EF model changes; hosts assert their migration matches.</summary>
    public const string ModelFingerprint = "auth-v2";

    /// <summary>Fingerprint of the OPT-IN organization tables (<see cref="ApplyMindAtticOrganizationConfiguration"/>).</summary>
    public const string OrganizationModelFingerprint = "auth-org-v2";

    /// <summary>Fingerprint of the OPT-IN external sign-in table (<see cref="ApplyMindAtticExternalLoginConfiguration"/>).</summary>
    public const string ExternalLoginModelFingerprint = "auth-ext-v1";

    /// <param name="b">The model builder.</param>
    /// <param name="schema">Schema for every table (default <c>auth</c>).</param>
    /// <param name="organizations">True to also apply the opt-in organization tables (see <see cref="ApplyMindAtticOrganizationConfiguration"/>).</param>
    /// <param name="externalLogins">True to also apply the opt-in external sign-in table (see <see cref="ApplyMindAtticExternalLoginConfiguration"/>).</param>
    public static ModelBuilder ApplyMindAtticAuthConfiguration(this ModelBuilder b, string schema = DefaultSchema, bool organizations = false, bool externalLogins = false)
    {
        if (organizations) b.ApplyMindAtticOrganizationConfiguration(schema);
        if (externalLogins) b.ApplyMindAtticExternalLoginConfiguration(schema);
        b.Entity<AuthUser>(e =>
        {
            e.ToTable("AuthUsers", schema);
            e.HasKey(x => x.Id);
            e.HasIndex(x => x.NormalizedUserName).IsUnique();
            e.HasIndex(x => x.NormalizedEmail);
            e.HasIndex(x => x.NormalizedDisplayName).IsUnique().HasFilter("[NormalizedDisplayName] IS NOT NULL");
            e.Property(x => x.UserName).HasMaxLength(256).IsRequired();
            e.Property(x => x.NormalizedUserName).HasMaxLength(256).IsRequired();
            e.Property(x => x.Email).HasMaxLength(256);
            e.Property(x => x.NormalizedEmail).HasMaxLength(256);
            e.Property(x => x.DisplayName).HasMaxLength(64);
            e.Property(x => x.NormalizedDisplayName).HasMaxLength(64);
            e.Property(x => x.PasswordHash).HasMaxLength(512).IsRequired();
            e.Property(x => x.PasswordPepperKeyId).HasMaxLength(16);
            e.Property(x => x.LegacyHashScheme).HasMaxLength(16);
            e.Property(x => x.SecurityStamp).HasMaxLength(64).IsRequired();
            e.Property(x => x.Role).HasMaxLength(64).IsRequired();
            e.Property(x => x.RowVersion).IsRowVersion();
        });

        b.Entity<AuthUserMfa>(e =>
        {
            e.ToTable("AuthUserMfa", schema);
            e.HasKey(x => x.UserId);
            e.Property(x => x.SecretEncrypted).HasMaxLength(512);
            e.Property(x => x.PendingSecretEncrypted).HasMaxLength(512);
            e.Property(x => x.RowVersion).IsRowVersion();
            e.HasOne<AuthUser>().WithOne().HasForeignKey<AuthUserMfa>(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
        });

        b.Entity<AuthRecoveryCode>(e =>
        {
            e.ToTable("AuthRecoveryCodes", schema);
            e.HasKey(x => x.Id);
            e.HasIndex(x => x.UserId);
            e.Property(x => x.CodeHash).HasMaxLength(512).IsRequired();
            e.Property(x => x.CodePepperKeyId).HasMaxLength(16);
            e.HasOne<AuthUser>().WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
        });

        b.Entity<AuthSession>(e =>
        {
            e.ToTable("AuthSessions", schema);
            e.HasKey(x => x.Id);
            e.HasIndex(x => x.AuthUserId);
            e.Property(x => x.IpHash).HasMaxLength(64).IsFixedLength().IsRequired();
            e.Property(x => x.UserAgent).HasMaxLength(512).IsRequired();
            e.Property(x => x.RevokedReason).HasMaxLength(64);
            e.HasOne<AuthUser>().WithMany().HasForeignKey(x => x.AuthUserId).OnDelete(DeleteBehavior.Cascade);
        });

        b.Entity<AuthLoginThrottle>(e =>
        {
            e.ToTable("AuthLoginThrottles", schema);
            e.HasKey(x => x.Id);
            e.HasIndex(x => new { x.Scope, x.KeyHash }).IsUnique();
            e.Property(x => x.KeyHash).HasMaxLength(32).IsFixedLength().IsRequired();
            e.Property(x => x.RowVersion).IsRowVersion();
        });

        b.Entity<AuthAuditLog>(e =>
        {
            e.ToTable("AuthAuditLog", schema);
            e.HasKey(x => x.Id);
            e.HasIndex(x => x.TimestampUtc);
            e.HasIndex(x => x.AccountKeyHash);
            e.Property(x => x.UserNameAttempted).HasMaxLength(256);
            e.Property(x => x.AccountKeyHash).HasMaxLength(32).IsFixedLength();
            e.Property(x => x.SourceIp).HasMaxLength(45).IsRequired();
            e.Property(x => x.UserAgent).HasMaxLength(512).IsRequired();
        });

        b.Entity<AuthPasswordHistory>(e =>
        {
            e.ToTable("AuthPasswordHistory", schema);
            e.HasKey(x => x.Id);
            e.HasIndex(x => x.UserId);
            e.Property(x => x.PasswordHash).HasMaxLength(512).IsRequired();
            e.Property(x => x.PepperKeyId).HasMaxLength(16);
            e.HasOne<AuthUser>().WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
        });

        b.Entity<AuthPasswordResetToken>(e =>
        {
            e.ToTable("AuthPasswordResetTokens", schema);
            e.HasKey(x => x.Id);
            e.HasIndex(x => new { x.UserId, x.ConsumedUtc });
            e.HasIndex(x => x.TokenHash).IsUnique();
            e.Property(x => x.TokenHash).HasMaxLength(64).IsFixedLength().IsRequired();
            e.Property(x => x.RequestIp).HasMaxLength(45).IsRequired();
            e.Property(x => x.RequestUserAgent).HasMaxLength(512).IsRequired();
            e.HasOne<AuthUser>().WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
        });

        return b;
    }

    /// <summary>
    /// The opt-in organization tables (organizations, memberships, invitations, organization audit). Requires the core model
    /// (<see cref="ApplyMindAtticAuthConfiguration"/>) in the same context for the user foreign key.
    /// </summary>
    public static ModelBuilder ApplyMindAtticOrganizationConfiguration(this ModelBuilder b, string schema = DefaultSchema)
    {
        b.Entity<AuthOrganization>(e =>
        {
            e.ToTable("AuthOrganizations", schema);
            e.HasKey(x => x.Id);
            e.HasIndex(x => x.Slug).IsUnique();
            e.Property(x => x.Name).HasMaxLength(200).IsRequired();
            e.Property(x => x.Slug).HasMaxLength(80).IsRequired();
        });

        b.Entity<AuthMembership>(e =>
        {
            e.ToTable("AuthMemberships", schema);
            e.HasKey(x => x.Id);
            e.HasIndex(x => new { x.OrganizationId, x.UserId }).IsUnique();
            e.HasIndex(x => x.UserId);
            e.Property(x => x.Role).HasMaxLength(64).IsRequired();
            e.HasOne<AuthOrganization>().WithMany().HasForeignKey(x => x.OrganizationId).OnDelete(DeleteBehavior.Restrict);
            e.HasOne<AuthUser>().WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
        });

        b.Entity<AuthInvitation>(e =>
        {
            e.ToTable("AuthInvitations", schema);
            e.HasKey(x => x.Id);
            e.HasIndex(x => x.TokenHash).IsUnique();
            e.HasIndex(x => new { x.OrganizationId, x.NormalizedEmail });
            e.Property(x => x.Email).HasMaxLength(256).IsRequired();
            e.Property(x => x.NormalizedEmail).HasMaxLength(256).IsRequired();
            e.Property(x => x.Role).HasMaxLength(64).IsRequired();
            e.Property(x => x.TokenHash).HasMaxLength(64).IsFixedLength().IsRequired();
            e.HasOne<AuthOrganization>().WithMany().HasForeignKey(x => x.OrganizationId).OnDelete(DeleteBehavior.Restrict);
        });

        b.Entity<AuthOrganizationAudit>(e =>
        {
            e.ToTable("AuthOrganizationAudit", schema);
            e.HasKey(x => x.Id);
            e.HasIndex(x => new { x.OrganizationId, x.TimestampUtc });
            e.Property(x => x.Action).HasMaxLength(40).IsRequired();
            e.Property(x => x.Detail).HasMaxLength(256);
        });

        return b;
    }

    /// <summary>
    /// The opt-in external sign-in table (M.AUTH-T131): one row per account per provider identity, unique on
    /// (Provider, ProviderKey). Requires the core model in the same context for the user foreign key.
    /// </summary>
    public static ModelBuilder ApplyMindAtticExternalLoginConfiguration(this ModelBuilder b, string schema = DefaultSchema)
    {
        b.Entity<AuthExternalLogin>(e =>
        {
            e.ToTable("AuthExternalLogins", schema);
            e.HasKey(x => x.Id);
            e.HasIndex(x => new { x.Provider, x.ProviderKey }).IsUnique();
            e.HasIndex(x => new { x.UserId, x.Provider }).IsUnique();
            e.Property(x => x.Provider).HasMaxLength(32).IsRequired();
            e.Property(x => x.ProviderKey).HasMaxLength(256).IsRequired();
            e.Property(x => x.Email).HasMaxLength(256);
            e.HasOne<AuthUser>().WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
        });
        return b;
    }
}
