using Microsoft.EntityFrameworkCore;
using MindAttic.Authentication.Data;
using MindAttic.Authentication.Entities;

namespace MindAttic.Authentication.Tests.TestSupport;

/// <summary>An in-memory context that opts in to the organization model (IOrganizationDataContext).</summary>
public sealed class TestOrgDbContext(DbContextOptions<TestOrgDbContext> options)
    : DbContext(options), IOrganizationDataContext
{
    public DbSet<AuthUser> AuthUsers => Set<AuthUser>();
    public DbSet<AuthUserMfa> AuthUserMfa => Set<AuthUserMfa>();
    public DbSet<AuthRecoveryCode> AuthRecoveryCodes => Set<AuthRecoveryCode>();
    public DbSet<AuthSession> AuthSessions => Set<AuthSession>();
    public DbSet<AuthLoginThrottle> AuthLoginThrottles => Set<AuthLoginThrottle>();
    public DbSet<AuthAuditLog> AuthAuditLog => Set<AuthAuditLog>();
    public DbSet<AuthPasswordHistory> AuthPasswordHistory => Set<AuthPasswordHistory>();
    public DbSet<AuthPasswordResetToken> AuthPasswordResetTokens => Set<AuthPasswordResetToken>();
    public DbSet<AuthOrganization> AuthOrganizations => Set<AuthOrganization>();
    public DbSet<AuthMembership> AuthMemberships => Set<AuthMembership>();
    public DbSet<AuthInvitation> AuthInvitations => Set<AuthInvitation>();
    public DbSet<AuthOrganizationAudit> AuthOrganizationAudit => Set<AuthOrganizationAudit>();

    protected override void OnModelCreating(ModelBuilder modelBuilder) =>
        modelBuilder.ApplyMindAtticAuthConfiguration(organizations: true);

    public static TestOrgDbContext NewInMemory()
    {
        var options = new DbContextOptionsBuilder<TestOrgDbContext>()
            .UseInMemoryDatabase($"auth-org-tests-{Guid.NewGuid():N}")
            .EnableSensitiveDataLogging()
            .Options;
        return new TestOrgDbContext(options);
    }
}
