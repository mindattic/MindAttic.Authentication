using Microsoft.Extensions.DependencyInjection;
using MindAttic.Authentication.Entities;
using MindAttic.Authentication.Options;
using MindAttic.Authentication.Services;
using MindAttic.Authentication.Tests.TestSupport;

namespace MindAttic.Authentication.Tests.Services;

/// <summary>Organizations and memberships (M.AUTH-T34): owner protection, role validation, per-role MFA, session revocation, audit.</summary>
[TestFixture]
public sealed class OrganizationServiceTests
{
    private static (OrganizationService svc, TestOrgDbContext db) New(Action<AuthOrganizationOptions>? configure = null)
    {
        var db = TestOrgDbContext.NewInMemory();
        var o = new AuthOrganizationOptions { Roles = ["Owner", "Admin", "Student"], MfaRequiredRoles = ["Owner", "Admin"] };
        configure?.Invoke(o);
        return (new OrganizationService(db, Build.Opt(o), FixedClock.AtUtcNow()), db);
    }

    private static async Task<AuthUser> User(TestOrgDbContext db, string name)
    {
        var u = new AuthUser { UserName = name, NormalizedUserName = IUserStore.Normalize(name), PasswordHash = "x", CreatedUtc = DateTime.UtcNow };
        db.AuthUsers.Add(u);
        await db.SaveChangesAsync();
        return u;
    }

    [Test]
    public async Task Create_WithOwner_AddsOwnerMembership_FlagsMfa_AndAudits()
    {
        var (svc, db) = New();
        var owner = await User(db, "erin");
        var r = await svc.CreateAsync("Acme School", ownerUserId: owner.Id);
        Assert.That(r.Ok, Is.True);
        Assert.That(db.AuthMemberships.Single().Role, Is.EqualTo("Owner"));
        Assert.That(db.AuthUsers.Single().MustEnrollMfa, Is.True);
        Assert.That(db.AuthOrganizationAudit.Select(a => a.Action), Is.EquivalentTo(new[] { "org.create", "member.add" }));
        Assert.That((await svc.CreateAsync("acme   school")).Ok, Is.False, "duplicate slug");
    }

    [Test]
    public async Task Roles_AreValidated_FailClosed()
    {
        var (svc, db) = New();
        var org = (await svc.CreateAsync("Acme")).Id!.Value;
        var u = await User(db, "u1");
        Assert.That((await svc.AddMemberAsync(org, u.Id, "Wizard")).Ok, Is.False, "not in Roles");
        Assert.That((await svc.AddMemberAsync(org, u.Id, "Stu|dent")).Ok, Is.False, "the claim separator is refused");
        Assert.That((await svc.AddMemberAsync(org, Guid.NewGuid(), "Student")).Ok, Is.False, "unknown account");
        Assert.That((await svc.AddMemberAsync(org, u.Id, "Student")).Ok, Is.True);
        Assert.That(db.AuthUsers.Single().MustEnrollMfa, Is.False, "Student does not require MFA");
    }

    [Test]
    public async Task OwnerProtection_OnlyOwnerGrantsOrChangesOwner_AndOneOwnerRemains()
    {
        var (svc, db) = New();
        var owner = await User(db, "owner");
        var admin = await User(db, "admin");
        var org = (await svc.CreateAsync("Acme", ownerUserId: owner.Id)).Id!.Value;
        await svc.AddMemberAsync(org, admin.Id, "Admin");

        Assert.That((await svc.AddMemberAsync(org, admin.Id, "Owner", actingRole: "Admin")).Ok, Is.False);
        Assert.That((await svc.SetRoleAsync(org, owner.Id, "Student", actingRole: "Admin")).Ok, Is.False);
        Assert.That((await svc.RemoveMemberAsync(org, owner.Id, actingRole: "Admin")).Ok, Is.False);
        Assert.That((await svc.RemoveMemberAsync(org, owner.Id, actingRole: "Owner")).Message, Does.Contain("at least one active owner"));
        Assert.That((await svc.SetRoleAsync(org, owner.Id, "Admin", actingRole: "Owner")).Ok, Is.False, "demoting the only owner");

        Assert.That((await svc.AddMemberAsync(org, admin.Id, "Owner", actingRole: "Owner")).Ok, Is.True);
        Assert.That((await svc.RemoveMemberAsync(org, owner.Id, actingRole: "Owner")).Ok, Is.True);
    }

    [Test]
    public async Task RoleChangeAndRemoval_RotateTheStamp_ButAddingDoesNot()
    {
        var (svc, db) = New();
        var org = (await svc.CreateAsync("Acme")).Id!.Value;
        var u = await User(db, "u1");
        var stamp0 = u.SecurityStamp;
        await svc.AddMemberAsync(org, u.Id, "Student");
        Assert.That(db.AuthUsers.Single().SecurityStamp, Is.EqualTo(stamp0));
        await svc.SetRoleAsync(org, u.Id, "Admin");
        var stamp1 = db.AuthUsers.Single().SecurityStamp;
        Assert.That(stamp1, Is.Not.EqualTo(stamp0));
        await svc.RemoveMemberAsync(org, u.Id);
        Assert.That(db.AuthUsers.Single().SecurityStamp, Is.Not.EqualTo(stamp1));
        Assert.That(await svc.MembershipsOfAsync(u.Id), Is.Empty, "removed members have no active membership");
        Assert.That((await svc.RestoreMemberAsync(org, u.Id)).Ok, Is.True);
        Assert.That((await svc.MembershipsOfAsync(u.Id)).Single().Role, Is.EqualTo("Admin"));
    }

    [Test]
    public async Task Claims_StampOneClaimPerMembership_AndOrgMfaFlag()
    {
        var (svc, db) = New();
        var a = (await svc.CreateAsync("Acme")).Id!.Value;
        var b = (await svc.CreateAsync("Beta")).Id!.Value;
        var u = await User(db, "u1");
        await svc.AddMemberAsync(a, u.Id, "Student");
        await svc.AddMemberAsync(b, u.Id, "Admin");

        var services = new ServiceCollection()
            .AddSingleton<IOrganizationService>(svc)
            .AddSingleton(Build.Opt(new AuthOrganizationOptions { MembershipClaimType = "gadfly:org", MfaRequiredRoles = ["Admin"] }))
            .BuildServiceProvider();
        var identity = new System.Security.Claims.ClaimsIdentity([new(MaClaims.UserId, u.Id.ToString())]);
        await new MindAttic.Authentication.Web.OrganizationClaimsAugmentor().AugmentAsync(identity, services, default);
        Assert.That(identity.FindAll("gadfly:org").Select(c => c.Value),
            Is.EquivalentTo(new[] { $"{a:N}|Student", $"{b:N}|Admin" }));
        Assert.That(identity.HasClaim(MaClaims.OrgMfaRequired, "1"), Is.True);
    }
}
