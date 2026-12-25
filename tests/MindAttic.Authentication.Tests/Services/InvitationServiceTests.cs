using Microsoft.Extensions.Logging.Abstractions;
using MindAttic.Authentication.Entities;
using MindAttic.Authentication.Options;
using MindAttic.Authentication.Services;
using MindAttic.Authentication.Tests.TestSupport;

namespace MindAttic.Authentication.Tests.Services;

/// <summary>Email invitations (M.AUTH-T35): single-use hashed tokens, expiry, resend/revoke caps, bulk CSV, anti-enumeration, MFA flag.</summary>
[TestFixture]
public sealed class InvitationServiceTests
{
    private sealed class CapturingSender : IAuthEmailSender
    {
        public List<(string To, string Link, string Org)> Invites { get; } = [];
        public Task SendPasswordResetAsync(string toEmail, string resetLink, CancellationToken ct = default) => Task.CompletedTask;
        public Task SendSecurityAlertAsync(string toEmail, string subject, string body, CancellationToken ct = default) => Task.CompletedTask;
        public Task SendInvitationAsync(string toEmail, string inviteLink, string organizationName, DateTime expiresUtc, CancellationToken ct = default)
        {
            Invites.Add((toEmail, inviteLink, organizationName));
            return Task.CompletedTask;
        }
        public string LastToken() => Uri.UnescapeDataString(Invites[^1].Link[(Invites[^1].Link.IndexOf("?token=", StringComparison.Ordinal) + 7)..]);
    }

    private sealed class Fx
    {
        public required TestOrgDbContext Db;
        public required InvitationService Svc;
        public required CapturingSender Email;
        public required FixedClock Clock;
        public required Guid Org;
        public required FakeAuditWriter Audit;
    }

    private sealed class Gate(Func<InvitationAcceptRequest, InvitationAcceptDecision> answer) : IInvitationAcceptGate
    {
        public Func<InvitationAcceptRequest, InvitationAcceptDecision> Answer { get; set; } = answer;
        public List<InvitationAcceptRequest> Asked { get; } = [];
        public Task<InvitationAcceptDecision> CheckAsync(InvitationAcceptRequest request, CancellationToken ct = default)
        {
            Asked.Add(request);
            return Task.FromResult(Answer(request));
        }
    }

    private static async Task<Fx> New(Action<AuthInvitationOptions>? configure = null, IInvitationAcceptGate? gate = null)
    {
        var db = TestOrgDbContext.NewInMemory();
        var clock = FixedClock.AtUtcNow();
        var orgOptions = Build.Opt(new AuthOrganizationOptions { Roles = ["Owner", "Admin", "Student"], MfaRequiredRoles = ["Owner", "Admin"] });
        var inv = new AuthInvitationOptions { PublicBaseUrl = "https://app.example.com" };
        configure?.Invoke(inv);
        var email = new CapturingSender();
        var audit = new FakeAuditWriter();
        var svc = new InvitationService(db, Build.Hasher(), new FakePasswordPolicy(), new FakeAuthSecrets(), email, audit,
            orgOptions, Build.Opt(inv), Build.Opt(new AuthResetOptions()), clock, NullLogger<InvitationService>.Instance, gate);
        var org = (await new OrganizationService(db, orgOptions, clock).CreateAsync("Acme")).Id!.Value;
        return new Fx { Db = db, Svc = svc, Email = email, Clock = clock, Org = org, Audit = audit };
    }

    [Test]
    public async Task Accept_HostRefuses_ShowsItsMessage_WritesNothing_AndTheInvitationStaysOpen()
    {
        var gate = new Gate(_ => InvitationAcceptDecision.Refuse("No free seat."));
        var f = await New(gate: gate);
        await f.Svc.InviteAsync(f.Org, "pat@example.com", "Student");
        var token = f.Email.LastToken();

        var refused = await f.Svc.AcceptAsync(token, null, "A-Very-Long-Passphrase-1", "ip", "ua");
        Assert.That(refused, Is.EqualTo(new AcceptInviteResult(false, "No free seat.") { RefusedByHost = true }));
        Assert.That(gate.Asked, Is.EqualTo(new[] { new InvitationAcceptRequest(f.Org, "Student", null) }));
        Assert.That(f.Db.AuthUsers, Is.Empty);
        Assert.That(f.Db.AuthMemberships, Is.Empty);
        Assert.That(f.Db.AuthInvitations.Single().ConsumedUtc, Is.Null);
        Assert.That(f.Audit.Entries.Single().Reason, Is.EqualTo(AuthReasonCode.PolicyRejected));

        gate.Answer = _ => InvitationAcceptDecision.Allow;
        Assert.That((await f.Svc.AcceptAsync(token, null, "A-Very-Long-Passphrase-1", "ip", "ua")).Ok, Is.True, "the same link works once a seat is free");
    }

    [Test]
    public async Task AcceptExisting_HostRefuses_LeavesTheAccountAndInvitationAsTheyWere()
    {
        var gate = new Gate(_ => InvitationAcceptDecision.Refuse("No free seat."));
        var f = await New(gate: gate);
        var sam = new AuthUser { UserName = "sam", NormalizedUserName = "SAM", Email = "sam@example.com", NormalizedEmail = "SAM@EXAMPLE.COM", PasswordHash = "x", CreatedUtc = DateTime.UtcNow };
        f.Db.AuthUsers.Add(sam);
        await f.Db.SaveChangesAsync();
        await f.Svc.InviteAsync(f.Org, "sam@example.com", "Admin");
        var token = f.Email.LastToken();
        var stamp = sam.SecurityStamp;

        var refused = await f.Svc.AcceptExistingAsync(token, sam.Id, "ip", "ua");
        Assert.That(refused, Is.EqualTo(new AcceptInviteResult(false, "No free seat.") { RefusedByHost = true }));
        Assert.That(gate.Asked, Is.EqualTo(new[] { new InvitationAcceptRequest(f.Org, "Admin", sam.Id) }));
        Assert.That(f.Db.AuthMemberships, Is.Empty);
        Assert.That(f.Db.AuthInvitations.Single().ConsumedUtc, Is.Null);
        Assert.That(sam, Has.Property("SecurityStamp").EqualTo(stamp).And.Property("MustEnrollMfa").False);

        gate.Answer = _ => InvitationAcceptDecision.Allow;
        Assert.That((await f.Svc.AcceptExistingAsync(token, sam.Id, "ip", "ua")).Ok, Is.True);
    }

    [Test]
    public async Task Accept_GateThrowsOrGivesNoMessage_RefusesWithTheGenericMessage()
    {
        var gate = new Gate(_ => throw new InvalidOperationException("billing is down"));
        var f = await New(gate: gate);
        await f.Svc.InviteAsync(f.Org, "pat@example.com", "Student");
        var token = f.Email.LastToken();

        Assert.That(await f.Svc.AcceptAsync(token, null, "A-Very-Long-Passphrase-1", "ip", "ua"), Is.EqualTo(AcceptInviteResult.Fail()));
        gate.Answer = _ => InvitationAcceptDecision.Refuse(" ");
        Assert.That(await f.Svc.AcceptAsync(token, null, "A-Very-Long-Passphrase-1", "ip", "ua"), Is.EqualTo(AcceptInviteResult.Fail()));
        Assert.That(f.Db.AuthUsers, Is.Empty);
        Assert.That(f.Db.AuthInvitations.Single().ConsumedUtc, Is.Null);
    }

    [Test]
    public async Task Accept_InvalidLinkOrWrongAccount_NeverAsksTheHost()
    {
        var gate = new Gate(_ => InvitationAcceptDecision.Refuse("No free seat."));
        var f = await New(gate: gate);
        var eve = new AuthUser { UserName = "eve", NormalizedUserName = "EVE", Email = "eve@example.com", NormalizedEmail = "EVE@EXAMPLE.COM", PasswordHash = "x", CreatedUtc = DateTime.UtcNow };
        f.Db.AuthUsers.Add(eve);
        await f.Db.SaveChangesAsync();
        await f.Svc.InviteAsync(f.Org, "pat@example.com", "Student");

        Assert.That(await f.Svc.AcceptAsync("not-a-token", null, "A-Very-Long-Passphrase-1", "ip", "ua"), Is.EqualTo(AcceptInviteResult.Fail()));
        Assert.That(await f.Svc.AcceptExistingAsync("not-a-token", eve.Id, "ip", "ua"), Is.EqualTo(AcceptInviteResult.Fail()));
        Assert.That(await f.Svc.AcceptExistingAsync(f.Email.LastToken(), eve.Id, "ip", "ua"), Is.EqualTo(AcceptInviteResult.Fail()));
        Assert.That(gate.Asked, Is.Empty);
    }

    [Test]
    public async Task Invite_SendsLink_StoresOnlyAHash()
    {
        var f = await New();
        var r = await f.Svc.InviteAsync(f.Org, "Pat@Example.com", "Student");
        Assert.That(r.Ok, Is.True);
        var token = f.Email.LastToken();
        Assert.That(f.Email.Invites[0].Link, Does.StartWith("https://app.example.com/account/accept-invite?token="));
        var row = f.Db.AuthInvitations.Single();
        Assert.That(row.TokenHash, Has.Length.EqualTo(64));
        Assert.That(row.TokenHash, Does.Not.Contain(token));
        Assert.That(f.Db.AuthOrganizationAudit.Select(a => a.Action), Does.Contain("invite.create"));
        Assert.That(f.Db.AuthOrganizationAudit.Single(a => a.Action == "invite.create").Detail, Does.Not.Contain("Pat@Example.com"), "audit holds a masked address");
    }

    [Test]
    public async Task Invite_FailsClosed_WithoutBaseUrl_BadRoleBadEmail_OwnerByNonOwner()
    {
        var noUrl = await New(o => o.PublicBaseUrl = "");
        Assert.That((await noUrl.Svc.InviteAsync(noUrl.Org, "a@b.co", "Student")).Ok, Is.False);

        var f = await New();
        Assert.That((await f.Svc.InviteAsync(f.Org, "a@b.co", "Wizard")).Ok, Is.False);
        Assert.That((await f.Svc.InviteAsync(f.Org, "not an email", "Student")).Ok, Is.False);
        Assert.That((await f.Svc.InviteAsync(f.Org, "Pat <a@b.co>", "Student")).Ok, Is.False, "no display names");
        Assert.That((await f.Svc.InviteAsync(f.Org, "a@b.co", "Owner", actingRole: "Admin")).Ok, Is.False);
        Assert.That(f.Email.Invites, Is.Empty);
    }

    [Test]
    public async Task Accept_CreatesAccountAndMembership_TokenIsSingleUse_NoSessionIsCreated()
    {
        var f = await New();
        await f.Svc.InviteAsync(f.Org, "pat@example.com", "Student");
        var token = f.Email.LastToken();

        var preview = await f.Svc.PreviewAsync(token);
        Assert.That(preview, Is.Not.Null);
        Assert.That(preview!.AccountExists, Is.False);
        Assert.That(preview.OrganizationName, Is.EqualTo("Acme"));

        var ok = await f.Svc.AcceptAsync(token, null, "A-Very-Long-Passphrase-1", "127.0.0.1", "ua");
        Assert.That(ok.Ok, Is.True);
        var user = f.Db.AuthUsers.Single();
        Assert.That(user.UserName, Is.EqualTo("pat@example.com"));
        Assert.That(user.EmailVerified, Is.True);
        Assert.That(user.PasswordHash, Does.StartWith("$argon2id$"));
        Assert.That(user.MustEnrollMfa, Is.False, "Student does not require MFA");
        Assert.That(f.Db.AuthMemberships.Single(), Has.Property("Role").EqualTo("Student").And.Property("IsActive").True);
        Assert.That(f.Db.AuthSessions, Is.Empty, "accepting never signs in");

        Assert.That((await f.Svc.AcceptAsync(token, null, "Another-Long-Passphrase-2", "127.0.0.1", "ua")).Ok, Is.False, "reuse refused");
        Assert.That(await f.Svc.PreviewAsync(token), Is.Null);
        Assert.That(f.Db.AuthUsers.Count(), Is.EqualTo(1));
    }

    [Test]
    public async Task Accept_RoleThatRequiresMfa_FlagsEnrollment()
    {
        var f = await New();
        await f.Svc.InviteAsync(f.Org, "boss@example.com", "Admin");
        Assert.That((await f.Svc.AcceptAsync(f.Email.LastToken(), "boss.user", "A-Very-Long-Passphrase-1", "ip", "ua")).Ok, Is.True);
        Assert.That(f.Db.AuthUsers.Single(), Has.Property("MustEnrollMfa").True.And.Property("UserName").EqualTo("boss.user"));
    }

    [Test]
    public async Task Accept_ExpiredAndRevoked_AreRefused()
    {
        var f = await New();
        await f.Svc.InviteAsync(f.Org, "late@example.com", "Student");
        var late = f.Email.LastToken();
        f.Clock.Advance(TimeSpan.FromHours(73));
        Assert.That((await f.Svc.AcceptAsync(late, null, "A-Very-Long-Passphrase-1", "ip", "ua")).Ok, Is.False);

        await f.Svc.InviteAsync(f.Org, "gone@example.com", "Student");
        var token = f.Email.LastToken();
        var id = f.Db.AuthInvitations.Single(i => i.NormalizedEmail == "GONE@EXAMPLE.COM").Id;
        Assert.That((await f.Svc.RevokeAsync(f.Org, id)).Ok, Is.True);
        Assert.That((await f.Svc.AcceptAsync(token, null, "A-Very-Long-Passphrase-1", "ip", "ua")).Ok, Is.False);
        Assert.That(f.Db.AuthUsers, Is.Empty);
        Assert.That(f.Audit.Entries.Count(e => e.EventType == AuthEventType.Invitation && e.Outcome == AuthOutcome.Failure), Is.EqualTo(2));
    }

    [Test]
    public async Task Resend_IssuesNewToken_OldLinkDies_AndIsRateCapped()
    {
        var f = await New();
        await f.Svc.InviteAsync(f.Org, "pat@example.com", "Student");
        var first = f.Email.LastToken();
        var id = f.Db.AuthInvitations.Single().Id;

        Assert.That((await f.Svc.ResendAsync(f.Org, id)).Ok, Is.False, "too soon");
        f.Clock.Advance(TimeSpan.FromMinutes(2));
        Assert.That((await f.Svc.ResendAsync(f.Org, id)).Ok, Is.True);
        Assert.That(f.Email.LastToken(), Is.Not.EqualTo(first));
        Assert.That(await f.Svc.PreviewAsync(first), Is.Null, "the old link stops working");
        Assert.That(await f.Svc.PreviewAsync(f.Email.LastToken()), Is.Not.Null);

        for (var i = 0; i < 10; i++) { f.Clock.Advance(TimeSpan.FromMinutes(2)); await f.Svc.ResendAsync(f.Org, id); }
        Assert.That(f.Db.AuthInvitations.Single().SendCount, Is.EqualTo(5), "MaxSendsPerInvitation");
    }

    [Test]
    public async Task ExistingAccount_SameOutcomeForInviter_AndAcceptsOnlyBySignedInHolderOfThatEmail()
    {
        var f = await New();
        var existing = new AuthUser { UserName = "sam", NormalizedUserName = "SAM", Email = "sam@example.com", NormalizedEmail = "SAM@EXAMPLE.COM", PasswordHash = "x", CreatedUtc = DateTime.UtcNow };
        var other = new AuthUser { UserName = "eve", NormalizedUserName = "EVE", Email = "eve@example.com", NormalizedEmail = "EVE@EXAMPLE.COM", PasswordHash = "x", CreatedUtc = DateTime.UtcNow };
        f.Db.AuthUsers.AddRange(existing, other);
        await f.Db.SaveChangesAsync();

        var known = await f.Svc.InviteAsync(f.Org, "sam@example.com", "Student");
        var unknown = await f.Svc.InviteAsync(f.Org, "new@example.com", "Student");
        Assert.That(known.Ok, Is.EqualTo(unknown.Ok));
        Assert.That(known.Message.Replace("sam@example.com", "X"), Is.EqualTo(unknown.Message.Replace("new@example.com", "X")), "no existence oracle for the inviter");

        var token = f.Email.Invites.Single(i => i.To == "sam@example.com").Link.Split("?token=")[1];
        token = Uri.UnescapeDataString(token);
        Assert.That((await f.Svc.PreviewAsync(token))!.AccountExists, Is.True);
        Assert.That((await f.Svc.AcceptAsync(token, null, "A-Very-Long-Passphrase-1", "ip", "ua")).Ok, Is.False, "never creates a second account for an address that has one");
        Assert.That((await f.Svc.AcceptExistingAsync(token, other.Id, "ip", "ua")).Ok, Is.False, "a different account cannot take it");
        var stamp = existing.SecurityStamp;
        Assert.That((await f.Svc.AcceptExistingAsync(token, existing.Id, "ip", "ua")).Ok, Is.True);
        Assert.That(f.Db.AuthMemberships.Single(m => m.UserId == existing.Id).Role, Is.EqualTo("Student"));
        Assert.That(existing.SecurityStamp, Is.Not.EqualTo(stamp));
        Assert.That((await f.Svc.AcceptExistingAsync(token, existing.Id, "ip", "ua")).Ok, Is.False, "single use");
    }

    [Test]
    public async Task BulkCsv_ParsesHeaderRoleDefaults_Duplicates_AndCap()
    {
        var f = await New(o => o.MaxBulkRows = 5);
        var csv = "email,role\r\na@example.com\r\nb@example.com,Admin\r\n# comment\r\n\r\n\"c@example.com\", Student\r\nA@example.com\r\nbad\r\n";
        var r = await f.Svc.InviteBulkCsvAsync(f.Org, csv, "Student");
        Assert.That(r.Rows.Select(x => x.Ok), Is.EqualTo(new[] { true, true, true, false, false }));
        Assert.That(f.Db.AuthInvitations.Single(i => i.NormalizedEmail == "B@EXAMPLE.COM").Role, Is.EqualTo("Admin"));
        Assert.That(f.Db.AuthInvitations.Single(i => i.NormalizedEmail == "A@EXAMPLE.COM").Role, Is.EqualTo("Student"));

        var tooMany = await f.Svc.InviteBulkCsvAsync(f.Org, "a1@x.co\nb1@x.co\nc1@x.co\nd1@x.co\ne1@x.co\nf1@x.co", "Student");
        Assert.That(tooMany.Invited, Is.Zero);
    }
}
