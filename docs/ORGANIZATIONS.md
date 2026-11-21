# Organizations and memberships (opt-in)

Added in 8.0.0 (M.AUTH-T34). Multi-tenant apps give users **memberships** in **organizations**, each with an
app-defined role string. The feature is opt-in: an app that does not call `AddMindAtticOrganizations` is unchanged
(no tables, no services, no claims).

## Wiring

1. Your `DbContext` implements `IOrganizationDataContext` (it already implements `IAuthDataContext`):

   ```csharp
   public DbSet<AuthOrganization> AuthOrganizations => Set<AuthOrganization>();
   public DbSet<AuthMembership> AuthMemberships => Set<AuthMembership>();
   public DbSet<AuthOrganizationAudit> AuthOrganizationAudit => Set<AuthOrganizationAudit>();
   ```

2. In `OnModelCreating`: `b.ApplyMindAtticAuthConfiguration(organizations: true);` (or call
   `ApplyMindAtticOrganizationConfiguration()` yourself), then add a migration. Tables (schema `auth`):
   `AuthOrganizations`, `AuthMemberships` (unique on organization + user; FK to the organization and, cascading, to
   `AuthUsers`), `AuthOrganizationAudit`. `AuthModel.OrganizationModelFingerprint` is `"auth-org-v1"`.

3. In `Program.cs`, after `AddMindAtticAuthentication`:

   ```csharp
   builder.Services.AddMindAtticOrganizations<MyDbContext>(builder.Configuration, o =>
   {
       o.OwnerRole = "Owner";
       o.Roles = ["Owner", "Admin", "Instructor", "Student"];
       o.MfaRequiredRoles = ["Owner", "Admin", "Instructor"];
       o.MembershipClaimType = "myapp:org";   // optional; default "ma:org"
   });
   ```

## `IOrganizationService`

The caller's own authorization decides who may manage an organization; the service enforces invariants. Pass
`actingRole` (the caller's role in the organization) when an organization member is acting, and `null` for platform
staff and system code.

| Method | Notes |
|---|---|
| `CreateAsync(name, createdBy?, ownerUserId?)` | Unique slug; optional first owner. |
| `AddMemberAsync` / `SetRoleAsync` | Add, restore, or change role. Only an owner grants the owner role or changes an owner's role. A role change signs the user out everywhere. |
| `RemoveMemberAsync` / `RestoreMemberAsync` | Deactivates or restores; the last active owner cannot be removed. Removal signs the user out everywhere. |
| `SetOrganizationActiveAsync` | Deactivating ends every member's sessions. |
| `MembershipsOfAsync(userId)` | Active memberships of active organizations. |
| `MembersAsync(organizationId)` | Memberships with user name and email. |

Every change writes an `AuthOrganizationAudit` row (action such as `member.role`, actor, subject, short detail) in the
same save as the change. No tokens, passwords or full emails are recorded.

## Claims

At sign-in the library adds one claim per active membership of an active organization, type
`AuthOrganizationOptions.MembershipClaimType` (default `ma:org`), value `{organizationId:N}|{role}`. Claims are baked into
the cookie once, so a membership change rotates the user's `SecurityStamp`; the existing revalidation then signs the
old session out and the next sign-in carries the current memberships. Choosing which organization is "active" for a
request is the host's concern (Gadfly uses a cookie).

## Per-role MFA

Roles in `MfaRequiredRoles` require MFA. Granting one to a user without MFA sets `MustEnrollMfa`; and if any held role
requires MFA, the sign-in carries `ma:omfa=1`, so a session without `amr=mfa` is redirected to `/account/mfa/setup`
by the library's forced-step middleware, independent of `MfaOptions.RequireForAdmin`.
