using Microsoft.EntityFrameworkCore;
using MindAttic.Authentication.Entities;

namespace MindAttic.Authentication.Data;

/// <summary>
/// The data seam for the opt-in organization feature. A host that uses organizations has its <c>DbContext</c>
/// implement this (on top of <see cref="IAuthDataContext"/>) and applies the organization model; a host that
/// does not simply never implements it and sees no schema change.
/// </summary>
public interface IOrganizationDataContext : IAuthDataContext
{
    DbSet<AuthOrganization> AuthOrganizations { get; }
    DbSet<AuthMembership> AuthMemberships { get; }
    DbSet<AuthInvitation> AuthInvitations { get; }
    DbSet<AuthOrganizationAudit> AuthOrganizationAudit { get; }
}
