using System.Security.Claims;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using MindAttic.Authentication.Options;
using MindAttic.Authentication.Services;

namespace MindAttic.Authentication.Web;

/// <summary>
/// Stamps the user's active memberships onto the sign-in cookie (one <see cref="AuthOrganizationOptions.MembershipClaimType"/>
/// claim per membership, <c>{organizationId:N}|{role}</c>), plus <see cref="MaClaims.OrgMfaRequired"/> when any held role
/// requires MFA. Registered by <c>AddMindAtticOrganizations</c>; claims are baked once at sign-in, so a membership change
/// rotates the account's SecurityStamp (see <see cref="IOrganizationService"/>).
/// </summary>
public sealed class OrganizationClaimsAugmentor : IMaClaimsAugmentor
{
    public async ValueTask AugmentAsync(ClaimsIdentity identity, IServiceProvider services, CancellationToken ct)
    {
        if (!Guid.TryParse(identity.FindFirst(MaClaims.UserId)?.Value, out var userId)) return;
        var o = services.GetRequiredService<IOptions<AuthOrganizationOptions>>().Value;
        var orgs = services.GetRequiredService<IOrganizationService>();
        var mfa = false;
        foreach (var m in await orgs.MembershipsOfAsync(userId, ct))
        {
            identity.AddClaim(new Claim(o.MembershipClaimType, $"{m.Organization.Id:N}|{m.Role}"));
            mfa |= o.RequiresMfa(m.Role);
        }
        if (mfa) identity.AddClaim(new Claim(MaClaims.OrgMfaRequired, "1"));
    }
}
