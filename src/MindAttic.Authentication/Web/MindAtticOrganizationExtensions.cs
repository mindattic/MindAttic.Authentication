using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using MindAttic.Authentication.Data;
using MindAttic.Authentication.Options;
using MindAttic.Authentication.Services;

namespace MindAttic.Authentication.Web;

public static class MindAtticOrganizationExtensions
{
    /// <summary>
    /// OPT-IN organizations and memberships. Call after <c>AddMindAtticAuthentication</c>. The app's
    /// <typeparamref name="TContext"/> must implement <see cref="IOrganizationDataContext"/> and apply the organization
    /// model (<c>ApplyMindAtticAuthConfiguration(organizations: true)</c>) with its own migration. Apps that never call this
    /// are unaffected: no tables, no services, no claims.
    /// </summary>
    public static IServiceCollection AddMindAtticOrganizations<TContext>(
        this IServiceCollection services, IConfiguration config, Action<AuthOrganizationOptions>? configure = null)
        where TContext : DbContext, IOrganizationDataContext
    {
        var settingsSection = (services.LastOrDefault(d => d.ServiceType == typeof(MindAtticAuthOptions))?.ImplementationInstance as MindAtticAuthOptions)?.SettingsSection
                              ?? MindAtticAuthSettings.LegacySection;
        var bound = services.AddOptions<AuthOrganizationOptions>()
            .Bind(config.GetSection($"{settingsSection}:{AuthOrganizationOptions.SectionName}"));
        if (configure is not null) bound.Configure(configure);
        bound.Validate(o => !string.IsNullOrWhiteSpace(o.MembershipClaimType)
                            && o.MfaRequiredRoles.All(r => !string.IsNullOrWhiteSpace(r) && !r.Contains('|'))
                            && o.Roles.All(r => !string.IsNullOrWhiteSpace(r) && !r.Contains('|')),
            "Invalid AuthOrganizationOptions").ValidateOnStart();

        services.AddScoped<IOrganizationDataContext>(sp => sp.GetRequiredService<TContext>());
        services.AddScoped<IOrganizationService, OrganizationService>();

        // Email invitations (M.AUTH-T35); need the secrets, hasher, policy and email sender AddMindAtticAuthentication registered.
        services.AddOptions<AuthInvitationOptions>()
            .Bind(config.GetSection($"{settingsSection}:{AuthOrganizationOptions.SectionName}:Invitations"))
            .Validate(o => o.TtlHours is > 0 and <= 24 * 30 && o.MaxSendsPerInvitation > 0 && o.MaxBulkRows > 0
                           && o.AcceptPath.StartsWith('/') && !o.AcceptPath.StartsWith("//"),
                "Invalid AuthInvitationOptions").ValidateOnStart();
        services.AddScoped<IInvitationService, InvitationService>();
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IMaClaimsAugmentor, OrganizationClaimsAugmentor>());
        return services;
    }
}
