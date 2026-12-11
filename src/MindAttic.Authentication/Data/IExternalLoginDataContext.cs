using Microsoft.EntityFrameworkCore;
using MindAttic.Authentication.Entities;

namespace MindAttic.Authentication.Data;

/// <summary>
/// The data seam for opt-in external sign-in (M.AUTH-T131). A host that offers Google, Facebook or GitHub sign-in has
/// its <c>DbContext</c> implement this and apply the external-login model with its own migration.
/// </summary>
public interface IExternalLoginDataContext : IAuthDataContext
{
    DbSet<AuthExternalLogin> AuthExternalLogins { get; }
}
