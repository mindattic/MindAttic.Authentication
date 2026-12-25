using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using MindAttic.Authentication.Web;

namespace MindAttic.Authentication.Tests.TestSupport;

/// <summary>
/// An in-memory host wired the way docs/INTEGRATION.md tells apps to: <c>AddMindAtticAuthentication</c>, then
/// <c>UseMindAtticAuthentication</c>, antiforgery and <c>MapMindAtticAuthEndpoints</c>. It runs as Production (so
/// the dev bypass is off and nothing touches %APPDATA%), on a fixed clock and its own in-memory database.
/// </summary>
public sealed class AuthTestHost : IAsyncDisposable
{
    private readonly WebApplication _app;

    private AuthTestHost(WebApplication app, FixedClock clock)
    {
        _app = app;
        Clock = clock;
        Client = app.GetTestClient();
        Client.BaseAddress = new Uri("https://localhost");   // the auth cookies are Secure
    }

    public FixedClock Clock { get; }
    public IServiceProvider Services => _app.Services;

    /// <summary>Sends requests to the host. It follows no redirects and keeps no cookies, so tests see each raw response.</summary>
    public HttpClient Client { get; }

    /// <param name="services">Registered after the library's own services, so a stub registered here wins.</param>
    /// <param name="before">Host middleware that runs before <c>UseMindAtticAuthentication</c>.</param>
    /// <param name="map">The host's own pages, beside the <c>/_ma-auth</c> endpoints.</param>
    /// <param name="settings">Configuration, for example <c>MindAttic:Auth:Mfa:RequireForAdmin</c>.</param>
    public static async Task<AuthTestHost> StartAsync(
        Action<IServiceCollection>? services = null,
        Action<WebApplication>? before = null,
        Action<WebApplication>? map = null,
        Dictionary<string, string?>? settings = null)
    {
        var clock = FixedClock.At(new DateTimeOffset(2026, 6, 6, 12, 0, 0, TimeSpan.Zero));
        var dbName = $"auth-host-{Guid.NewGuid():N}";

        // The empty builder reads no environment variables or appsettings files, so the machine can't change a result.
        var builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions { EnvironmentName = "Production" });
        builder.WebHost.UseTestServer();
        builder.Configuration.AddInMemoryCollection(settings ?? []);
        builder.Services.AddLogging();
        builder.Services.AddRouting();
        builder.Services.AddAntiforgery();
        builder.Services.AddSingleton<TimeProvider>(clock);
        builder.Services.AddDbContext<TestAuthDbContext>(o => o.UseInMemoryDatabase(dbName));
        builder.Services.AddMindAtticAuthentication<TestAuthDbContext>(builder.Configuration, o =>
        {
            o.AppName = "Tests";
            o.IsProduction = true;
            o.ConfigureDataProtection = dp => dp.UseEphemeralDataProtectionProvider();
        });
        services?.Invoke(builder.Services);

        var app = builder.Build();
        before?.Invoke(app);
        app.UseMindAtticAuthentication();
        app.UseAntiforgery();
        app.MapMindAtticAuthEndpoints();
        map?.Invoke(app);
        await app.StartAsync();
        return new AuthTestHost(app, clock);
    }

    /// <summary>
    /// A <c>Cookie</c> header value for a session signed in just now with these claims, encrypted by the host's own
    /// scheme. A user id and stamp are added; the stamp check is fresh, so no user row is needed until
    /// <see cref="Clock"/> moves on by the revalidation interval.
    /// </summary>
    public string SignedInCookie(params Claim[] claims)
    {
        var options = Services.GetRequiredService<IOptionsMonitor<CookieAuthenticationOptions>>().Get(MaSchemes.Cookie);
        var now = Clock.GetUtcNow();
        var identity = new ClaimsIdentity(
            [new Claim(MaClaims.UserId, Guid.NewGuid().ToString()), new Claim(MaClaims.SecurityStamp, "test-stamp"), .. claims],
            MaSchemes.Cookie);
        var properties = new AuthenticationProperties { IssuedUtc = now, ExpiresUtc = now + options.ExpireTimeSpan };
        properties.Items["la"] = now.ToString("O");
        properties.Items["sc"] = now.ToString("O");
        var ticket = new AuthenticationTicket(new ClaimsPrincipal(identity), properties, MaSchemes.Cookie);
        return $"{options.Cookie.Name}={options.TicketDataFormat.Protect(ticket)}";
    }

    /// <summary>GETs a path, signed in when <paramref name="cookie"/> is given.</summary>
    public Task<HttpResponseMessage> GetAsync(string path, string? cookie = null)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, path);
        if (cookie is not null) request.Headers.Add("Cookie", cookie);
        return Client.SendAsync(request);
    }

    public async ValueTask DisposeAsync()
    {
        Client.Dispose();
        await _app.DisposeAsync();
    }
}
