using Microsoft.EntityFrameworkCore;
using MindAttic.Authentication.Entities;
using MindAttic.Authentication.Services;
using MindAttic.Authentication.Tests.TestSupport;

namespace MindAttic.Authentication.Tests.Services;

/// <summary>
/// User lookup and rehash. Names match by their normalized form (FormKC, trimmed, upper-case) with the
/// display name as a fallback, and a transparent rehash must not sign anyone out.
/// </summary>
[TestFixture]
public sealed class UserStoreTests
{
    private static async Task<AuthUser> Seed(TestAuthDbContext db, string userName, string? displayName = null)
    {
        var user = new AuthUser
        {
            UserName = userName,
            NormalizedUserName = userName.ToUpperInvariant(),
            DisplayName = displayName,
            NormalizedDisplayName = displayName?.ToUpperInvariant(),
            Role = "User",
        };
        db.AuthUsers.Add(user);
        await db.SaveChangesAsync();
        return user;
    }

    [TestCase("aLiCe", TestName = "FindByUserName_IgnoresCase")]
    [TestCase("  alice\t", TestName = "FindByUserName_IgnoresPadding")]
    [TestCase("\uFF21\uFF4C\uFF49\uFF43\uFF45", TestName = "FindByUserName_IgnoresWidth")]
    [TestCase("\u3000alice\u3000", TestName = "FindByUserName_IgnoresIdeographicPadding")]
    public async Task FindByUserName_MatchesTheNormalizedName(string typed)
    {
        await using var db = TestAuthDbContext.NewInMemory();
        await Seed(db, "bob");
        var alice = await Seed(db, "alice");

        var found = await new UserStore(db).FindByUserNameAsync(typed);

        Assert.That(found?.Id, Is.EqualTo(alice.Id));
    }

    [Test]
    public async Task FindByUserName_FallsBackToDisplayName()
    {
        await using var db = TestAuthDbContext.NewInMemory();
        await Seed(db, "bob");
        var user = await Seed(db, "asmith", "Alice Smith");

        var found = await new UserStore(db).FindByUserNameAsync(" alice SMITH ");

        Assert.That(found?.Id, Is.EqualTo(user.Id));
    }

    [Test]
    public async Task FindByUserName_PrefersUserNameOverAnotherUsersDisplayName()
    {
        await using var db = TestAuthDbContext.NewInMemory();
        await Seed(db, "mallory", "Alice");
        var alice = await Seed(db, "alice");

        var found = await new UserStore(db).FindByUserNameAsync("Alice");

        Assert.That(found?.Id, Is.EqualTo(alice.Id), "a display name must not shadow a real username");
    }

    [Test]
    public async Task FindByUserName_Unknown_ReturnsNull()
    {
        await using var db = TestAuthDbContext.NewInMemory();
        await Seed(db, "alice");

        Assert.That(await new UserStore(db).FindByUserNameAsync("nobody"), Is.Null);
    }

    [Test]
    public async Task ApplyRehash_ClearsLegacyScheme_WithoutRotatingSecurityStamp()
    {
        await using var db = TestAuthDbContext.NewInMemory();
        var user = await Seed(db, "legacy");
        user.PasswordHash = "old-hash";
        user.LegacyHashScheme = "bcrypt";
        await db.SaveChangesAsync();
        var stamp = user.SecurityStamp;
        var store = new UserStore(db);

        store.ApplyRehash(user, "new-hash", "v2");
        await store.SaveChangesAsync();

        var saved = db.AuthUsers.AsNoTracking().Single();
        Assert.Multiple(() =>
        {
            Assert.That(saved.PasswordHash, Is.EqualTo("new-hash"));
            Assert.That(saved.PasswordPepperKeyId, Is.EqualTo("v2"));
            Assert.That(saved.LegacyHashScheme, Is.Null);
            Assert.That(saved.SecurityStamp, Is.EqualTo(stamp), "a transparent rehash must keep live sessions signed in");
        });
    }
}
