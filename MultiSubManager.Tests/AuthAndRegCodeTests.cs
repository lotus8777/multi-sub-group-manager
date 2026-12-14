using Microsoft.EntityFrameworkCore;
using MultiSubManager.Services;

namespace MultiSubManager.Tests;

public class AuthAndRegCodeTests
{
    [Fact]
    public void PasswordHash_Pbkdf2_VerifiesCorrectly()
    {
        var (hash, _) = AuthService.MakePasswordHash("StrongPass123!");
        Assert.StartsWith("pbkdf2_sha256$600000$", hash);
        Assert.True(AuthService.VerifyStoredHash("StrongPass123!", hash));
        Assert.False(AuthService.VerifyStoredHash("WrongPass", hash));
    }

    [Fact]
    public async Task AdminSeed_RegCodeConsumption_AndRateLimit_WorkEndToEnd()
    {
        using var env = new TestEnv();
        await env.Initializer.InitializeAsync();

        Assert.True(await env.Auth.IsSetupRequiredAsync());
        var (okAdmin, errAdmin, admin) = await env.Auth.CreateFirstAdminAsync("alice", "AdminPass123!", "alice@example.com");
        Assert.True(okAdmin, errAdmin);
        Assert.NotNull(admin);
        Assert.True(admin.IsAdmin);
        Assert.False(await env.Auth.IsSetupRequiredAsync());

        // Verify 24 public groups and 72 builtin rules seeded
        await using (var db = await env.DbFactory.CreateDbContextAsync())
        {
            Assert.Equal(24, await db.PolicyGroups.CountAsync(g => g.OwnerId == admin.Id && g.Visibility == "public"));
            Assert.Equal(72, await db.BuiltinRules.CountAsync());
        }

        // Create 1-use registration code
        var (rcOk, _, code) = await env.Data.AddRegCodeAsync("INVITE1", 1, "test", "alice");
        Assert.True(rcOk);
        Assert.Equal("INVITE1", code);

        // Register bob
        var (regOk, _, regErr, bob) = await env.Auth.RegisterAsync(
            "bob", "BobPass123!", "BobPass123!", "bob@example.com", "INVITE1", "1.2.3.4", mailConfigured: false);
        Assert.True(regOk, regErr);
        Assert.NotNull(bob);
        Assert.False(bob.IsAdmin);

        // Bob gets 24 public policy groups copied
        await using (var db = await env.DbFactory.CreateDbContextAsync())
        {
            Assert.Equal(24, await db.PolicyGroups.CountAsync(g => g.OwnerId == bob.Id && g.Visibility == "public"));
        }

        // Exhausted reg code cannot be reused
        var (reg2Ok, _, reg2Err, _) = await env.Auth.RegisterAsync(
            "charlie", "Charlie123!", "Charlie123!", "charlie@example.com", "INVITE1", "1.2.3.5", mailConfigured: false);
        Assert.False(reg2Ok);
        Assert.Equal("注册码无效或已用完", reg2Err);

        // 5 failed logins trigger lockout
        for (var i = 0; i < 5; i++)
        {
            var (lOk, _, _, _) = await env.Auth.LoginAsync("bob", "WrongPass", "9.9.9.9");
            Assert.False(lOk);
        }
        var (lockedOk, lockedStatus, lockedErr, _) = await env.Auth.LoginAsync("bob", "BobPass123!", "9.9.9.9");
        Assert.False(lockedOk);
        Assert.Equal(429, lockedStatus);
        Assert.Contains("15 分钟", lockedErr);
    }
}
