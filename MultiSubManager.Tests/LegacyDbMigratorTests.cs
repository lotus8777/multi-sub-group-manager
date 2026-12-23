using Microsoft.AspNetCore.Hosting;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using MultiSubManager.Data;
using MultiSubManager.Services;

namespace MultiSubManager.Tests;

public sealed class LegacyDbMigratorTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _legacyDbPath;

    public LegacyDbMigratorTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"msm_mig_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
        _legacyDbPath = Path.Combine(_tempDir, "panel.db");
    }

    public void Dispose()
    {
        GC.SuppressFinalize(this);
        try { Directory.Delete(_tempDir, recursive: true); } catch { }
    }

    [Fact]
    public async Task MigrateAsync_ImportsAllTablesAndBuildLogsPreservingCredentials()
    {
        // Build legacy panel.db matching production schema
        var (adminHash, adminSalt) = AuthService.MakePasswordHash("SuperSecret!123");
        await using (var conn = new SqliteConnection($"Data Source={_legacyDbPath}"))
        {
            await conn.OpenAsync();
            var sql = """
                CREATE TABLE config (key TEXT PRIMARY KEY, value TEXT);
                CREATE TABLE users (username TEXT PRIMARY KEY, pw_hash TEXT, created TEXT, sub_token TEXT, is_admin INTEGER, email TEXT, email_verified INTEGER, session_ver INTEGER, disabled INTEGER, salt TEXT);
                CREATE TABLE sources (owner TEXT, id TEXT, name TEXT, url TEXT, ai INTEGER, insecure INTEGER, enabled INTEGER, pgroups TEXT, sort INTEGER);
                CREATE TABLE fetch_meta (owner TEXT, sid TEXT, time REAL, count INTEGER, ok INTEGER, error TEXT, last_ok_time REAL, prev_count INTEGER);
                CREATE TABLE single_nodes (owner TEXT, id TEXT, name TEXT, link TEXT, clash TEXT, enabled INTEGER, groups_json TEXT, pgroups TEXT, region TEXT, created TEXT, sort INTEGER);
                CREATE TABLE node_overrides (owner TEXT, id TEXT, enabled INTEGER, groups_json TEXT, pgroups TEXT);
                CREATE TABLE custom_groups (owner TEXT, name TEXT, type TEXT, interval INTEGER, tolerance INTEGER, url TEXT, sort INTEGER, visibility TEXT, region TEXT, prefix TEXT, include_country TEXT, suffix TEXT, wide INTEGER, sort_order INTEGER);
                CREATE TABLE builtin_rules (key TEXT PRIMARY KEY, label TEXT, match TEXT, default_target TEXT, sort INTEGER);
                CREATE TABLE rule_overrides (owner TEXT, key TEXT, target TEXT, enabled INTEGER, sort INTEGER);
                CREATE TABLE custom_rules (type TEXT, value TEXT, target TEXT, enabled INTEGER, comment TEXT, sort INTEGER, owner TEXT);
                CREATE TABLE reg_codes (code TEXT PRIMARY KEY, max_uses INTEGER, used INTEGER, enabled INTEGER, note TEXT, created TEXT);
                CREATE TABLE mail_tokens (token_hash TEXT PRIMARY KEY, kind TEXT, username TEXT, email TEXT, expires REAL, used INTEGER);
                CREATE TABLE op_log (id INTEGER PRIMARY KEY AUTOINCREMENT, time REAL, actor TEXT, action TEXT, detail TEXT);
                """;
            await using (var cmd = conn.CreateCommand())
            {
                cmd.CommandText = sql;
                await cmd.ExecuteNonQueryAsync();
            }

            await ExecAsync(conn, "INSERT INTO config VALUES ('domain','sub.1x2y.uk'), ('smtp_host','smtp.resend.com')");
            await ExecAsync(conn,
                "INSERT INTO users VALUES (@u, @h, '2026-12-02T12:59:08Z', 'tok_admin_32chars_123456789012', 1, 'admin@example.com', 1, 13, 0, @s)",
                ("@u", "3x4y"), ("@h", adminHash), ("@s", adminSalt));
            await ExecAsync(conn,
                "INSERT INTO users VALUES ('alice', @h, '2026-12-05T11:22:38Z', 'tok_alice_32chars_123456789012', 0, '', 0, 5, 0, @s)",
                ("@h", adminHash), ("@s", adminSalt));

            await ExecAsync(conn, "INSERT INTO sources VALUES ('3x4y', 'src1', 'AirportA', 'https://example.com/sub', 1, 0, 1, '[\"AI\"]', 2)");
            await ExecAsync(conn, "INSERT INTO fetch_meta VALUES ('3x4y', 'src1', 1796000000, 42, 1, NULL, 1796000000, 40)");

            await ExecAsync(conn, """
                INSERT INTO single_nodes VALUES ('3x4y', 'n1', 'MyVless', 'vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443#MyVless',
                '{"name":"MyVless","type":"vless","server":"1.2.3.4","port":443}', 1, '["full"]', '["AI"]', 'US', '2026-12-02T13:00:00Z', 1)
                """);
            await ExecAsync(conn, "INSERT INTO node_overrides VALUES ('3x4y', 'sig1', 0, '[]', NULL)");
            await ExecAsync(conn, "INSERT INTO custom_groups VALUES ('3x4y', 'AI', 'select', NULL, NULL, NULL, 1, 'public', 'NOT_HK', '[\"自动选择\"]', 'all', NULL, 0, 10)");
            await ExecAsync(conn, "INSERT INTO builtin_rules VALUES ('openai', 'OpenAI', 'GEOSITE,openai', 'AI', 1)");
            await ExecAsync(conn, "INSERT INTO rule_overrides VALUES ('3x4y', 'openai', 'Google', 1, 1)");
            await ExecAsync(conn, "INSERT INTO custom_rules VALUES ('DOMAIN-SUFFIX', 'example.org', 'DIRECT', 1, 'test', 1, '3x4y')");
            await ExecAsync(conn, "INSERT INTO reg_codes VALUES ('INVITE1', 5, 2, 1, 'friends', '2026-12-01T00:00:00Z')");
            await ExecAsync(conn, "INSERT INTO op_log (time, actor, action, detail) VALUES (1796000000, '3x4y', 'test', 'ok')");
        }

        // Create legacy build.log
        var logDir = Path.Combine(_tempDir, "users_out", "3x4y");
        Directory.CreateDirectory(logDir);
        await File.WriteAllTextAsync(Path.Combine(logDir, "build.log"), "[用户 3x4y] merged.yaml: 节点 42");

        var targetDataDir = Path.Combine(_tempDir, "target_data");
        Directory.CreateDirectory(targetDataDir);
        Environment.SetEnvironmentVariable("PANEL_DATA_DIR", targetDataDir);
        try
        {
            var opts = new PanelOptions(new ConfigurationBuilder().Build(), new FakeWebHostEnv(_tempDir));
            var dbOpts = new DbContextOptionsBuilder<AppDbContext>()
                .UseSqlite($"Data Source={opts.DbPath}")
                .Options;
            var factory = new SimpleDbFactory(dbOpts);

            await using (var initDb = await factory.CreateDbContextAsync())
            {
                await initDb.Database.EnsureCreatedAsync();
            }

            var report = await LegacyDbMigrator.MigrateAsync(_legacyDbPath, factory, opts, sourceRoot: _tempDir);

            Assert.Equal(2, report.Users);
            Assert.Equal(1, report.SubscriptionSources);
            Assert.Equal(1, report.PersonalNodes);
            Assert.Equal(1, report.NodeOverrides);
            Assert.Equal(1, report.PolicyGroups);
            Assert.Equal(1, report.RuleOverrides);
            Assert.Equal(1, report.CustomRules);
            Assert.Equal(1, report.RegistrationCodes);
            Assert.Equal(1, report.AuditLogs);
            Assert.Equal(1, report.BuildLogs);

            await using var verifyDb = await factory.CreateDbContextAsync();
            var admin = await verifyDb.Users.SingleAsync(u => u.Username == "3x4y");
            Assert.True(admin.IsAdmin);
            Assert.Equal("tok_admin_32chars_123456789012", admin.SubToken);
            Assert.Equal(13, admin.SessionVersion);
            Assert.True(AuthService.VerifyStoredHash("SuperSecret!123", admin.PasswordHash));

            var alice = await verifyDb.Users.SingleAsync(u => u.Username == "alice");
            Assert.Null(alice.Email);

            var src = await verifyDb.SubscriptionSources.SingleAsync();
            Assert.Equal(42, src.LastNodeCount);
            Assert.Equal(40, src.PrevNodeCount);
            Assert.True(src.LastFetchOk);

            var pnode = await verifyDb.PersonalNodes.SingleAsync();
            Assert.Equal("vless", pnode.Protocol);
            Assert.Equal("1.2.3.4", pnode.Server);
            Assert.Equal(443, pnode.Port);

            var grp = await verifyDb.PolicyGroups.SingleAsync();
            Assert.Equal(10, grp.SortOrder);
        }
        finally
        {
            Environment.SetEnvironmentVariable("PANEL_DATA_DIR", null);
        }
    }

    private static async Task ExecAsync(SqliteConnection conn, string sql, params (string Name, object Value)[] pars)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        foreach (var (name, val) in pars)
            cmd.Parameters.AddWithValue(name, val);
        await cmd.ExecuteNonQueryAsync();
    }

    private sealed class SimpleDbFactory(DbContextOptions<AppDbContext> opts) : IDbContextFactory<AppDbContext>
    {
        public AppDbContext CreateDbContext() => new(opts);
        public Task<AppDbContext> CreateDbContextAsync(CancellationToken ct = default) => Task.FromResult(CreateDbContext());
    }

    private sealed class FakeWebHostEnv(string root) : IWebHostEnvironment
    {
        public string WebRootPath { get; set; } = root;
        public Microsoft.Extensions.FileProviders.IFileProvider WebRootFileProvider { get; set; } = null!;
        public string ApplicationName { get; set; } = "MultiSubManager.Tests";
        public Microsoft.Extensions.FileProviders.IFileProvider ContentRootFileProvider { get; set; } = null!;
        public string ContentRootPath { get; set; } = root;
        public string EnvironmentName { get; set; } = "Production";
    }
}
