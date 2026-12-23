using Microsoft.AspNetCore.Hosting;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Logging.Abstractions;
using MultiSubManager.Data;
using MultiSubManager.Services;

namespace MultiSubManager.Tests;

internal sealed class TestEnv : IDisposable
{
    public string TempRoot { get; }
    public PanelOptions Options { get; }
    public IDbContextFactory<AppDbContext> DbFactory { get; }
    public AuthService Auth { get; }
    public UpstreamNodeService Upstream { get; }
    public SafeHttpFetcher Fetcher { get; }
    public ConfigBuilderService Builder { get; }
    public PanelDataService Data { get; }
    public DatabaseInitializer Initializer { get; }

    public TestEnv()
    {
        TempRoot = Path.Combine(Path.GetTempPath(), "multisub_test_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(TempRoot);

        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Panel:DataDir"] = TempRoot,
                ["Panel:PathPrefix"] = "",
            })
            .Build();

        var webEnv = new FakeHostEnvironment(TempRoot);
        Options = new PanelOptions(config, webEnv);

        var dbOpts = new DbContextOptionsBuilder<AppDbContext>()
            .UseSqlite($"Data Source={Options.DbPath}")
            .AddInterceptors(new SqlitePragmaInterceptor())
            .Options;
        DbFactory = new SimpleDbContextFactory(dbOpts);

        Auth = new AuthService(DbFactory, Options);
        Upstream = new UpstreamNodeService(DbFactory, Options);
        Fetcher = new SafeHttpFetcher();
        Builder = new ConfigBuilderService(DbFactory, Options, Upstream, Fetcher, NullLogger<ConfigBuilderService>.Instance);
        Data = new PanelDataService(DbFactory, Upstream);
        Initializer = new DatabaseInitializer(DbFactory, Options, Auth, NullLogger<DatabaseInitializer>.Instance);
    }

    public void Dispose()
    {
        GC.SuppressFinalize(this);
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        try
        {
            if (Directory.Exists(TempRoot))
                Directory.Delete(TempRoot, recursive: true);
        }
        catch { }
    }

    private sealed class SimpleDbContextFactory(DbContextOptions<AppDbContext> opts) : IDbContextFactory<AppDbContext>
    {
        public AppDbContext CreateDbContext() => new(opts);
    }

    private sealed class FakeHostEnvironment(string root) : IWebHostEnvironment
    {
        public string ApplicationName { get; set; } = "MultiSubManager.Tests";
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
        public string ContentRootPath { get; set; } = root;
        public string EnvironmentName { get; set; } = "Development";
        public string WebRootPath { get; set; } = root;
        public IFileProvider WebRootFileProvider { get; set; } = new NullFileProvider();
    }
}
