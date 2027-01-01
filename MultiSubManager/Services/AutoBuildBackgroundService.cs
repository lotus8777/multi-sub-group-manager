namespace MultiSubManager.Services;

public sealed class AutoBuildBackgroundService(
    ConfigBuilderService builder,
    PanelOptions options,
    ILogger<AutoBuildBackgroundService> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        CleanupStaleTempFiles();

        using var timer = new PeriodicTimer(TimeSpan.FromHours(6));
        while (await timer.WaitForNextTickAsync(stoppingToken))
        {
            try
            {
                logger.LogInformation("Starting 6-hour scheduled auto-build...");
                await builder.RunAutoBuildAllAsync(stoppingToken);
                CleanupStaleTempFiles();
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "Scheduled auto-build failed.");
            }
        }
    }

    private void CleanupStaleTempFiles()
    {
        foreach (var dir in new[] { options.SubsDir, options.RulesDir, options.UsersOutDir, options.PublishedUsersDir })
        {
            try
            {
                if (!Directory.Exists(dir)) continue;
                foreach (var tmp in Directory.EnumerateFiles(dir, "*.tmp", SearchOption.AllDirectories))
                {
                    try { File.Delete(tmp); } catch { }
                }
            }
            catch (Exception ex)
            {
                logger.LogDebug(ex, "Failed to clean stale tmp files in {Dir}", dir);
            }
        }
    }
}
