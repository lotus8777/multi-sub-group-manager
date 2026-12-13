namespace MultiSubManager.Services;

public sealed class AutoBuildBackgroundService(
    ConfigBuilderService builder,
    ILogger<AutoBuildBackgroundService> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromHours(6));
        while (await timer.WaitForNextTickAsync(stoppingToken))
        {
            try
            {
                logger.LogInformation("Starting 6-hour scheduled auto-build...");
                await builder.RunAutoBuildAllAsync(stoppingToken);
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
}
