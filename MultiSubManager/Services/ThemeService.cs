using Microsoft.JSInterop;

namespace MultiSubManager.Services;

public sealed class ThemeService(IJSRuntime js)
{
    public string CurrentMode { get; private set; } = "auto";
    public event Action? OnChange;

    public async Task InitializeAsync()
    {
        try
        {
            var mode = await js.InvokeAsync<string>("panelInterop.getTheme");
            CurrentMode = mode is "light" or "dark" or "auto" ? mode : "auto";
            OnChange?.Invoke();
        }
        catch { }
    }

    public async Task CycleAsync()
    {
        try
        {
            CurrentMode = await js.InvokeAsync<string>("panelInterop.cycleTheme");
            OnChange?.Invoke();
        }
        catch { }
    }
}
