using Microsoft.AspNetCore.Components;
using MultiSubManager.Services;

namespace MultiSubManager.Components.Shared;

public partial class ToastHost : IDisposable
{
    [Inject] private ToastService Toast { get; set; } = default!;

    protected override void OnInitialized() => Toast.OnChange += HandleChange;
    private void HandleChange() => _ = InvokeAsync(StateHasChanged);
    public void Dispose()
    {
        GC.SuppressFinalize(this);
        Toast.OnChange -= HandleChange;
    }
}
