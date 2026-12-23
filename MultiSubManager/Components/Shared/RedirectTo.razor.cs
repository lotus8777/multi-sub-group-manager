using Microsoft.AspNetCore.Components;

namespace MultiSubManager.Components.Shared;

public partial class RedirectTo
{
    [Inject] private NavigationManager Nav { get; set; } = default!;

    [Parameter] public string Url { get; set; } = "/";

    protected override void OnInitialized()
    {
        Nav.NavigateTo(Url, forceLoad: true);
    }
}
