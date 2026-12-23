using Microsoft.AspNetCore.Components;
using MultiSubManager.Services;

namespace MultiSubManager.Components.Layout;

public partial class EmptyLayout
{
    [Inject] private ThemeService Theme { get; set; } = default!;
    [Inject] private I18nService I18n { get; set; } = default!;

    protected override async Task OnAfterRenderAsync(bool firstRender)
    {
        if (firstRender)
        {
            await Theme.InitializeAsync();
            await I18n.InitializeAsync();
        }
    }
}
