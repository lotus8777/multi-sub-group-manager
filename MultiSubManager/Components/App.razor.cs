using Microsoft.AspNetCore.Components;
using static Microsoft.AspNetCore.Components.Web.RenderMode;
using MultiSubManager.Services;

namespace MultiSubManager.Components;

public partial class App
{
    [Inject] private PanelOptions Options { get; set; } = default!;

    [CascadingParameter] private HttpContext? HttpContext { get; set; }

    private static readonly HashSet<string> StaticSsrPaths = new(StringComparer.OrdinalIgnoreCase)
    {
        "/login", "/setup", "/register", "/forgot", "/resend-verify", "/reset", "/verify-email", "/guide", "/Error", "/not-found"
    };

    private IComponentRenderMode? RenderModeForRequest
    {
        get
        {
            var path = HttpContext?.Request.Path.Value ?? "";
            return StaticSsrPaths.Contains(path) ? null : InteractiveServer;
        }
    }
}
