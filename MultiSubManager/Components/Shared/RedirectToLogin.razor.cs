using Microsoft.AspNetCore.Components;
using MultiSubManager.Services;

namespace MultiSubManager.Components.Shared;

public partial class RedirectToLogin
{
    [Inject] private AuthService Auth { get; set; } = default!;
    [Inject] private PanelOptions Options { get; set; } = default!;
    [Inject] private NavigationManager Nav { get; set; } = default!;

    protected override async Task OnInitializedAsync()
    {
        if (Options.SsoEnabled)
        {
            var origin = string.IsNullOrEmpty(Options.SsoReturnOrigin)
                ? Nav.BaseUri.TrimEnd('/')
                : Options.SsoReturnOrigin;
            var rel = Nav.ToBaseRelativePath(Nav.Uri);
            var retUrl = string.IsNullOrEmpty(rel) ? origin + "/" : origin + "/" + rel;
            Nav.NavigateTo($"{Options.AuthPublicUrl}/login?return_to={Uri.EscapeDataString(retUrl)}", forceLoad: true);
            return;
        }

        var setup = await Auth.IsSetupRequiredAsync();
        Nav.NavigateTo(setup ? "setup" : "login", forceLoad: true);
    }
}
