using Microsoft.AspNetCore.Components;
using MultiSubManager.Services;

namespace MultiSubManager.Components.Pages.Auth;

public partial class Setup
{
    [Inject] private AuthService Auth { get; set; } = default!;
    [Inject] private NavigationManager Nav { get; set; } = default!;

    [SupplyParameterFromQuery(Name = "err")] public string? Err { get; set; }

    protected override async Task OnInitializedAsync()
    {
        if (!await Auth.IsSetupRequiredAsync())
            Nav.NavigateTo("login");
    }
}
