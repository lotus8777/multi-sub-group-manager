using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Authorization;
using MultiSubManager.Services;

namespace MultiSubManager.Components.Pages.Auth;

public partial class Login
{
    [Inject] private AuthService Auth { get; set; } = default!;
    [Inject] private NavigationManager Nav { get; set; } = default!;

    [CascadingParameter] private Task<AuthenticationState>? AuthStateTask { get; set; }
    [SupplyParameterFromQuery(Name = "err")] public string? Err { get; set; }
    [SupplyParameterFromQuery(Name = "ok")] public string? OkMsg { get; set; }

    protected override async Task OnInitializedAsync()
    {
        if (await Auth.IsSetupRequiredAsync())
        {
            Nav.NavigateTo("setup");
            return;
        }
        if (AuthStateTask is not null)
        {
            var state = await AuthStateTask;
            if (state.User.Identity?.IsAuthenticated == true)
                Nav.NavigateTo("subs");
        }
    }
}
