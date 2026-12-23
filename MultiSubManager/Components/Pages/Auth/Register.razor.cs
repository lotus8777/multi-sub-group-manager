using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Authorization;
using MultiSubManager.Services;

namespace MultiSubManager.Components.Pages.Auth;

public partial class Register
{
    [Inject] private AuthService Auth { get; set; } = default!;
    [Inject] private NavigationManager Nav { get; set; } = default!;

    [CascadingParameter] private Task<AuthenticationState>? AuthStateTask { get; set; }
    [SupplyParameterFromQuery(Name = "err")] public string? Err { get; set; }
    private bool _regOpen;

    protected override async Task OnInitializedAsync()
    {
        if (AuthStateTask is not null)
        {
            var state = await AuthStateTask;
            if (state.User.Identity?.IsAuthenticated == true)
            {
                Nav.NavigateTo("subs");
                return;
            }
        }
        _regOpen = await Auth.AnyRegCodeOpenAsync();
    }
}
