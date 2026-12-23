using Microsoft.AspNetCore.Components;
using MultiSubManager.Services;

namespace MultiSubManager.Components.Pages.Auth;

public partial class ResetPassword
{
    [Inject] private EmailService EmailSvc { get; set; } = default!;

    [SupplyParameterFromQuery(Name = "token")] public string? Token { get; set; }
    [SupplyParameterFromQuery(Name = "err")] public string? Err { get; set; }
    private bool _validToken;

    protected override async Task OnInitializedAsync()
    {
        _validToken = (await EmailSvc.PeekMailTokenAsync("reset", Token)) is not null;
    }
}
