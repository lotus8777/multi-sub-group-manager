using Microsoft.AspNetCore.Components;
using MultiSubManager.Services;

namespace MultiSubManager.Components.Pages.Auth;

public partial class VerifyEmail
{
    [Inject] private EmailService EmailSvc { get; set; } = default!;

    [SupplyParameterFromQuery(Name = "token")] public string? Token { get; set; }
    [SupplyParameterFromQuery(Name = "err")] public string? Err { get; set; }
    [SupplyParameterFromQuery(Name = "ok")] public string? OkMsg { get; set; }
    private bool _validToken;

    protected override async Task OnInitializedAsync()
    {
        if (string.IsNullOrEmpty(OkMsg) && string.IsNullOrEmpty(Err))
            _validToken = (await EmailSvc.PeekMailTokenAsync("verify", Token)) is not null;
    }
}
