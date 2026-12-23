using Microsoft.AspNetCore.Components;

namespace MultiSubManager.Components.Pages.Auth;

public partial class ForgotPassword
{
    [SupplyParameterFromQuery(Name = "err")] public string? Err { get; set; }
    [SupplyParameterFromQuery(Name = "ok")] public string? OkMsg { get; set; }
}
