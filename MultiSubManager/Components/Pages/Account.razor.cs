using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Authorization;
using MultiSubManager.Services;

namespace MultiSubManager.Components.Pages;

public partial class Account : IDisposable
{
    [Inject] private AuthenticationStateProvider AuthStateProvider { get; set; } = default!;
    [Inject] private PanelDataService Data { get; set; } = default!;
    [Inject] private AuthService Auth { get; set; } = default!;
    [Inject] private ToastService Toast { get; set; } = default!;
    [Inject] private I18nService I18n { get; set; } = default!;
    [Inject] private NavigationManager Nav { get; set; } = default!;

    private int _userId;
    private AccountInfoViewModel? _acc;
    private bool _showPwModal;
    private bool _showEmailModal;
    private bool _showDelModal;
    private string _delConfirmInput = "";

    protected override async Task OnInitializedAsync()
    {
        I18n.OnChange += HandleChange;
        var state = await AuthStateProvider.GetAuthenticationStateAsync();
        _userId = state.User.GetUserId();
        await LoadAsync();
    }

    private async Task LoadAsync() => _acc = await Data.GetAccountInfoAsync(_userId);

    private async Task DeleteMyAccountAsync()
    {
        if (_acc is null) return;
        var expected = I18n.IsEn ? $"DELETE {_acc.Username}" : $"我确定要删除账号{_acc.Username}";
        if (!string.Equals(_delConfirmInput.Trim(), expected, StringComparison.Ordinal))
        {
            Toast.Show(I18n.T("确认文字不正确", "Confirmation text does not match"), isError: true);
            return;
        }
        var (ok, err) = await Auth.DeleteUserAsync(_userId, _acc.Username, "delete_account_self");
        if (!ok) { Toast.Show(err, isError: true); return; }
        Toast.Show(I18n.T("账号已删除", "Account deleted"));
        Nav.NavigateTo("login", forceLoad: true);
    }

    private void HandleChange() => _ = InvokeAsync(StateHasChanged);
    public void Dispose()
    {
        GC.SuppressFinalize(this);
        I18n.OnChange -= HandleChange;
    }
}
