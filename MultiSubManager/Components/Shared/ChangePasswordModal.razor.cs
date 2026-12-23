using Microsoft.AspNetCore.Components;
using MultiSubManager.Services;

namespace MultiSubManager.Components.Shared;

public partial class ChangePasswordModal
{
    [Inject] private AuthService Auth { get; set; } = default!;
    [Inject] private ToastService Toast { get; set; } = default!;
    [Inject] private I18nService I18n { get; set; } = default!;

    [Parameter] public bool Show { get; set; }
    [Parameter] public int UserId { get; set; }
    [Parameter] public EventCallback OnClose { get; set; }
    [Inject] private NavigationManager Nav { get; set; } = default!;

    private string _oldPw = "";
    private string _newPw = "";
    private string _newPw2 = "";
    private bool _busy;

    private Task Close()
    {
        _oldPw = _newPw = _newPw2 = "";
        return OnClose.InvokeAsync();
    }

    private async Task SubmitAsync()
    {
        if (_newPw.Length < 8)
        {
            Toast.Show(I18n.T("新密码至少 8 位", "New password must be at least 8 characters"), isError: true);
            return;
        }
        if (!string.Equals(_newPw, _newPw2, StringComparison.Ordinal))
        {
            Toast.Show(I18n.T("两次输入的新密码不一致", "Passwords do not match"), isError: true);
            return;
        }
        _busy = true;
        try
        {
            var ok = await Auth.ChangePasswordAsync(UserId, _oldPw, _newPw);
            if (!ok)
            {
                Toast.Show(I18n.T("原密码不正确", "Current password is incorrect"), isError: true);
                return;
            }
            Toast.Show(I18n.T("密码已修改，请重新登录", "Password updated. Please log in again."));
            await Close();
            Nav.NavigateTo("login", forceLoad: true);
        }
        finally
        {
            _busy = false;
        }
    }
}
