using Microsoft.AspNetCore.Components;
using MultiSubManager.Services;

namespace MultiSubManager.Components.Shared;

public partial class BindEmailModal
{
    [Inject] private PanelDataService Data { get; set; } = default!;
    [Inject] private EmailService EmailSvc { get; set; } = default!;
    [Inject] private ToastService Toast { get; set; } = default!;
    [Inject] private I18nService I18n { get; set; } = default!;
    [Inject] private NavigationManager Nav { get; set; } = default!;

    [Parameter] public bool Show { get; set; }
    [Parameter] public int UserId { get; set; }
    [Parameter] public string Username { get; set; } = "";
    [Parameter] public string InitialEmail { get; set; } = "";
    [Parameter] public EventCallback OnClose { get; set; }
    [Parameter] public EventCallback OnSaved { get; set; }

    private string _email = "";
    private bool _busy;

    protected override void OnParametersSet()
    {
        if (Show && string.IsNullOrEmpty(_email))
            _email = InitialEmail;
    }

    private Task Close()
    {
        _email = "";
        return OnClose.InvokeAsync();
    }

    private async Task SubmitAsync()
    {
        if (!EmailSvc.CheckMailRate($"bind:{Username}"))
        {
            Toast.Show(I18n.T("请求太频繁，请稍后再试", "Too many requests. Try again later."), isError: true);
            return;
        }
        _busy = true;
        try
        {
            var configured = await EmailSvc.IsConfiguredAsync();
            var (ok, needsVerify, err) = await Data.UpdateUserEmailAsync(UserId, _email, verified: !configured);
            if (!ok)
            {
                Toast.Show(err, isError: true);
                return;
            }
            if (needsVerify)
            {
                var origin = new Uri(Nav.BaseUri).GetLeftPart(UriPartial.Authority);
                var (sent, sendErr) = await EmailSvc.SendVerifyEmailAsync(UserId, Username, _email.Trim(), origin);
                if (!sent)
                {
                    Toast.Show($"验证邮件发送失败：{sendErr}", isError: true);
                    return;
                }
                Toast.Show(I18n.T("验证邮件已发送，请查收并点击链接完成验证", "Verification email sent."));
            }
            else
            {
                Toast.Show(I18n.T("邮箱已绑定", "Email bound."));
            }
            await OnSaved.InvokeAsync();
            await Close();
        }
        finally
        {
            _busy = false;
        }
    }
}
