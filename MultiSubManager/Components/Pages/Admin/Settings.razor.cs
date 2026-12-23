using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Authorization;
using MultiSubManager.Services;

namespace MultiSubManager.Components.Pages.Admin;

public partial class Settings : IDisposable
{
    [Inject] private AuthenticationStateProvider AuthStateProvider { get; set; } = default!;
    [Inject] private PanelDataService Data { get; set; } = default!;
    [Inject] private EmailService EmailSvc { get; set; } = default!;
    [Inject] private ToastService Toast { get; set; } = default!;
    [Inject] private I18nService I18n { get; set; } = default!;

    private int _userId;
    private string _smtpHost = "";
    private string _smtpPort = "587";
    private string _smtpTls = "starttls";
    private string _smtpUser = "";
    private string _smtpPass = "";
    private string _smtpFrom = "";
    private string _mailFromName = "";
    private bool _hasSmtpPass;
    private string _smtpTestTo = "";
    private bool _sendingTest;

    private string _domain = "";
    private string _googleFirstNode = "";
    private string _trustedProxies = "";

    protected override async Task OnInitializedAsync()
    {
        I18n.OnChange += HandleChange;
        var state = await AuthStateProvider.GetAuthenticationStateAsync();
        _userId = state.User.GetUserId();
        await LoadAsync();
    }

    private async Task LoadAsync()
    {
        var s = await Data.GetSystemSettingsAsync();
        _smtpHost = s.SmtpHost;
        _smtpPort = s.SmtpPort;
        _smtpTls = s.SmtpTls;
        _smtpUser = s.SmtpUser;
        _smtpFrom = s.SmtpFrom;
        _mailFromName = s.MailFromName;
        _hasSmtpPass = s.HasSmtpPass;
        _domain = s.Domain;
        _googleFirstNode = s.GoogleFirstNode;
        _trustedProxies = s.TrustedProxies;
    }

    private async Task SaveSmtpAsync()
    {
        var (ok, err) = await Data.SaveSmtpSettingsAsync(_smtpHost, _smtpPort, _smtpTls, _smtpUser, _smtpPass, _smtpFrom, _mailFromName);
        if (!ok) { Toast.Show(err, isError: true); return; }
        _smtpPass = "";
        Toast.Show(I18n.T("已保存"));
        await LoadAsync();
    }

    private async Task TestSmtpAsync()
    {
        var to = _smtpTestTo.Trim();
        if (string.IsNullOrEmpty(to))
        {
            var acc = await Data.GetAccountInfoAsync(_userId);
            to = acc?.Email ?? "";
        }
        if (!EmailService.IsValidEmail(to))
        {
            Toast.Show(I18n.T("收件邮箱格式不正确", "Invalid recipient email"), isError: true);
            return;
        }
        _sendingTest = true;
        try
        {
            var (ok, err) = await EmailSvc.SendMailAsync(
                to,
                "测试邮件 - 多订阅分组分流系统",
                "这是一封来自多订阅分组分流系统的测试邮件，说明邮件发送设置正常。");
            if (ok) Toast.Show(I18n.T("测试邮件已发送", "Test email sent"));
            else Toast.Show(I18n.IsEn ? $"Send failed: {err}" : $"发送失败：{err}", isError: true);
        }
        finally
        {
            _sendingTest = false;
        }
    }

    private async Task SaveGeneralAsync()
    {
        await Data.SaveGeneralSettingsAsync(_domain, _googleFirstNode, _trustedProxies);
        Toast.Show(I18n.T("系统参数已保存", "System settings saved"));
        await LoadAsync();
    }

    private void HandleChange() => _ = InvokeAsync(StateHasChanged);
    public void Dispose()
    {
        GC.SuppressFinalize(this);
        I18n.OnChange -= HandleChange;
    }
}
