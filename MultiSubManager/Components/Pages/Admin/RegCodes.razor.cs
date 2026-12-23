using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Authorization;
using MultiSubManager.Services;

namespace MultiSubManager.Components.Pages.Admin;

public partial class RegCodes : IDisposable
{
    [Inject] private AuthenticationStateProvider AuthStateProvider { get; set; } = default!;
    [Inject] private PanelDataService Data { get; set; } = default!;
    [Inject] private ToastService Toast { get; set; } = default!;
    [Inject] private I18nService I18n { get; set; } = default!;

    private string _actor = "";
    private List<RegCodeViewModel> _codes = [];

    private bool _modalOpen;
    private bool _isEdit;
    private string _fCode = "";
    private int _fMaxUses = 1;
    private string _fNote = "";
    private RegCodeViewModel? _delCode;

    protected override async Task OnInitializedAsync()
    {
        I18n.OnChange += HandleChange;
        var state = await AuthStateProvider.GetAuthenticationStateAsync();
        _actor = state.User.GetUsername();
        await LoadAsync();
    }

    private async Task LoadAsync() => _codes = await Data.GetRegCodesAsync();

    private void OpenAddModal()
    {
        _isEdit = false;
        _fCode = "";
        _fMaxUses = 1;
        _fNote = "";
        _modalOpen = true;
    }

    private void OpenEditModal(RegCodeViewModel c)
    {
        _isEdit = true;
        _fCode = c.Code;
        _fMaxUses = c.MaxUses;
        _fNote = c.Note;
        _modalOpen = true;
    }

    private async Task SaveModalAsync()
    {
        if (_fMaxUses is < 0 or > 100000)
        {
            Toast.Show(I18n.T("可用次数必须是 0–100000 的整数", "Max uses must be 0–100000"), isError: true);
            return;
        }
        if (_isEdit)
        {
            var (ok, err) = await Data.UpdateRegCodeAsync(_fCode, _fMaxUses, _fNote, _actor);
            if (!ok) { Toast.Show(err, isError: true); return; }
            Toast.Show(I18n.T("已保存"));
        }
        else
        {
            var (ok, err, code) = await Data.AddRegCodeAsync(_fCode, _fMaxUses, _fNote, _actor);
            if (!ok) { Toast.Show(err, isError: true); return; }
            Toast.Show(I18n.IsEn ? $"Added code: {code}" : $"已新增注册码：{code}");
        }
        _modalOpen = false;
        await LoadAsync();
    }

    private async Task ToggleAsync(RegCodeViewModel c)
    {
        var (ok, err) = await Data.ToggleRegCodeAsync(c.Code, !c.Enabled, _actor);
        if (ok) { Toast.Show(I18n.T(!c.Enabled ? "已启用" : "已停用")); await LoadAsync(); }
        else
        {
            Toast.Show(err, isError: true);
        }

    }

    private async Task ConfirmDeleteAsync()
    {
        if (_delCode is null) return;
        var (ok, err) = await Data.DeleteRegCodeAsync(_delCode.Code, _actor);
        _delCode = null;
        if (ok) { Toast.Show(I18n.T("已删除")); await LoadAsync(); }
        else
        {
            Toast.Show(err, isError: true);
        }

    }

    private void HandleChange() => _ = InvokeAsync(StateHasChanged);
    public void Dispose()
    {
        GC.SuppressFinalize(this);
        I18n.OnChange -= HandleChange;
    }
}
