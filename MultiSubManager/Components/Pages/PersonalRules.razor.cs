using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Authorization;
using MultiSubManager.Services;

namespace MultiSubManager.Components.Pages;

public partial class PersonalRules : IDisposable
{
    [Inject] private AuthenticationStateProvider AuthStateProvider { get; set; } = default!;
    [Inject] private PanelDataService Data { get; set; } = default!;
    [Inject] private ToastService Toast { get; set; } = default!;
    [Inject] private I18nService I18n { get; set; } = default!;

    private int _userId;
    private List<CustomRuleViewModel> _rules = [];
    private List<string> _validTargets = [];
    private string _filter = "";
    private string _sortKey = "";
    private bool _sortAsc = true;

    private bool _modalOpen;
    private int? _editId;
    private string _fType = RuleCatalog.ValidRuleTypes[0];
    private string _fValue = "";
    private string _fTarget = "DIRECT";
    private string _fComment = "";
    private bool _fEnabled = true;

    private List<CustomRuleViewModel> FilteredRules
    {
        get
        {
            var kw = _filter.Trim();
            var q = _rules.AsEnumerable();
            if (!string.IsNullOrEmpty(kw))
            {
                q = q.Where(r =>
                    r.RuleType.Contains(kw, StringComparison.OrdinalIgnoreCase)
                    || r.Value.Contains(kw, StringComparison.OrdinalIgnoreCase)
                    || r.Target.Contains(kw, StringComparison.OrdinalIgnoreCase)
                    || r.Comment.Contains(kw, StringComparison.OrdinalIgnoreCase));
            }
            if (string.IsNullOrEmpty(_sortKey)) return [.. q];
            Func<CustomRuleViewModel, IComparable> sel = _sortKey switch
            {
                "enabled" => r => r.Enabled ? 1 : 0,
                "type" => r => r.RuleType,
                "value" => r => r.Value,
                "target" => r => r.Target,
                "comment" => r => r.Comment,
                _ => r => r.SortOrder,
            };
            return [.. (_sortAsc ? q.OrderBy(sel) : q.OrderByDescending(sel))];
        }
    }

    protected override async Task OnInitializedAsync()
    {
        I18n.OnChange += HandleChange;
        var state = await AuthStateProvider.GetAuthenticationStateAsync();
        _userId = state.User.GetUserId();
        await LoadAsync();
    }

    private async Task LoadAsync()
    {
        (_, _, _, _validTargets) = await Data.GetGroupLookupsAsync(_userId);
        _rules = await Data.GetCustomRulesAsync(_userId);
    }

    private void SortBy(string key)
    {
        if (string.Equals(_sortKey, key, StringComparison.Ordinal))
        {
            _sortAsc = !_sortAsc;
        }

        else { _sortKey = key; _sortAsc = true; }
    }

    private void OpenAddModal()
    {
        _editId = null;
        _fType = RuleCatalog.ValidRuleTypes[0];
        _fValue = "";
        _fTarget = _validTargets.FirstOrDefault() ?? "DIRECT";
        _fComment = "";
        _fEnabled = true;
        _modalOpen = true;
    }

    private void OpenEditModal(CustomRuleViewModel r)
    {
        _editId = r.Id;
        _fType = r.RuleType;
        _fValue = r.Value;
        _fTarget = r.Target;
        _fComment = r.Comment;
        _fEnabled = r.Enabled;
        _modalOpen = true;
    }

    private async Task SaveAsync()
    {
        if (string.IsNullOrWhiteSpace(_fValue)) { Toast.Show(I18n.T("请填写匹配内容", "Pattern is required"), isError: true); return; }
        var (ok, err) = await Data.SaveCustomRuleAsync(_userId, _editId, _fType, _fValue, _fTarget, _fComment, _fEnabled);
        if (!ok) { Toast.Show(err, isError: true); return; }
        _modalOpen = false;
        Toast.Show(I18n.T("规则已保存", "Rule saved"));
        await LoadAsync();
    }

    private async Task ToggleAsync(CustomRuleViewModel r)
    {
        await Data.ToggleCustomRuleAsync(_userId, r.Id);
        Toast.Show(I18n.T("规则已保存", "Rule saved"));
        await LoadAsync();
    }

    private async Task MoveAsync(CustomRuleViewModel r, int delta)
    {
        await Data.MoveCustomRuleAsync(_userId, r.Id, delta);
        await LoadAsync();
    }

    private async Task DeleteAsync(CustomRuleViewModel r)
    {
        await Data.DeleteCustomRuleAsync(_userId, r.Id);
        Toast.Show(I18n.T("已删除"));
        await LoadAsync();
    }

    private void HandleChange() => _ = InvokeAsync(StateHasChanged);
    public void Dispose()
    {
        GC.SuppressFinalize(this);
        I18n.OnChange -= HandleChange;
    }
}
