using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Authorization;
using MultiSubManager.Services;

namespace MultiSubManager.Components.Pages;

public partial class BuiltinRules : IDisposable
{
    [Inject] private AuthenticationStateProvider AuthStateProvider { get; set; } = default!;
    [Inject] private ConfigBuilderService Builder { get; set; } = default!;
    [Inject] private PanelDataService Data { get; set; } = default!;
    [Inject] private ToastService Toast { get; set; } = default!;
    [Inject] private I18nService I18n { get; set; } = default!;

    private int _userId;
    private bool _isAdmin;
    private List<BuiltinRuleViewModel> _rules = [];
    private List<string> _validTargets = [];
    private string _filter = "";
    private string _sortKey = "";
    private bool _sortAsc = true;

    private BuiltinRuleViewModel? _editRule;
    private string _editTarget = "";
    private string _editDefaultTarget = "";
    private bool _confirmResetAll;

    private bool _refreshModalOpen;
    private bool _refreshBusy;
    private bool _refreshOk;
    private List<ExternalRuleFetchResult> _fileResults = [];
    private List<RuleLinkCheckResult> _linkResults = [];

    private List<BuiltinRuleViewModel> FilteredRules
    {
        get
        {
            var indexed = _rules.Select((r, i) => (Rule: r, Idx: i));
            var kw = _filter.Trim();
            if (!string.IsNullOrEmpty(kw))
            {
                indexed = indexed.Where(x =>
                    x.Rule.Label.Contains(kw, StringComparison.OrdinalIgnoreCase)
                    || x.Rule.Match.Contains(kw, StringComparison.OrdinalIgnoreCase)
                    || x.Rule.EffectiveTarget.Contains(kw, StringComparison.OrdinalIgnoreCase)
                    || x.Rule.DefaultTarget.Contains(kw, StringComparison.OrdinalIgnoreCase));
            }
            if (!string.IsNullOrEmpty(_sortKey))
            {
                Func<(BuiltinRuleViewModel Rule, int Idx), IComparable> sel = _sortKey switch
                {
                    "idx" => x => x.Idx,
                    "label" => x => x.Rule.Label,
                    "match" => x => x.Rule.Match,
                    "default" => x => x.Rule.DefaultTarget,
                    "effective" => x => x.Rule.EffectiveTarget,
                    _ => x => x.Idx,
                };
                indexed = _sortAsc ? indexed.OrderBy(sel) : indexed.OrderByDescending(sel);
            }
            return [.. indexed.Select(x => x.Rule)];
        }
    }

    protected override async Task OnInitializedAsync()
    {
        I18n.OnChange += HandleChange;
        var state = await AuthStateProvider.GetAuthenticationStateAsync();
        _userId = state.User.GetUserId();
        _isAdmin = state.User.IsAdminUser();
        await LoadAsync();
    }

    private async Task LoadAsync()
    {
        (_, _, _, _validTargets) = await Data.GetGroupLookupsAsync(_userId);
        _rules = await Builder.GetBuiltinRulesViewAsync(_userId);
    }

    private void SortBy(string key)
    {
        if (string.Equals(_sortKey, key, StringComparison.Ordinal))
        {
            _sortAsc = !_sortAsc;
        }

        else { _sortKey = key; _sortAsc = true; }
    }

    private void OpenEditModal(BuiltinRuleViewModel b)
    {
        _editRule = b;
        _editTarget = b.EffectiveTarget;
        _editDefaultTarget = b.DefaultTarget;
    }

    private async Task SaveOverrideAsync()
    {
        if (_editRule is null) return;
        var (ok, err) = await Data.SetBuiltinOverrideAsync(_userId, _editRule.Key, _editTarget);
        if (!ok) { Toast.Show(err, isError: true); return; }
        _editRule = null;
        Toast.Show(I18n.T("规则目标已更新，构建发布后生效", "Rule target updated; rebuild to apply."));
        await LoadAsync();
    }

    private async Task SaveDefaultTargetAsync()
    {
        if (_editRule is null || !_isAdmin) return;
        var (ok, err) = await Data.SetAdminBuiltinDefaultAsync(_userId, _editRule.Key, _editDefaultTarget);
        if (!ok) { Toast.Show(err, isError: true); return; }
        Toast.Show(I18n.T("系统默认分组已更新", "System default group updated."));
        await LoadAsync();
    }

    private async Task ConfirmResetAllAsync()
    {
        _confirmResetAll = false;
        await Data.ResetBuiltinOverridesAsync(_userId);
        Toast.Show(I18n.T("已全部恢复默认", "All reset to defaults."));
        await LoadAsync();
    }

    private async Task RefreshRulesAsync()
    {
        if (!_isAdmin) return;
        _refreshModalOpen = true;
        _refreshBusy = true;
        StateHasChanged();
        try
        {
            (_fileResults, _linkResults, _refreshOk, _) = await Builder.RefreshRulesAndRebuildAllAsync();
            await LoadAsync();
        }
        finally
        {
            _refreshBusy = false;
        }
    }

    private void HandleChange() => _ = InvokeAsync(StateHasChanged);
    public void Dispose()
    {
        GC.SuppressFinalize(this);
        I18n.OnChange -= HandleChange;
    }
}
