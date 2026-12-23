using System.Globalization;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Authorization;
using MultiSubManager.Services;

namespace MultiSubManager.Components.Pages;

public partial class UpstreamNodes : IDisposable
{
    [Inject] private AuthenticationStateProvider AuthStateProvider { get; set; } = default!;
    [Inject] private UpstreamNodeService UpstreamService { get; set; } = default!;
    [Inject] private PanelDataService Data { get; set; } = default!;
    [Inject] private ToastService Toast { get; set; } = default!;
    [Inject] private I18nService I18n { get; set; } = default!;

    private int _userId;
    private List<UpstreamNodeDto> _nodes = [];
    private UpstreamStats _stats = new(0, 0, 0, 0, 0, 0);
    private List<string> _allGroups = [];
    private List<string> _publicGroups = [];
    private List<string> _countryGroups = [];

    private string _srcFilter = "all";
    private string _countryFilter = "all";
    private string _statusFilter = "all";
    private string _keyword = "";
    private string _sortKey = "";
    private bool _sortAsc = true;

    private readonly HashSet<string> _selectedIds = new(StringComparer.Ordinal);
    private UpstreamNodeDto? _editNode;
    private List<string> _editPgroups = [];
    private bool _batchGroupOpen;
    private string _batchMode = "set_pgroups";
    private List<string> _batchPgroups = [];
    private bool _confirmBatchReset;

    private IEnumerable<(string Tag, int Count)> SourceCounts
        => _nodes.GroupBy(n => n.Tag, StringComparer.Ordinal).Select(g => (g.Key, g.Count()));

    private IEnumerable<(string Code, int Count)> CountryCounts
        => _nodes.GroupBy(n => string.IsNullOrEmpty(n.Region) ? "NONE" : n.Region, StringComparer.Ordinal)
            .Select(g => (g.Key, g.Count()))
            .OrderByDescending(x => x.Item2);

    private List<UpstreamNodeDto> FilteredNodes
    {
        get
        {
            var kw = _keyword.Trim();
            var q = _nodes.Where(n =>
            {
                if (!string.Equals(_srcFilter, "all", StringComparison.Ordinal) && !string.Equals(n.Tag, _srcFilter, StringComparison.Ordinal)) return false;
                if (!string.Equals(_countryFilter, "all", StringComparison.Ordinal))
                {
                    if (string.Equals(_countryFilter, "NONE", StringComparison.Ordinal) && !string.IsNullOrEmpty(n.Region)) return false;
                    if (!string.Equals(_countryFilter, "NONE", StringComparison.Ordinal) && !string.Equals(n.Region, _countryFilter, StringComparison.Ordinal)) return false;
                }
                if (string.Equals(_statusFilter, "enabled", StringComparison.Ordinal) && !n.Enabled) return false;
                if (string.Equals(_statusFilter, "disabled", StringComparison.Ordinal) && n.Enabled) return false;
                if (string.Equals(_statusFilter, "modified", StringComparison.Ordinal) && !n.Overridden) return false;
                if (!string.IsNullOrEmpty(kw))
                {
                    if (!n.Name.Contains(kw, StringComparison.OrdinalIgnoreCase)
                        && !n.Server.Contains(kw, StringComparison.OrdinalIgnoreCase)
                        && !n.Protocol.Contains(kw, StringComparison.OrdinalIgnoreCase)
                        && !n.Tag.Contains(kw, StringComparison.OrdinalIgnoreCase))
                        return false;
                }
                return true;
            });

            if (string.IsNullOrEmpty(_sortKey)) return [.. q];
            Func<UpstreamNodeDto, IComparable> sel = _sortKey switch
            {
                "enabled" => n => n.Enabled ? 1 : 0,
                "name" => n => n.Name,
                "type" => n => n.Protocol,
                "region" => n => string.IsNullOrEmpty(n.Region) ? "全量" : n.Region,
                "groups" => n => string.Join(',', n.PolicyGroups),
                _ => n => n.Name,
            };
            return [.. (_sortAsc ? q.OrderBy(sel) : q.OrderByDescending(sel))];
        }
    }

    private bool AllFilteredSelected
    {
        get
        {
            var vis = FilteredNodes;
            return vis.Count > 0 && vis.TrueForAll(n => _selectedIds.Contains(n.Id));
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
        (_allGroups, _publicGroups, _countryGroups, _) = await Data.GetGroupLookupsAsync(_userId);
        (_nodes, _stats) = await UpstreamService.LoadUpstreamNodesAsync(_userId);
        var validIds = _nodes.Select(n => n.Id).ToHashSet(StringComparer.Ordinal);
        _selectedIds.IntersectWith(validIds);
    }

    private void SortBy(string key)
    {
        if (string.Equals(_sortKey, key, StringComparison.Ordinal))
        {
            _sortAsc = !_sortAsc;
        }

        else { _sortKey = key; _sortAsc = true; }
    }

    private void ToggleSelect(string id, bool chk)
    {
        if (chk) _selectedIds.Add(id);
        else _selectedIds.Remove(id);
    }

    private void ToggleSelectAllFiltered(bool chk)
    {
        foreach (var n in FilteredNodes)
        {
            if (chk) _selectedIds.Add(n.Id);
            else _selectedIds.Remove(n.Id);
        }
    }

    private void SelectAllFiltered() => ToggleSelectAllFiltered(chk: true);
    private void ClearSelection() => _selectedIds.Clear();

    private async Task ToggleEnabledAsync(UpstreamNodeDto n, bool enabled)
    {
        var (ok, err) = await Data.SetUpstreamOverrideAsync(_userId, n.Id, enabled, pgroups: null);
        if (ok) { Toast.Show(I18n.T(enabled ? "已启用" : "已停用")); await LoadAsync(); }
        else
        {
            Toast.Show(err, isError: true);
        }

    }

    private void OpenEditModal(UpstreamNodeDto n)
    {
        _editNode = n;
        _editPgroups = [.. n.PolicyGroups];
    }

    private async Task SaveEditModalAsync()
    {
        if (_editNode is null) return;
        var (ok, err) = await Data.SetUpstreamOverrideAsync(_userId, _editNode.Id, enabled: null, _editPgroups);
        if (ok)
        {
            Toast.Show(_editPgroups.Count > 0 ? I18n.T("策略组已更新", "Policy groups updated") : I18n.T("已移出全部策略组", "Removed from all policy groups"));
            _editNode = null;
            await LoadAsync();
        }
        else
        {
            Toast.Show(err, isError: true);
        }

    }

    private async Task BatchActionAsync(string action)
    {
        var cnt = await Data.BatchUpstreamOverridesAsync(_userId, _selectedIds, action);
        Toast.Show(I18n.IsEn ? string.Create(CultureInfo.InvariantCulture, $"Updated {cnt} nodes") : string.Create(CultureInfo.InvariantCulture, $"已更新 {cnt} 个节点"));
        await LoadAsync();
    }

    private async Task ConfirmBatchResetAsync()
    {
        _confirmBatchReset = false;
        await BatchActionAsync("reset");
    }

    private void OpenBatchGroupModal()
    {
        _batchMode = "set_pgroups";
        _batchPgroups = [.. _publicGroups];
        _batchGroupOpen = true;
    }

    private async Task SaveBatchGroupAsync()
    {
        var cnt = await Data.BatchUpstreamOverridesAsync(_userId, _selectedIds, _batchMode, _batchPgroups);
        _batchGroupOpen = false;
        Toast.Show(I18n.IsEn ? string.Create(CultureInfo.InvariantCulture, $"Updated {cnt} nodes") : string.Create(CultureInfo.InvariantCulture, $"已更新 {cnt} 个节点"));
        await LoadAsync();
    }

    private void HandleChange() => _ = InvokeAsync(StateHasChanged);
    public void Dispose()
    {
        GC.SuppressFinalize(this);
        I18n.OnChange -= HandleChange;
    }
}
