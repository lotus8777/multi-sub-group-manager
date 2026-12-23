using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.JSInterop;
using MultiSubManager.Services;

namespace MultiSubManager.Components.Pages;

public partial class AirportSnapshot : IDisposable
{
    [Inject] private AuthenticationStateProvider AuthStateProvider { get; set; } = default!;
    [Inject] private UpstreamNodeService UpstreamService { get; set; } = default!;
    [Inject] private ToastService Toast { get; set; } = default!;
    [Inject] private I18nService I18n { get; set; } = default!;
    [Inject] private IJSRuntime JS { get; set; } = default!;

    [Parameter] public string SourceKey { get; set; } = "";

    private AirportInspectorData? _data;
    private string _search = "";
    private string _protoFilter = "all";
    private string _regionFilter = "all";
    private string _sortMode = "orig";
    private string _view = "groups";
    private readonly HashSet<int> _expandedGroups = [0];
    private AirportInspectorNode? _detailNode;

    protected override async Task OnInitializedAsync()
    {
        I18n.OnChange += HandleChange;
        var state = await AuthStateProvider.GetAuthenticationStateAsync();
        var uid = state.User.GetUserId();
        _data = await UpstreamService.InspectAirportSnapshotAsync(uid, SourceKey);
    }

    protected override async Task OnAfterRenderAsync(bool firstRender)
    {
        if (firstRender)
            await I18n.InitializeAsync();
    }

    private bool MatchesFilter(AirportInspectorNode n)
    {
        if (!string.Equals(_protoFilter, "all", StringComparison.Ordinal) && !string.Equals(n.Type, _protoFilter, StringComparison.Ordinal)) return false;
        if (!string.Equals(_regionFilter, "all", StringComparison.Ordinal) && !string.Equals(n.Region, _regionFilter, StringComparison.Ordinal)) return false;
        if (!string.IsNullOrWhiteSpace(_search))
        {
            var kw = _search.Trim();
            if (!n.Name.Contains(kw, StringComparison.OrdinalIgnoreCase)
                && !n.Type.Contains(kw, StringComparison.OrdinalIgnoreCase)
                && !n.Server.Contains(kw, StringComparison.OrdinalIgnoreCase)
                && !n.Region.Contains(kw, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }
        return true;
    }

    private List<AirportInspectorNode> FilteredNodes
    {
        get
        {
            if (_data is null) return [];
            var q = _data.FlatNodes.Where(MatchesFilter);
            return _sortMode switch
            {
                "name-asc" => [.. q.OrderBy(n => n.Name, StringComparer.OrdinalIgnoreCase)],
                "name-desc" => [.. q.OrderByDescending(n => n.Name, StringComparer.OrdinalIgnoreCase)],
                "len-asc" => [.. q.OrderBy(n => n.Name.Length).ThenBy(n => n.Index)],
                "len-desc" => [.. q.OrderByDescending(n => n.Name.Length).ThenBy(n => n.Index)],
                _ => [.. q],
            };
        }
    }

    private IEnumerable<string> SortMembers(List<string> members)
    {
        return _sortMode switch
        {
            "name-asc" => members.OrderBy(m => m, StringComparer.OrdinalIgnoreCase),
            "name-desc" => members.OrderByDescending(m => m, StringComparer.OrdinalIgnoreCase),
            "len-asc" => members.OrderBy(m => m.Length),
            "len-desc" => members.OrderByDescending(m => m.Length),
            _ => members,
        };
    }

    private List<(string Title, string Type, List<string> Members, List<string> Use)> GetGroupCards()
    {
        if (_data is null) return [];
        var list = _data.Groups.ConvertAll(g => (g.Name, g.Type, g.Proxies, g.Use));
        if (_data.UngroupedNodes.Count > 0)
            list.Add((I18n.T("未分组节点", "Ungrouped Nodes"), "", _data.UngroupedNodes, []));
        return list;
    }

    private void ToggleGroup(int idx)
    {
        if (!_expandedGroups.Add(idx)) _expandedGroups.Remove(idx);
    }

    private void ExpandAll()
    {
        var count = GetGroupCards().Count;
        for (var i = 0; i < count; i++) _expandedGroups.Add(i);
    }

    private void CollapseAll() => _expandedGroups.Clear();

    private async Task CopyNameAsync(string name)
    {
        try
        {
            await JS.InvokeVoidAsync("panelInterop.copyText", name);
            Toast.Show($"{I18n.T("已复制")}：{name}");
        }
        catch { }
    }

    private void HandleChange() => _ = InvokeAsync(StateHasChanged);
    public void Dispose()
    {
        GC.SuppressFinalize(this);
        I18n.OnChange -= HandleChange;
    }
}
