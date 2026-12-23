using System.Globalization;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Authorization;
using MultiSubManager.Services;

namespace MultiSubManager.Components.Pages;

public partial class PersonalNodes : IDisposable
{
    [Inject] private AuthenticationStateProvider AuthStateProvider { get; set; } = default!;
    [Inject] private PanelDataService Data { get; set; } = default!;
    [Inject] private ToastService Toast { get; set; } = default!;
    [Inject] private I18nService I18n { get; set; } = default!;

    private int _userId;
    private List<PersonalNodeViewModel> _nodes = [];
    private List<string> _allGroups = [];
    private List<string> _publicGroups = [];
    private List<string> _countryGroups = [];

    private string _sortKey = "";
    private bool _sortAsc = true;
    private readonly HashSet<string> _selectedKeys = new(StringComparer.Ordinal);

    private bool _addOpen;
    private string _addLink = "";
    private string _addName = "";
    private List<string> _addPgroups = [];
    private string? _previewYaml;

    private PersonalNodeViewModel? _editNode;
    private List<string> _editPgroups = [];
    private PersonalNodeViewModel? _delNode;

    private bool _batchGroupOpen;
    private string _batchMode = "set_pgroups";
    private List<string> _batchPgroups = [];

    private IEnumerable<PersonalNodeViewModel> SortedNodes
    {
        get
        {
            if (string.IsNullOrEmpty(_sortKey)) return _nodes;
            Func<PersonalNodeViewModel, IComparable> sel = _sortKey switch
            {
                "enabled" => n => n.Enabled ? 1 : 0,
                "name" => n => n.Name,
                "groups" => n => string.Join(',', n.PolicyGroups),
                _ => n => n.Id,
            };
            return _sortAsc ? _nodes.OrderBy(sel) : _nodes.OrderByDescending(sel);
        }
    }

    private bool AllSelected => _nodes.Count > 0 && _nodes.All(n => _selectedKeys.Contains(n.NodeKey));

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
        _nodes = await Data.GetPersonalNodesAsync(_userId);
        _selectedKeys.IntersectWith(_nodes.Select(n => n.NodeKey).ToHashSet(StringComparer.Ordinal));
    }

    private void SortBy(string key)
    {
        if (string.Equals(_sortKey, key, StringComparison.Ordinal))
        {
            _sortAsc = !_sortAsc;
        }

        else { _sortKey = key; _sortAsc = true; }
    }

    private void ToggleSelect(string key, bool chk)
    {
        if (chk) _selectedKeys.Add(key);
        else _selectedKeys.Remove(key);
    }

    private void ToggleSelectAll(bool chk)
    {
        _selectedKeys.Clear();
        if (chk)
        {
            foreach (var n in _nodes) _selectedKeys.Add(n.NodeKey);
        }
    }

    private void OpenAddModal()
    {
        _addLink = "";
        _addName = "";
        _addPgroups = [.. _publicGroups];
        _addOpen = true;
    }

    private async Task AddNodeAsync()
    {
        var (ok, err, preview) = await Data.AddPersonalNodeAsync(_userId, _addLink, _addName, _addPgroups);
        if (!ok) { Toast.Show(err, isError: true); return; }
        _previewYaml = preview;
        _addOpen = false;
        Toast.Show(I18n.T("个人节点已添加", "Personal node added"));
        await LoadAsync();
    }

    private async Task ToggleAsync(PersonalNodeViewModel n)
    {
        await Data.TogglePersonalNodeAsync(_userId, n.NodeKey, !n.Enabled);
        Toast.Show(I18n.T(!n.Enabled ? "已启用" : "已停用"));
        await LoadAsync();
    }

    private void OpenEditModal(PersonalNodeViewModel n)
    {
        _editNode = n;
        _editPgroups = [.. n.PolicyGroups];
    }

    private async Task SaveEditAsync()
    {
        if (_editNode is null) return;
        var (ok, err) = await Data.UpdatePersonalNodePolicyGroupsAsync(_userId, _editNode.NodeKey, _editPgroups);
        if (!ok) { Toast.Show(err, isError: true); return; }
        _editNode = null;
        Toast.Show(I18n.T("策略组已更新", "Policy groups updated"));
        await LoadAsync();
    }

    private async Task ConfirmDeleteAsync()
    {
        if (_delNode is null) return;
        await Data.DeletePersonalNodeAsync(_userId, _delNode.NodeKey);
        _delNode = null;
        Toast.Show(I18n.T("已删除"));
        await LoadAsync();
    }

    private async Task BatchActionAsync(string action)
    {
        var cnt = await Data.BatchPersonalNodesAsync(_userId, _selectedKeys, action);
        Toast.Show(I18n.IsEn ? string.Create(CultureInfo.InvariantCulture, $"Updated {cnt} personal nodes") : string.Create(CultureInfo.InvariantCulture, $"已更新 {cnt} 个个人节点"));
        await LoadAsync();
    }

    private void OpenBatchGroupModal()
    {
        _batchMode = "set_pgroups";
        _batchPgroups = [.. _publicGroups];
        _batchGroupOpen = true;
    }

    private async Task SaveBatchGroupAsync()
    {
        if (string.Equals(_batchMode, "set_pgroups", StringComparison.Ordinal) && _batchPgroups.Count == 0)
        {
            Toast.Show(I18n.T("请至少选择一个策略组", "Select at least one policy group"), isError: true);
            return;
        }
        var cnt = await Data.BatchPersonalNodesAsync(_userId, _selectedKeys, _batchMode, _batchPgroups);
        _batchGroupOpen = false;
        Toast.Show(I18n.IsEn ? string.Create(CultureInfo.InvariantCulture, $"Updated {cnt} personal nodes") : string.Create(CultureInfo.InvariantCulture, $"已更新 {cnt} 个个人节点"));
        await LoadAsync();
    }

    private void HandleChange() => _ = InvokeAsync(StateHasChanged);
    public void Dispose()
    {
        GC.SuppressFinalize(this);
        I18n.OnChange -= HandleChange;
    }

}
