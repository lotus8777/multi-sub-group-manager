using System.Globalization;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Authorization;
using MultiSubManager.Services;

namespace MultiSubManager.Components.Pages;

public partial class PolicyGroups : IDisposable
{
    [Inject] private AuthenticationStateProvider AuthStateProvider { get; set; } = default!;
    [Inject] private PanelDataService Data { get; set; } = default!;
    [Inject] private ToastService Toast { get; set; } = default!;
    [Inject] private I18nService I18n { get; set; } = default!;

    private sealed record DisplayGroupRow(int Rank, string Name, string Type, string Visibility, int SortOrder, string SortDisp, bool IsCountryRow, PolicyGroupViewModel? Group);

    private int _userId;
    private bool _isAdmin;
    private List<PolicyGroupViewModel> _groups = [];
    private string _sortKey = "";
    private bool _sortAsc = true;

    private bool _editModalOpen;
    private string? _oldName;
    private string _gName = "";
    private int? _gSort;
    private string _gType = "select";
    private string _gVisibility = "private";
    private string _gRegion = "";
    private bool _gIncludeCountry = true;
    private string _gPrefix = "";
    private string _gSuffix = "";
    private int? _gInterval;
    private int? _gTolerance;

    private bool _countryModalOpen;
    private string _cType = "url-test";
    private string _cVisibility = "public";
    private int? _cInterval;
    private int? _cTolerance;
    private int? _cSortStart;

    private PolicyGroupViewModel? _delGroup;
    private bool _confirmDelCountry;

    private static bool IsCountryGroup(PolicyGroupViewModel g)
        => RegionDetector.CountryGroupCodes.Contains(g.Region) || string.Equals(g.Region, "OTHER", StringComparison.Ordinal);

    private List<PolicyGroupViewModel> CountryGroupItems
        => [.. _groups.Where(IsCountryGroup)];

    private List<DisplayGroupRow> SortedRows
    {
        get
        {
            var rows = new List<DisplayGroupRow>();
            var countryAdded = false;
            var rank = 0;

            foreach (var g in _groups)
            {
                if (IsCountryGroup(g))
                {
                    if (countryAdded) continue;
                    countryAdded = true;
                    rank++;
                    var cgs = CountryGroupItems;
                    var minSo = cgs.Min(x => x.SortOrder);
                    var maxSo = cgs.Max(x => x.SortOrder);
                    var types = cgs.Select(x => x.Type).Distinct().ToList();
                    rows.Add(new DisplayGroupRow(
                        rank,
                        "Country Groups",
                        types.Count == 1 ? types[0] : "多种",
                        cgs.All(x => string.Equals(x.Visibility, "public", StringComparison.Ordinal)) ? "public" : "private",
                        minSo,
                        minSo == maxSo ? minSo.ToString(System.Globalization.CultureInfo.InvariantCulture) : string.Create(CultureInfo.InvariantCulture, $"{minSo}-{maxSo}"),
IsCountryRow: true,
Group: null));
                }
                else
                {
                    rank++;
                    rows.Add(new DisplayGroupRow(rank, g.Name, g.Type, g.Visibility, g.SortOrder, g.SortOrder.ToString(System.Globalization.CultureInfo.InvariantCulture), IsCountryRow: false, g));
                }
            }

            if (string.IsNullOrEmpty(_sortKey)) return rows;
            Func<DisplayGroupRow, IComparable> sel = _sortKey switch
            {
                "idx" => r => r.Rank,
                "name" => r => r.Name,
                "type" => r => r.Type,
                "visibility" => r => r.Visibility,
                "sortorder" => r => r.SortOrder,
                _ => r => r.Rank,
            };
            return [.. (_sortAsc ? rows.OrderBy(sel) : rows.OrderByDescending(sel))];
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

    private async Task LoadAsync() => _groups = await Data.GetPolicyGroupsAsync(_userId);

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
        _oldName = null;
        _gName = "";
        _gSort = null;
        _gType = "select";
        _gVisibility = "private";
        _gRegion = "";
        _gIncludeCountry = true;
        _gPrefix = "";
        _gSuffix = "";
        _gInterval = null;
        _gTolerance = null;
        _editModalOpen = true;
    }

    private void OpenEditModal(PolicyGroupViewModel g)
    {
        _oldName = g.Name;
        _gName = g.Name;
        _gSort = g.SortOrder;
        _gType = g.Type;
        _gVisibility = g.Visibility;
        _gRegion = g.Region;
        _gIncludeCountry = !string.Equals(g.IncludeCountry, "none", StringComparison.Ordinal);
        _gPrefix = string.Join(',', g.Prefix);
        _gSuffix = string.Join(',', g.Suffix);
        _gInterval = g.Interval;
        _gTolerance = g.Tolerance;
        _editModalOpen = true;
    }

    private async Task SaveGroupAsync()
    {
        var (ok, err) = await Data.SavePolicyGroupAsync(
            _userId, _isAdmin, _oldName, _gName, _gType, _gVisibility, _gRegion,
            _gIncludeCountry ? "" : "none", _gPrefix, _gSuffix, _gInterval, _gTolerance, _gSort);
        if (!ok) { Toast.Show(err, isError: true); return; }
        _editModalOpen = false;
        Toast.Show(I18n.T(_oldName is null ? "分组已添加" : "分组已保存", _oldName is null ? "Group created" : "Group saved"));
        await LoadAsync();
    }

    private void OpenEditCountryModal()
    {
        var cgs = CountryGroupItems;
        if (cgs.Count == 0) { Toast.Show(I18n.T("Country Groups 不存在", "No country groups found"), isError: true); return; }
        var g0 = cgs[0];
        _cType = g0.Type;
        _cVisibility = g0.Visibility;
        _cInterval = g0.Interval;
        _cTolerance = g0.Tolerance;
        _cSortStart = cgs.Min(x => x.SortOrder);
        _countryModalOpen = true;
    }

    private async Task SaveCountryGroupsAsync()
    {
        var names = CountryGroupItems.ConvertAll(x => x.Name);
        var (ok, err) = await Data.UpdateCountryGroupsAsync(
            _userId, _isAdmin, names, _cType, _isAdmin ? _cVisibility : null, _cInterval, _cTolerance, _cSortStart);
        if (!ok) { Toast.Show(err, isError: true); return; }
        _countryModalOpen = false;
        Toast.Show(I18n.T("Country Groups 已保存", "Country groups saved"));
        await LoadAsync();
    }

    private async Task ConfirmDeleteGroupAsync()
    {
        if (_delGroup is null) return;
        await Data.DeletePolicyGroupsAsync(_userId, [_delGroup.Name]);
        _delGroup = null;
        Toast.Show(I18n.T("已删除"));
        await LoadAsync();
    }

    private async Task ConfirmDeleteCountryAsync()
    {
        _confirmDelCountry = false;
        await Data.DeletePolicyGroupsAsync(_userId, CountryGroupItems.Select(x => x.Name));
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
