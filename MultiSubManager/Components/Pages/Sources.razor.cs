using System.Globalization;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Authorization;
using MultiSubManager.Services;

namespace MultiSubManager.Components.Pages;

public partial class Sources : IDisposable
{
    [Inject] private AuthenticationStateProvider AuthStateProvider { get; set; } = default!;
    [Inject] private PanelDataService Data { get; set; } = default!;
    [Inject] private ConfigBuilderService Builder { get; set; } = default!;
    [Inject] private ToastService Toast { get; set; } = default!;
    [Inject] private I18nService I18n { get; set; } = default!;

    private int _userId;
    private bool _isAdmin;
    private List<SourceViewModel> _sources = [];
    private List<string> _allGroups = [];
    private List<string> _publicGroups = [];
    private List<string> _countryGroups = [];

    private string _sortKey = "";
    private bool _sortAsc = true;

    private BatchSourceParseResult _urlPreview = new([], 0, 0);

    private string? _fetchingKey;
    private SourceViewModel? _errSource;
    private SourceViewModel? _countryModalSource;
    private SourceViewModel? _delSource;

    private bool _editModalOpen;
    private string? _editKey;
    private string _formName = "";
    private string _formUrl = "";
    private bool _formEnabled = true;
    private bool _formInsecure;
    private List<string> _formPgroups = [];
    private bool _saving;

    private List<SourceViewModel> FailedSources
        => [.. _sources.Where(s => s.Enabled && s.LastFetchOk is false)];

    private IEnumerable<SourceViewModel> SortedSources
    {
        get
        {
            if (string.IsNullOrEmpty(_sortKey)) return _sources;
            Func<SourceViewModel, IComparable> sel = _sortKey switch
            {
                "status" => s => !s.Enabled ? 0 : (s.LastFetchOk is false ? 2 : 1),
                "name" => s => s.Name,
                "count" => s => s.LastNodeCount ?? -1,
                "countries" => s => s.SnapshotMeta?.Countries.Count ?? -1,
                "last_ok" => s => s.LastOkTime ?? DateTime.MinValue,
                "delta" => s => (s.LastNodeCount.HasValue && s.PrevNodeCount.HasValue) ? s.LastNodeCount.Value - s.PrevNodeCount.Value : -999999,
                "groups" => s => string.Join(',', OrderedGroups(s.PolicyGroups)),
                _ => s => s.Id,
            };
            return _sortAsc ? _sources.OrderBy(sel) : _sources.OrderByDescending(sel);
        }
    }

    private string AddUrlPreviewSummary
    {
        get
        {
            if (string.IsNullOrWhiteSpace(_formUrl)) return "";
            var existingUrls = _sources.Select(s => s.Url).ToHashSet(StringComparer.Ordinal);
            var dupExisting = _urlPreview.Items.Count(it => existingUrls.Contains(it.Url));
            var newCnt = _urlPreview.Items.Count - dupExisting;
            var parts = new List<string> { I18n.IsEn ? string.Create(CultureInfo.InvariantCulture, $"New: {newCnt}") : string.Create(CultureInfo.InvariantCulture, $"可新增 {newCnt} 个") };
            if (dupExisting > 0) parts.Add(I18n.IsEn ? string.Create(CultureInfo.InvariantCulture, $"Existing dup: {dupExisting}") : string.Create(CultureInfo.InvariantCulture, $"已存在重复 {dupExisting} 个"));
            if (_urlPreview.DupInBatch > 0) parts.Add(I18n.IsEn ? string.Create(CultureInfo.InvariantCulture, $"Input dup: {_urlPreview.DupInBatch}") : string.Create(CultureInfo.InvariantCulture, $"输入重复 {_urlPreview.DupInBatch} 个"));
            if (_urlPreview.InvalidCount > 0) parts.Add(I18n.IsEn ? string.Create(CultureInfo.InvariantCulture, $"Ignored invalid: {_urlPreview.InvalidCount}") : string.Create(CultureInfo.InvariantCulture, $"忽略非链接 {_urlPreview.InvalidCount} 项"));
            return string.Join(" · ", parts);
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
        (_allGroups, _publicGroups, _countryGroups, _) = await Data.GetGroupLookupsAsync(_userId);
        _sources = await Data.GetSourcesAsync(_userId);
    }

    private List<string> OrderedGroups(List<string>? pgs)
    {
        var eff = pgs ?? _publicGroups;
        return [.. _publicGroups.Concat(eff.Where(g => !_publicGroups.Contains(g))).Where(eff.Contains)];
    }

    private void SortBy(string key)
    {
        if (string.Equals(_sortKey, key, StringComparison.Ordinal))
        {
            _sortAsc = !_sortAsc;
        }
        else
        {
            _sortKey = key;
            _sortAsc = true;
        }
    }

    private void OnAddUrlInput(ChangeEventArgs e)
    {
        _formUrl = e.Value?.ToString() ?? "";
        _urlPreview = BatchSourceParser.Parse(_formUrl);
    }

    private void OpenAddModal()
    {
        _editKey = null;
        _formName = "";
        _formUrl = "";
        _urlPreview = new([], 0, 0);
        _formEnabled = true;
        _formInsecure = false;
        _formPgroups = [.. _publicGroups];
        _editModalOpen = true;
    }

    private void OpenEditModal(SourceViewModel s)
    {
        _editKey = s.SourceKey;
        _formName = s.Name;
        _formUrl = s.Url;
        _urlPreview = new([], 0, 0);
        _formEnabled = s.Enabled;
        _formInsecure = s.Insecure;
        _formPgroups = s.PolicyGroups is not null ? [.. s.PolicyGroups] : [.. _publicGroups];
        _editModalOpen = true;
    }

    private async Task SaveModalAsync()
    {
        _saving = true;
        try
        {
            if (_editKey is null)
            {
                var (ok, err, added, skipped, _) = await Data.BatchAddSourcesAsync(
                    _userId, _formUrl, _isAdmin, _formName, _formEnabled, _formInsecure, _formPgroups);
                if (!ok)
                {
                    Toast.Show(err, isError: true);
                    return;
                }
                _editModalOpen = false;
                var msg = added == 1
                    ? (I18n.IsEn ? string.Create(CultureInfo.InvariantCulture, $"Subscription added") + (skipped > 0 ? string.Create(CultureInfo.InvariantCulture, $" ({skipped} duplicates skipped)") : "") : string.Create(CultureInfo.InvariantCulture, $"订阅源已添加") + (skipped > 0 ? string.Create(CultureInfo.InvariantCulture, $"（跳过 {skipped} 个重复）") : ""))
                    : (I18n.IsEn ? string.Create(CultureInfo.InvariantCulture, $"Added {added} subscriptions") + (skipped > 0 ? string.Create(CultureInfo.InvariantCulture, $" ({skipped} duplicates skipped)") : "") : string.Create(CultureInfo.InvariantCulture, $"已添加 {added} 个订阅源") + (skipped > 0 ? string.Create(CultureInfo.InvariantCulture, $"，跳过 {skipped} 个重复") : ""));
                Toast.Show(msg);
                await LoadAsync();
                return;
            }

            var (saveOk, saveErr) = await Data.SaveSourceAsync(
                _userId, _isAdmin, _editKey, _formName, _formUrl, _formEnabled, _formInsecure, _formPgroups);
            if (!saveOk)
            {
                Toast.Show(saveErr, isError: true);
                return;
            }
            _editModalOpen = false;
            Toast.Show(I18n.T("订阅列表已保存", "Subscriptions saved"));
            await LoadAsync();
        }
        finally
        {
            _saving = false;
        }
    }

    private async Task ToggleAsync(SourceViewModel s)
    {
        await Data.ToggleSourceAsync(_userId, s.SourceKey);
        await LoadAsync();
    }

    private async Task ConfirmDeleteAsync()
    {
        if (_delSource is null) return;
        await Data.DeleteSourceAsync(_userId, _delSource.SourceKey);
        _delSource = null;
        Toast.Show(I18n.T("已删除"));
        await LoadAsync();
    }

    private async Task FetchOneAsync(SourceViewModel s)
    {
        _fetchingKey = s.SourceKey;
        try
        {
            var (ok, count, err) = await Builder.FetchOneSourceAsync(_userId, s.SourceKey, _isAdmin);
            if (ok)
                Toast.Show(I18n.IsEn ? string.Create(CultureInfo.InvariantCulture, $"Fetched {count} nodes from \"{s.Name}\"; build to publish.") : string.Create(CultureInfo.InvariantCulture, $"「{s.Name}」已拉取 {count} 个节点，构建后发布到订阅"));
            else
                Toast.Show(I18n.IsEn ? $"Failed to fetch \"{s.Name}\": {err}" : $"「{s.Name}」拉取失败：{err}", isError: true);
            await LoadAsync();
        }
        finally
        {
            _fetchingKey = null;
        }
    }

    private void HandleChange() => _ = InvokeAsync(StateHasChanged);
    public void Dispose()
    {
        GC.SuppressFinalize(this);
        I18n.OnChange -= HandleChange;
    }
}
