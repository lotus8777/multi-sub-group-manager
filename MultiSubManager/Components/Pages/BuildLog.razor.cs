using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.JSInterop;
using MultiSubManager.Services;

namespace MultiSubManager.Components.Pages;

public partial class BuildLog : IDisposable
{
    [Inject] private AuthenticationStateProvider AuthStateProvider { get; set; } = default!;
    [Inject] private ConfigBuilderService Builder { get; set; } = default!;
    [Inject] private PanelDataService Data { get; set; } = default!;
    [Inject] private ToastService Toast { get; set; } = default!;
    [Inject] private I18nService I18n { get; set; } = default!;
    [Inject] private NavigationManager Nav { get; set; } = default!;
    [Inject] private IJSRuntime JS { get; set; } = default!;

    [SupplyParameterFromQuery(Name = "rebuild")] public string? RebuildParam { get; set; }

    private const int PageSize = 10;
    private int _userId;
    private bool _isAdmin;
    private bool _building;
    private List<MultiSubManager.Data.Entities.BuildLogRecord> _records = [];
    private int _page = 1;
    private int _selectedIdx;
    private string? _liveOutput;
    private bool _autoTriggered;

    private int TotalPages => Math.Max(1, (int)Math.Ceiling(_records.Count / (double)PageSize));

    private List<MultiSubManager.Data.Entities.BuildLogRecord> PageRecords
        => [.. _records.Skip((_page - 1) * PageSize).Take(PageSize)];

    private string CurrentDetailText
    {
        get
        {
            if (_liveOutput is not null) return _liveOutput;
            if (_selectedIdx >= 0 && _selectedIdx < _records.Count) return _records[_selectedIdx].DetailText;
            return I18n.T("（暂无构建记录。点击「立即构建并发布订阅」后，这里会保留你自己的构建日志）", "(No build logs yet. Click \"Build & Publish Now\" to generate your first log.)");
        }
    }

    protected override async Task OnInitializedAsync()
    {
        I18n.OnChange += HandleChange;
        Builder.BuildStateChanged += HandleBuildChange;

        var state = await AuthStateProvider.GetAuthenticationStateAsync();
        _userId = state.User.GetUserId();
        _isAdmin = state.User.IsAdminUser();
        _building = Builder.IsUserBuilding(_userId);

        await LoadAsync();

        if (string.Equals(RebuildParam, "1", StringComparison.Ordinal) && !_autoTriggered)
        {
            _autoTriggered = true;
            Nav.NavigateTo("log", replace: true);
            _ = RunBuildAsync();
        }
    }

    private async Task LoadAsync()
    {
        _records = await Data.GetBuildLogsAsync(_userId);
        if (_page > TotalPages) _page = TotalPages;
        if (_selectedIdx >= _records.Count) _selectedIdx = 0;
    }

    private void SelectRecord(int idx)
    {
        _liveOutput = null;
        _selectedIdx = idx;
    }

    private void GotoPage(int n)
    {
        _page = Math.Clamp(n, 1, TotalPages);
        SelectRecord((_page - 1) * PageSize);
    }

    private async Task RunBuildAsync()
    {
        if (_building) { Toast.Show(I18n.T("当前已有构建正在进行中，请稍候", "A build is already running, please wait.")); return; }
        _building = true;
        _liveOutput = I18n.T("正在拉取订阅并构建配置，请稍候...", "Fetching sources and building configs, please wait...");
        Toast.Show(I18n.T("正在拉取并构建订阅，请稍候...", "Fetching sources and building configs..."));
        StateHasChanged();

        try
        {
            var (ok, _, output) = await Builder.TriggerManualBuildAsync(_userId, _isAdmin);
            await LoadAsync();
            if (ok)
            {
                _liveOutput = null;
                _selectedIdx = 0;
                Toast.Show(I18n.T("构建发布成功", "Build & publish succeeded"));
            }
            else
            {
                _liveOutput = output;
                Toast.Show(output, isError: true);
            }
        }
        finally
        {
            _building = false;
            StateHasChanged();
        }
    }

    private async Task CopyLogAsync()
    {
        if (string.IsNullOrEmpty(CurrentDetailText)) return;
        try
        {
            await JS.InvokeVoidAsync("panelInterop.copyText", CurrentDetailText);
            Toast.Show(I18n.T("已复制"));
        }
        catch { }
    }

    private void HandleChange() => _ = InvokeAsync(StateHasChanged);

    private void HandleBuildChange(int uid)
    {
        if (uid != _userId) return;
        _ = InvokeAsync(async () =>
        {
            _building = Builder.IsUserBuilding(_userId);
            if (!_building) await LoadAsync();
            StateHasChanged();
        });
    }

    public void Dispose()
    {
        GC.SuppressFinalize(this);
        I18n.OnChange -= HandleChange;
        Builder.BuildStateChanged -= HandleBuildChange;
    }
}
