using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Components.Routing;
using Microsoft.JSInterop;
using MultiSubManager.Services;

namespace MultiSubManager.Components.Layout;

public partial class MainLayout : IDisposable
{
    [Inject] private AuthenticationStateProvider AuthStateProvider { get; set; } = default!;
    [Inject] private ConfigBuilderService Builder { get; set; } = default!;
    [Inject] private PanelOptions Options { get; set; } = default!;
    [Inject] private ThemeService Theme { get; set; } = default!;
    [Inject] private I18nService I18n { get; set; } = default!;
    [Inject] private NavigationManager Nav { get; set; } = default!;
    [Inject] private IJSRuntime JS { get; set; } = default!;

    private int _userId;
    private string _username = "";
    private bool _isAdmin;
    private OverviewStats? _overview;
    private bool _isBuilding;
    private int _buildElapsedSec;
    private System.Timers.Timer? _elapsedTimer;
    private bool _showChangePw;
    private bool _showBindEmail;

    private static readonly HashSet<string> PipelineTabs = new(StringComparer.OrdinalIgnoreCase)
        { "subs", "sources", "upnodes", "nodes", "groups", "rules-builtin", "rules-personal", "log" };

    private static readonly Dictionary<string, string> TabTitles = new(StringComparer.OrdinalIgnoreCase)
    {
        ["subs"] = "运营总览",
        ["log"] = "发布记录",
        ["sources"] = "机场来源",
        ["upnodes"] = "机场节点",
        ["nodes"] = "个人节点",
        ["groups"] = "策略分组",
        ["rules-builtin"] = "内置规则",
        ["rules-personal"] = "个人规则",
        ["users"] = "账号管理",
        ["regcodes"] = "注册码管理",
        ["settings"] = "设置",
        ["account"] = "账户信息",
    };

    private string CurrentTab
    {
        get
        {
            var rel = Nav.ToBaseRelativePath(Nav.Uri).Split('?')[0].Trim('/');
            return string.IsNullOrEmpty(rel) ? "subs" : rel;
        }
    }

    private string CurrentTitle => TabTitles.GetValueOrDefault(CurrentTab, "运营总览");
    private bool ShowPipeline => PipelineTabs.Contains(CurrentTab);

    protected override async Task OnInitializedAsync()
    {
        I18n.OnChange += HandleStateChanged;
        Theme.OnChange += HandleStateChanged;
        Builder.BuildStateChanged += HandleBuildStateChanged;
        Nav.LocationChanged += HandleLocationChanged;

        var state = await AuthStateProvider.GetAuthenticationStateAsync();
        _userId = state.User.GetUserId();
        _username = state.User.GetUsername();
        _isAdmin = state.User.IsAdminUser();

        if (_userId > 0)
        {
            _isBuilding = Builder.IsUserBuilding(_userId);
            if (_isBuilding) StartElapsedTimer();
            await RefreshOverviewAsync();
        }
    }

    protected override async Task OnAfterRenderAsync(bool firstRender)
    {
        if (firstRender)
        {
            await Theme.InitializeAsync();
            await I18n.InitializeAsync();
        }
    }

    private async Task RefreshOverviewAsync()
    {
        if (_userId <= 0) return;
        try
        {
            _overview = await Builder.ComputeOverviewAsync(_userId);
        }
        catch { }
    }

    private void HandleStateChanged() => _ = InvokeAsync(StateHasChanged);

    private void HandleLocationChanged(object? sender, Microsoft.AspNetCore.Components.Routing.LocationChangedEventArgs e)
    {
        _ = InvokeAsync(async () =>
        {
            try { await JS.InvokeVoidAsync("panelInterop.closeOffcanvas", "mobileNavDrawer"); } catch { }
            await RefreshOverviewAsync();
            StateHasChanged();
        });
    }

    private void HandleBuildStateChanged(int uid)
    {
        if (uid != _userId) return;
        _ = InvokeAsync(async () =>
        {
            _isBuilding = Builder.IsUserBuilding(_userId);
            if (_isBuilding)
            {
                StartElapsedTimer();
            }

            else
            {
                StopElapsedTimer();
                await RefreshOverviewAsync();
            }
            StateHasChanged();
        });
    }

    private void StartElapsedTimer()
    {
        if (_elapsedTimer is not null) return;
        _buildElapsedSec = 0;
        _elapsedTimer = new System.Timers.Timer(1000);
        _elapsedTimer.Elapsed += (_, _) =>
        {
            _buildElapsedSec++;
            _ = InvokeAsync(StateHasChanged);
        };
        _elapsedTimer.Start();
    }

    private void StopElapsedTimer()
    {
        _elapsedTimer?.Stop();
        _elapsedTimer?.Dispose();
        _elapsedTimer = null;
        _buildElapsedSec = 0;
    }

    public void Dispose()
    {
        GC.SuppressFinalize(this);
        I18n.OnChange -= HandleStateChanged;
        Theme.OnChange -= HandleStateChanged;
        Builder.BuildStateChanged -= HandleBuildStateChanged;
        Nav.LocationChanged -= HandleLocationChanged;
        StopElapsedTimer();
    }
}
