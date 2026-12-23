using System.Globalization;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.JSInterop;
using MultiSubManager.Services;

namespace MultiSubManager.Components.Pages;

public partial class Overview : IDisposable
{
    [Inject] private AuthenticationStateProvider AuthStateProvider { get; set; } = default!;
    [Inject] private ConfigBuilderService Builder { get; set; } = default!;
    [Inject] private PanelDataService Data { get; set; } = default!;
    [Inject] private QrCodeService QrCode { get; set; } = default!;
    [Inject] private ToastService Toast { get; set; } = default!;
    [Inject] private I18nService I18n { get; set; } = default!;
    [Inject] private NavigationManager Nav { get; set; } = default!;
    [Inject] private IJSRuntime JS { get; set; } = default!;

    private sealed record ImportOption(string Name, string Url);
    private sealed record SubLinkCard(
        string Label, string Badge, string Url, string QrDataUri,
        string SchemeLabel, string SchemeUrl, string SchemeQrDataUri,
        bool SplitImport, List<ImportOption> Imports, string? ImportNote);
    private sealed record ClientApp(string Name, string Url, string IconFile);
    private sealed record ClientPlatform(string Label, string Icon, string Bg, string Color, List<ClientApp> Apps);

    private int _userId;
    private string _username = "";
    private bool _isAdmin;
    private OverviewStats? _overview;
    private int _customRulesCount;
    private List<SubLinkCard> _subs = [];
    private bool _building;
    private string? _retryingKey;
    private FailedSourceInfo? _errDetail;
    private SubLinkCard? _qrModalSub;
    private bool _qrShowScheme;
    private bool _showResetConfirm;
    private bool _resetting;
    private string _clientPlatform = "ios";

    private bool NothingToBuild => !_isAdmin && _overview is not null && _overview.AirportsTotal == 0 && _overview.PersonalTotal == 0;

    private static readonly Dictionary<string, ClientPlatform> ClientPlatforms = new()
    {
        ["ios"] = new("iOS", "bi-apple", "#e3f0ff", "#0b84ff",
        [
            new("Shadowrocket", "https://apps.apple.com/app/shadowrocket/id932747118", "client-shadowrocket.png"),
            new("Clash", "https://apps.apple.com/app/clash-rule-based-proxy/id6794257189", "client-clash.png"),
            new("Clash Mi", "https://apps.apple.com/app/clash-mi/id6744321968", "client-clashmi.png"),
            new("Stash", "https://stash.ws", "client-stash.png"),
            new("Surge", "https://nssurge.com", "client-surge.png"),
            new("Quantumult X", "https://apps.apple.com/app/quantumult-x/id1443988620", "client-quantumultx.png"),
            new("Loon", "https://apps.apple.com/app/loon/id1373567447", "client-loon.png"),
            new("Egern", "https://apps.apple.com/app/egern/id1616105820", "client-egern.png"),
            new("Karing", "https://apps.apple.com/app/karing/id6472431552", "client-karing.png"),
            new("Streisand", "https://apps.apple.com/app/streisand/id6450534064", "client-streisand.png"),
            new("Happ", "https://apps.apple.com/app/happ-proxy-utility/id6504287215", "client-happ.png"),
            new("Hiddify", "https://apps.apple.com/app/hiddify-proxy-vpn/id6596777532", "client-hiddify.png"),
            new("V2Box", "https://apps.apple.com/app/v2box-v2ray-client/id6446814690", "client-v2box.png"),
        ]),
        ["android"] = new("Android", "bi-android2", "#e2f6e9", "#1faa59",
        [
            new("Clash Meta for Android", "https://github.com/MetaCubeX/ClashMetaForAndroid", "client-cmfa.png"),
            new("Clash Mi", "https://github.com/KaringX/clashmi", "client-clashmi.png"),
            new("FlClash", "https://github.com/chen08209/FlClash", "client-flclash.png"),
            new("Karing", "https://github.com/KaringX/karing", "client-karing.png"),
            new("v2rayNG", "https://github.com/2dust/v2rayNG", "client-v2rayng.png"),
            new("NekoBox", "https://github.com/MatsuriDayo/NekoBoxForAndroid", "client-nekobox.png"),
            new("Surfboard", "https://github.com/getsurfboard/surfboard", "client-surfboard.png"),
            new("Hiddify", "https://github.com/hiddify/hiddify-app", "client-hiddify.png"),
            new("sing-box", "https://github.com/SagerNet/sing-box", "client-singbox.png"),
            new("Happ", "https://happ.su", "client-happ.png"),
        ]),
        ["macos"] = new("MacOS", "bi-laptop", "#eeeeee", "#555555",
        [
            new("Clash Verge Rev", "https://github.com/clash-verge-rev/clash-verge-rev", "client-clashverge.png"),
            new("Clash Party（原 Mihomo Party）", "https://github.com/mihomo-party-org/clash-party", "client-clashparty.png"),
            new("Clash Mi", "https://github.com/KaringX/clashmi", "client-clashmi.png"),
            new("FlClash", "https://github.com/chen08209/FlClash", "client-flclash.png"),
            new("Karing", "https://github.com/KaringX/karing", "client-karing.png"),
            new("Stash", "https://stash.ws", "client-stash.png"),
            new("Surge", "https://nssurge.com", "client-surge.png"),
            new("Hiddify", "https://github.com/hiddify/hiddify-app", "client-hiddify.png"),
            new("v2rayN", "https://github.com/2dust/v2rayN", "client-v2rayn.png"),
            new("sing-box", "https://github.com/SagerNet/sing-box", "client-singbox.png"),
        ]),
        ["windows"] = new("Windows", "bi-windows", "#e3f0ff", "#0b84ff",
        [
            new("Clash Verge Rev", "https://github.com/clash-verge-rev/clash-verge-rev", "client-clashverge.png"),
            new("v2rayN", "https://github.com/2dust/v2rayN", "client-v2rayn.png"),
            new("Clash Party（原 Mihomo Party）", "https://github.com/mihomo-party-org/clash-party", "client-clashparty.png"),
            new("Clash Mi", "https://github.com/KaringX/clashmi", "client-clashmi.png"),
            new("FlClash", "https://github.com/chen08209/FlClash", "client-flclash.png"),
            new("Karing", "https://github.com/KaringX/karing", "client-karing.png"),
            new("Hiddify", "https://github.com/hiddify/hiddify-app", "client-hiddify.png"),
            new("sing-box", "https://github.com/SagerNet/sing-box", "client-singbox.png"),
            new("GUI.for.Clash", "https://github.com/GUI-for-Cores/GUI.for.Clash", "client-guiforclash.png"),
            new("Happ", "https://happ.su", "client-happ.png"),
        ]),
        ["linux"] = new("Linux", "bi-terminal", "#fdeee2", "#e06c00",
        [
            new("Clash Verge Rev", "https://github.com/clash-verge-rev/clash-verge-rev", "client-clashverge.png"),
            new("Clash Party（原 Mihomo Party）", "https://github.com/mihomo-party-org/clash-party", "client-clashparty.png"),
            new("Clash Mi", "https://github.com/KaringX/clashmi", "client-clashmi.png"),
            new("FlClash", "https://github.com/chen08209/FlClash", "client-flclash.png"),
            new("Karing", "https://github.com/KaringX/karing", "client-karing.png"),
            new("Hiddify", "https://github.com/hiddify/hiddify-app", "client-hiddify.png"),
            new("v2rayN", "https://github.com/2dust/v2rayN", "client-v2rayn.png"),
            new("v2rayA", "https://github.com/v2rayA/v2rayA", "client-v2raya.png"),
            new("sing-box", "https://github.com/SagerNet/sing-box", "client-singbox.png"),
        ]),
        ["openwrt"] = new("OpenWrt", "bi-router", "#e3f0ff", "#0b84ff",
        [
            new("OpenClash", "https://github.com/vernesong/OpenClash", "client-openclash.png"),
            new("Nikki", "https://github.com/nikkinikki-org/OpenWrt-nikki", "client-nikki.png"),
            new("PassWall", "https://github.com/Openwrt-Passwall/openwrt-passwall", "client-passwall.png"),
            new("PassWall2", "https://github.com/Openwrt-Passwall/openwrt-passwall2", "client-passwall.png"),
            new("HomeProxy", "https://github.com/immortalwrt/homeproxy", "client-homeproxy.png"),
            new("SSR-Plus", "https://github.com/fw876/helloworld", "client-ssrplus.png"),
        ]),
    };

    protected override async Task OnInitializedAsync()
    {
        I18n.OnChange += HandleChange;
        Builder.BuildStateChanged += HandleBuildChange;

        var state = await AuthStateProvider.GetAuthenticationStateAsync();
        _userId = state.User.GetUserId();
        _username = state.User.GetUsername();
        _isAdmin = state.User.IsAdminUser();
        _building = Builder.IsUserBuilding(_userId);

        await LoadAsync();
    }

    private async Task LoadAsync()
    {
        if (_userId <= 0) return;
        _overview = await Builder.ComputeOverviewAsync(_userId);
        var builtin = await Builder.GetBuiltinRulesViewAsync(_userId);
        var personal = await Data.GetCustomRulesAsync(_userId);
        _customRulesCount = builtin.Count(b => b.Modified) + personal.Count;

        var acc = await Data.GetAccountInfoAsync(_userId);
        if (acc is not null) BuildSubscriptionCards(acc.SubToken);
    }

    private void BuildSubscriptionCards(string token)
    {
        var origin = Nav.BaseUri.TrimEnd('/');
        var qName = Uri.EscapeDataString(_username);

        var clashUrl = $"{origin}/sub/{token}/clash";
        var qClash = Uri.EscapeDataString(clashUrl);
        var clashScheme = $"clash://install-config?url={qClash}&name={qName}";

        var v2rayUrl = $"{origin}/sub/{token}/v2ray";
        var qV2ray = Uri.EscapeDataString(v2rayUrl);
        var v2rayB64 = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(v2rayUrl))
            .Replace('+', '-').Replace('/', '_').TrimEnd('=');
        var v2rayScheme = $"sub://{v2rayB64}?remark={qName}";

        var srUrl = $"{origin}/sub/{token}/sr/rules";
        var srScheme = $"shadowrocket://config/add/{Uri.EscapeDataString(srUrl)}";

        _subs =
        [
            new("我的 Clash 订阅", "YAML", clashUrl, QrCode.MakeQrDataUri(clashUrl),
                "Clash 一键导入 (clash://)", clashScheme, QrCode.MakeQrDataUri(clashScheme),
SplitImport: true,
                [
                    new("Clash 一键导入", clashScheme),
                    new("Clash Party (mihomo://)", $"mihomo://install-config?url={qClash}&name={qName}"),
                    new("Karing", $"karing://install-config?url={qClash}&name={qName}"),
                    new("Hiddify", $"hiddify://import/{clashUrl}#{qName}"),
                ], ImportNote: null),
            new("我的 V2Ray/Shadowrocket 订阅", "URI", v2rayUrl, QrCode.MakeQrDataUri(v2rayUrl),
                "小火箭扫码 (sub://)", v2rayScheme, QrCode.MakeQrDataUri(v2rayScheme),
SplitImport: false,
                [
                    new("Shadowrocket (iOS / macOS)", $"shadowrocket://add/sub://{v2rayB64}?remark={qName}"),
                    new("v2rayNG (Android)", $"v2rayng://install-config?url={qV2ray}&name={qName}"),
                    new("Hiddify", $"hiddify://import/{v2rayUrl}#{qName}"),
                    new("Karing", $"karing://install-config?url={qV2ray}&name={qName}"),
                    new("V2Box", $"v2box://install-sub?url={qV2ray}&name={qName}"),
                ], "桌面端 v2rayN 暂不支持协议唤起，请点击「复制」后粘贴导入"),
            new("我的 Shadowrocket 原生规则 (.conf)", "CONF", srUrl, QrCode.MakeQrDataUri(srUrl),
                "小火箭配置 (shadowrocket://)", srScheme, QrCode.MakeQrDataUri(srScheme),
SplitImport: false,
                [new("一键导入", srScheme)], ImportNote: null),
        ];
    }

    private void OpenQr(SubLinkCard s)
    {
        _qrModalSub = s;
        _qrShowScheme = false;
    }

    private async Task CopyAsync(string text)
    {
        try
        {
            await JS.InvokeVoidAsync("panelInterop.copyText", text);
            Toast.Show(I18n.T("已复制", "Copied"));
        }
        catch
        {
            Toast.Show(I18n.T("复制失败", "Copy failed"), isError: true);
        }
    }

    private async Task LaunchImportAsync(SubLinkCard s, ImportOption imp)
    {
        try { await JS.InvokeVoidAsync("panelInterop.copyText", s.Url); } catch { }
        Toast.Show(I18n.T("正在唤起客户端（链接已同步复制，若未弹出请直接粘贴）", "Launching client (link copied)..."));
        try { await JS.InvokeVoidAsync("panelInterop.launchUrl", imp.Url); } catch { }
    }

    private async Task RetrySourceAsync(FailedSourceInfo f)
    {
        _retryingKey = f.SourceKey;
        try
        {
            var (ok, count, err) = await Builder.FetchOneSourceAsync(_userId, f.SourceKey, _isAdmin);
            if (ok)
                Toast.Show(I18n.IsEn ? string.Create(CultureInfo.InvariantCulture, $"Fetched {count} nodes from \"{f.Name}\"; build to publish.") : string.Create(CultureInfo.InvariantCulture, $"「{f.Name}」已拉取 {count} 个节点，构建后发布到订阅"));
            else
                Toast.Show(I18n.IsEn ? $"Failed to fetch \"{f.Name}\": {err}" : $"「{f.Name}」拉取失败：{err}", isError: true);
            await LoadAsync();
        }
        finally
        {
            _retryingKey = null;
        }
    }

    private async Task ResetTokenAsync()
    {
        _resetting = true;
        try
        {
            var newTok = await Data.ResetSubTokenAsync(_userId);
            BuildSubscriptionCards(newTok);
            _showResetConfirm = false;
            Toast.Show(I18n.T("订阅链接已重置", "Subscription links reset"));
        }
        finally
        {
            _resetting = false;
        }
    }

    private void TriggerBuild() => Nav.NavigateTo("log?rebuild=1");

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
