using Microsoft.JSInterop;

namespace MultiSubManager.Services;

public sealed class I18nService(IJSRuntime js)
{
    public string Lang { get; private set; } = "zh";
    public bool IsEn => Lang == "en";
    public event Action? OnChange;

    private static readonly Dictionary<string, string> EnMap = new(StringComparer.Ordinal)
    {
        // App & Navigation
        ["多订阅分组分流系统"] = "Multi-Subscription Group Routing System",
        ["订阅融合与策略控制台"] = "Subscription Merging & Policy Console",
        ["订阅融合与分流规则管理"] = "Subscription Merging & Routing Rules",
        ["总览与发布"] = "Overview & Publish",
        ["运营总览"] = "Overview",
        ["发布记录"] = "Publish Log",
        ["资源接入"] = "Resources",
        ["机场来源"] = "Airports",
        ["机场节点"] = "Airport Nodes",
        ["个人节点"] = "Personal Nodes",
        ["分流编排"] = "Routing & Policy",
        ["策略组管理"] = "Policy Groups",
        ["内置分流规则"] = "Built-in Rules",
        ["个人分流规则"] = "Personal Rules",
        ["系统管理"] = "Administration",
        ["账号管理"] = "Accounts",
        ["注册码管理"] = "Reg Codes",
        ["设置"] = "Settings",
        ["账户信息"] = "Account",
        ["修改密码"] = "Change Password",
        ["绑定邮箱"] = "Bind Email",
        ["修改邮箱"] = "Change Email",
        ["退出登录"] = "Log Out",
        ["使用说明"] = "User Guide",
        ["调度链路"] = "Pipeline",
        ["1. 机场来源"] = "1. Airports",
        ["2. 节点资源"] = "2. Nodes",
        ["3. 策略组"] = "3. Policy Groups",
        ["4. 订阅发布"] = "4. Publish",
        ["待发布"] = "Pending",
        ["已同步"] = "Synced",
        ["正在构建并发布订阅，请稍候…"] = "Building and publishing subscriptions, please wait…",
        ["正在拉取上游订阅源并生成最新配置，完成后将自动刷新构建记录。"] = "Fetching upstream sources and generating configs; logs will refresh automatically.",
        ["查看发布记录"] = "View Publish Log",
        ["立即构建并发布订阅"] = "Build & Publish Now",
        ["正在构建中…"] = "Building…",

        // Overview
        ["机场数"] = "Airports",
        ["可用节点"] = "Available Nodes",
        ["异常数"] = "Anomalies",
        ["策略组"] = "Policy Groups",
        ["最近发布时间"] = "Last Published",
        ["尚未发布"] = "Never",
        ["需要处理"] = "Needs attention",
        ["全部健康"] = "All healthy",
        ["有变更待发布"] = "Pending publish",
        ["HTTPS 订阅地址（复制、扫码或一键导入）"] = "HTTPS Subscription URLs (Copy, QR, or One-Click Import)",
        ["重置订阅链接"] = "Reset Links",
        ["复制"] = "Copy",
        ["扫码导入"] = "QR Code",
        ["一键导入"] = "One-Click Import",
        ["推荐客户端"] = "Recommended Clients",
        ["系统"] = "Platform",
        ["客户端"] = "Clients",
        ["去添加"] = "Add Now",
        ["重试"] = "Retry",
        ["查看错误"] = "Error Details",
        ["我的 Clash 订阅"] = "My Clash Subscription",
        ["我的 V2Ray/Shadowrocket 订阅"] = "My V2Ray / Shadowrocket Subscription",
        ["我的 Shadowrocket 原生规则 (.conf)"] = "My Shadowrocket Native Rules (.conf)",

        // Common buttons & table headers
        ["状态"] = "Status",
        ["名称"] = "Name",
        ["节点数"] = "Nodes",
        ["覆盖国家"] = "Countries",
        ["最后成功时间"] = "Last OK",
        ["变化数"] = "Delta",
        ["操作"] = "Actions",
        ["启用"] = "Enabled",
        ["停用"] = "Disabled",
        ["禁用"] = "Disable",
        ["编辑"] = "Edit",
        ["删除"] = "Delete",
        ["查看"] = "Inspect",
        ["拉取"] = "Fetch",
        ["保存"] = "Save",
        ["取消"] = "Cancel",
        ["关闭"] = "Close",
        ["确认"] = "Confirm",
        ["刷新"] = "Refresh",
        ["刷新列表"] = "Refresh",
        ["添加订阅"] = "Add Subscription",
        ["批量添加"] = "Batch Add",
        ["清空"] = "Clear",
        ["添加个人节点"] = "Add Personal Node",
        ["新建分组"] = "New Group",
        ["添加规则"] = "Add Rule",
        ["更新规则"] = "Update Rules",
        ["全部恢复默认"] = "Reset All",
        ["修改"] = "Modify",
        ["协议"] = "Protocol",
        ["地区"] = "Region",
        ["序号"] = "#",
        ["组名"] = "Group Name",
        ["类型"] = "Type",
        ["属性"] = "Visibility",
        ["排序"] = "Order",
        ["公共"] = "Public",
        ["私有"] = "Private",
        ["国家分组"] = "Country Groups",
        ["服务"] = "Service",
        ["匹配"] = "Match",
        ["默认分组"] = "Default Group",
        ["当前分组"] = "Current Group",
        ["匹配内容"] = "Pattern",
        ["目标策略"] = "Target",
        ["备注"] = "Comment",
        ["用户名"] = "Username",
        ["注册时间"] = "Registered",
        ["邮箱"] = "Email",
        ["已验证"] = "Verified",
        ["未验证"] = "Unverified",
        ["未绑定"] = "Unbound",
        ["正常"] = "Active",
        ["已禁用"] = "Disabled",
        ["管理员"] = "Admin",
        ["注册码"] = "Reg Code",
        ["可用次数"] = "Max Uses",
        ["已用"] = "Used",
        ["创建时间"] = "Created",
        ["新增注册码"] = "Add Reg Code",
        ["不限"] = "Unlimited",
        ["时间"] = "Time",
        ["摘要"] = "Summary",
        ["手动构建"] = "Manual",
        ["自动构建"] = "Auto",
        ["构建日志详情"] = "Build Log Detail",
        ["复制日志"] = "Copy Log",
        ["上一页"] = "Prev",
        ["下一页"] = "Next",
        ["批量启用"] = "Batch Enable",
        ["批量停用"] = "Batch Disable",
        ["批量分组"] = "Batch Groups",
        ["恢复默认"] = "Reset Default",
        ["清空选择"] = "Clear Selection",
        ["全选当前筛选"] = "Select Filtered",
        ["删除账号"] = "Delete Account",
        ["删除我的账号"] = "Delete My Account",
        ["保存设置"] = "Save Settings",
        ["发送测试邮件"] = "Send Test Email",
    };

    public async Task InitializeAsync()
    {
        try
        {
            var lang = await js.InvokeAsync<string>("panelInterop.getLang");
            Lang = lang == "en" ? "en" : "zh";
            OnChange?.Invoke();
        }
        catch { }
    }

    public async Task ToggleAsync()
    {
        Lang = Lang == "en" ? "zh" : "en";
        try
        {
            await js.InvokeVoidAsync("panelInterop.setLang", Lang);
        }
        catch { }
        OnChange?.Invoke();
    }

    public string T(string zhText)
    {
        if (Lang != "en") return zhText;
        return EnMap.GetValueOrDefault(zhText, zhText);
    }

    public string T(string zhText, string enText)
        => Lang == "en" ? enText : zhText;
}
