using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Authorization;
using MultiSubManager.Services;

namespace MultiSubManager.Components.Pages.Admin;

public partial class Users : IDisposable
{
    [Inject] private AuthenticationStateProvider AuthStateProvider { get; set; } = default!;
    [Inject] private PanelDataService Data { get; set; } = default!;
    [Inject] private AuthService Auth { get; set; } = default!;
    [Inject] private ToastService Toast { get; set; } = default!;
    [Inject] private I18nService I18n { get; set; } = default!;

    private string _actor = "";
    private List<AdminUserViewModel> _users = [];
    private string _sortKey = "username";
    private bool _sortAsc = true;
    private AdminUserViewModel? _delUser;

    private IEnumerable<AdminUserViewModel> SortedUsers
    {
        get
        {
            Func<AdminUserViewModel, IComparable> sel = _sortKey switch
            {
                "created" => u => u.CreatedAt,
                "email" => u => u.Email,
                "disabled" => u => u.IsDisabled ? 1 : 0,
                _ => u => u.Username,
            };
            return _sortAsc ? _users.OrderBy(sel) : _users.OrderByDescending(sel);
        }
    }

    protected override async Task OnInitializedAsync()
    {
        I18n.OnChange += HandleChange;
        var state = await AuthStateProvider.GetAuthenticationStateAsync();
        _actor = state.User.GetUsername();
        await LoadAsync();
    }

    private async Task LoadAsync() => _users = await Data.GetAllUsersAsync();

    private void SortBy(string key)
    {
        if (string.Equals(_sortKey, key, StringComparison.Ordinal))
        {
            _sortAsc = !_sortAsc;
        }

        else { _sortKey = key; _sortAsc = true; }
    }

    private async Task ToggleDisabledAsync(AdminUserViewModel u)
    {
        var (ok, err) = await Data.ToggleUserDisabledAsync(u.Id, !u.IsDisabled, _actor);
        if (ok) { Toast.Show(I18n.T(!u.IsDisabled ? "已禁用" : "已启用")); await LoadAsync(); }
        else
        {
            Toast.Show(err, isError: true);
        }

    }

    private async Task ConfirmDeleteAsync()
    {
        if (_delUser is null) return;
        var (ok, err) = await Auth.DeleteUserAsync(_delUser.Id, _actor, "delete_account_admin");
        _delUser = null;
        if (ok) { Toast.Show(I18n.T("已删除")); await LoadAsync(); }
        else
        {
            Toast.Show(err, isError: true);
        }

    }

    private void HandleChange() => _ = InvokeAsync(StateHasChanged);
    public void Dispose()
    {
        GC.SuppressFinalize(this);
        I18n.OnChange -= HandleChange;
    }
}
