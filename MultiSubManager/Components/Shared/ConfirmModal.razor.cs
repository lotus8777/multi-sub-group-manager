using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Web;
using MultiSubManager.Services;

namespace MultiSubManager.Components.Shared;

public partial class ConfirmModal
{
    [Inject] private I18nService I18n { get; set; } = default!;

    private readonly string _titleId = $"confirm-title-{Guid.NewGuid():N}";

    [Parameter] public bool Show { get; set; }
    [Parameter] public string Title { get; set; } = "确认";
    [Parameter] public string Message { get; set; } = "";
    [Parameter] public string ConfirmText { get; set; } = "确认";
    [Parameter] public bool Danger { get; set; }
    [Parameter] public bool Busy { get; set; }
    [Parameter] public EventCallback OnConfirm { get; set; }
    [Parameter] public EventCallback OnCancel { get; set; }

    private Task HandleKeyDown(KeyboardEventArgs e)
        => string.Equals(e.Key, "Escape", StringComparison.Ordinal) ? OnCancel.InvokeAsync() : Task.CompletedTask;
}
