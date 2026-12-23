using Microsoft.AspNetCore.Components;

namespace MultiSubManager.Components.Shared;

public partial class SortHeader
{
    [Parameter] public string Label { get; set; } = "";
    [Parameter] public string Key { get; set; } = "";
    [Parameter] public string CurrentKey { get; set; } = "";
    [Parameter] public bool Asc { get; set; } = true;
    [Parameter] public EventCallback<string> OnSort { get; set; }

    private Task OnClick() => OnSort.InvokeAsync(Key);
}
