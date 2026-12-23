using Microsoft.AspNetCore.Components;
using MultiSubManager.Services;

namespace MultiSubManager.Components.Shared;

public partial class PolicyGroupPicker
{
    [Inject] private I18nService I18n { get; set; } = default!;

    [Parameter] public List<string> AllGroups { get; set; } = [];
    [Parameter] public List<string> CountryGroups { get; set; } = [];
    [Parameter] public List<string> Selected { get; set; } = [];
    [Parameter] public EventCallback<List<string>> SelectedChanged { get; set; }

    private IEnumerable<string> NonCountryGroups
        => AllGroups.Where(g => !CountryGroups.Contains(g, StringComparer.Ordinal));

    private async Task ToggleGroup(string g, bool isChecked)
    {
        var next = Selected.ToList();
        if (isChecked)
        {
            if (!next.Contains(g, StringComparer.Ordinal)) next.Add(g);
        }
        else
        {
            next.RemoveAll(x => string.Equals(x, g, StringComparison.Ordinal));
        }
        await SelectedChanged.InvokeAsync(next);
    }

    private async Task ToggleCountryGroups(bool isChecked)
    {
        var next = Selected.Where(g => !CountryGroups.Contains(g, StringComparer.Ordinal)).ToList();
        if (isChecked)
            next.AddRange(CountryGroups);
        await SelectedChanged.InvokeAsync(next);
    }

    private async Task SelectAll()
        => await SelectedChanged.InvokeAsync([.. AllGroups]);

    private async Task ClearAll()
        => await SelectedChanged.InvokeAsync([]);
}
