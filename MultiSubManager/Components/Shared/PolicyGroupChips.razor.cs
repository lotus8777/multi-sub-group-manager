using Microsoft.AspNetCore.Components;
using MultiSubManager.Services;

namespace MultiSubManager.Components.Shared;

public partial class PolicyGroupChips
{
    [Inject] private I18nService I18n { get; set; } = default!;

    [Parameter] public List<string> Groups { get; set; } = [];
    [Parameter] public List<string> CountryGroups { get; set; } = [];
    [Parameter] public string Title { get; set; } = "";

    private bool _showAll;

    private List<string> DisplayGroups
    {
        get
        {
            var countrySet = CountryGroups.ToHashSet(StringComparer.Ordinal);
            var outList = new List<string>();
            var addedCountry = false;
            foreach (var g in Groups)
            {
                if (countrySet.Contains(g))
                {
                    if (!addedCountry)
                    {
                        outList.Add("Country Groups");
                        addedCountry = true;
                    }
                }
                else
                {
                    outList.Add(g);
                }
            }
            return outList;
        }
    }
}
