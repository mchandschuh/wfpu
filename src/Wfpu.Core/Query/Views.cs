using Wfpu.Readers;

namespace Wfpu.Query;

// Typed data for each query view. These records are the JSON contract: the CLI serializes them
// as the envelope's "data" member (camelCase). Add members freely; rename or remove only with a
// schemaVersion bump (.docs/cli/07-library-and-json.md).

public sealed record FilterQuery(
    bool AllLayers = false,
    string? Layer = null,
    string? Sublayer = null,
    string? Interface = null,
    string? Persistence = null,
    string? Action = null,
    bool Managed = false,
    bool Foreign = false,
    bool BootTime = false);

public sealed record FirewallQuery(bool All = false, string? Direction = null, string? Program = null, bool Managed = false, bool Foreign = false);

public sealed record WslQuery(bool AllRules = false);

public sealed record FiltersView(string Scope, int Count, int TotalOnSystem, IReadOnlyList<WfpFilter> Filters);

/// <summary>
/// What wfpu last applied (from the wfpu provider's data, else the ledger file), plus the wfpu-marked
/// objects actually on the machine. <c>Source</c> is null when nothing has been applied.
/// </summary>
public sealed record AppliedView(
    string? Source,
    string? AppliedAt,
    string? Mode,
    string? Tool,
    string? ConfigName,
    string? Sha256,
    bool? Sha256Matches,
    int OwnedStateObjects,
    bool? ProviderPresent,          // null: WFP could not be read (not elevated)
    bool? ProviderPersistent,
    IReadOnlyDictionary<string, int> ManagedObjects,
    System.Text.Json.JsonElement? Config);

public sealed record SublayerInfo(Guid Key, string Name, int Weight, bool Persistent, string? Provider, bool Managed, int Filters);

public sealed record SublayersView(IReadOnlyList<SublayerInfo> Sublayers);

public sealed record ProviderlessFilterGroup(string Sublayer, int Count, IReadOnlyList<string> Layers, IReadOnlyList<string> SampleNames);

public sealed record SessionsView(IReadOnlyList<WfpSession> Sessions, IReadOnlyList<ProviderlessFilterGroup> VolatileProviderlessFilters);

public sealed record FirewallStats(int Total, int Enabled, int EnabledAllowIn, int EnabledAllowOut, int EnabledBlock, int DisabledAllow, int Managed);

public sealed record FirewallView(IReadOnlyList<FirewallProfile> Profiles, FirewallStats Stats, bool AllRules, IReadOnlyList<FirewallRule> Rules);

/// <summary>An interface plus how many WFP filters name it (null = needs elevation).</summary>
public sealed record InterfaceCoverage(InterfaceInfo Interface, int? WfpL2Filters, int? WfpIpTpFilters);

public sealed record InterfacesView(IReadOnlyList<InterfaceCoverage> Interfaces);

public sealed record WlanProfileReach(string Name, bool Reachable);

public sealed record WlanView(IReadOnlyList<WlanInterface> Interfaces, IReadOnlyList<WlanFilter> Filters, bool DenyAll, IReadOnlyList<WlanProfileReach> Profiles);

public sealed record DnsServers(string InterfaceAlias, int? IfIndex, IReadOnlyList<string> Servers);

public sealed record NamesView(string HostsPath, IReadOnlyList<HostsEntry> Hosts, IReadOnlyList<DnsServers> Dns);

public sealed record WslConfigFile(string Path, bool Exists, IReadOnlyDictionary<string, Dictionary<string, string>>? Sections);

public sealed record WslView(bool Running, IReadOnlyList<HyperVCreator>? VmCreators, HyperVSetting? Setting, IReadOnlyList<HyperVRule>? Rules, bool AllRules, WslConfigFile WslConfig);

public sealed record WfpSummary(
    int CoreFilters,
    IReadOnlyDictionary<string, int> ByKind,
    IReadOnlyDictionary<string, int> ByPersistence,
    int Managed,
    int ProviderlessVolatile,
    IReadOnlyList<string> DynamicUserSessions);

public sealed record PolicySummary(int? ManagedWfpFilters, int? ManagedFirewallRules);

public sealed record FirewallSummary(IReadOnlyList<FirewallProfile> Profiles, int EnabledAllowIn, int EnabledAllowOut);

public sealed record WlanSummary(IReadOnlyList<string> Allow, bool DenyAll);

public sealed record NamesSummary(int Pins, int Addresses);

public sealed record SummaryView(
    PolicySummary Policy,
    WfpSummary? Wfp,
    IReadOnlyList<InterfaceInfo> Interfaces,
    FirewallSummary? Firewall,
    WlanSummary Wlan,
    NamesSummary? Names,
    HyperVSetting? Wsl,
    IReadOnlyList<AuditSubcategory> Audit);
