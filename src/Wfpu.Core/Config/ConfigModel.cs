namespace Wfpu.Config;

// The typed configuration (.docs/cli/02-config-format.md). Produced by ConfigParser from JSON that
// passed the structural checks. Every section is optional: null (or an empty map) means "absent".
// Multi-valued sections are stored keyed by their item identity (02, "Item identity"), so merge and
// remove are plain dictionary operations (ConfigOps).

public enum PersistenceMode { Persistent, Dynamic }

public sealed record PersistenceSettings(PersistenceMode Mode, bool BootTimeBlock);

public sealed record InterfaceSelector(string? Guid, string? Alias, string? Description);

public sealed record ProgramSpec(string? Path, string? Service, string? RequireSignature, string? VmCreatorId)
{
    /// <summary>True for a Hyper-V VM principal (the WSL VM), which compiles to Hyper-V firewall rules.</summary>
    public bool IsVm => VmCreatorId is not null;
}

public sealed record LinkPolicy(string Default, IReadOnlyList<ushort> AllowEtherTypes, IReadOnlyList<ushort> MacPinEtherTypes);

public sealed record WfpDefaults(IReadOnlyList<string> Interfaces, string Inbound, string Outbound, IReadOnlyList<string> Layers);

public sealed record FirewallDefaults(IReadOnlyList<string> Profiles, bool Enabled, string Inbound, string Outbound);

/// <summary>Protocol: name is tcp | udp | icmp | any | a decimal number; Number is null for "any".</summary>
public sealed record ProtocolSpec(string Name, byte? Number)
{
    public static ProtocolSpec Tcp { get; } = new("tcp", 6);
    public static ProtocolSpec Udp { get; } = new("udp", 17);
    public static ProtocolSpec Icmp { get; } = new("icmp", 1);
    public static ProtocolSpec Any { get; } = new("any", null);

    public bool HasPorts => Number is 6 or 17;
}

public sealed record IcmpSpec(byte Type, byte? Code);

/// <summary>
/// A unified allow/deny rule. <c>Remote</c> and <c>RemoteMac</c> hold the raw entries
/// (<c>@set</c> references or literals). <c>Remote</c> is empty for <c>"any"</c>.
/// </summary>
public sealed record RuleSpec(
    string Id,
    string? Description,
    string Action,
    string Direction,
    string Interface,
    string? Program,
    ProtocolSpec Protocol,
    IReadOnlyList<string> Remote,
    IReadOnlyList<PortRange> RemotePort,
    IReadOnlyList<PortRange> LocalPort,
    IReadOnlyList<string> RemoteMac,
    IcmpSpec? Icmp,
    IReadOnlyList<string>? Enforce,
    bool? ReturnTraffic,
    bool AllowBroad)
{
    public bool IsAllow => Action == "allow";
    public bool RemoteIsAny => Remote.Count == 0;
    public bool Outbound => Direction == "outbound";

    /// <summary>Effective returnTraffic: default true for outbound tcp/udp allows (02, rules table).</summary>
    public bool EffectiveReturnTraffic => IsAllow && (ReturnTraffic ?? (Outbound && Protocol.HasPorts));
}

public sealed record FirewallSettings(string BuiltinAllowRules, string RuleGroup);

public sealed record HyperVSettings(bool Enabled, string Inbound, string Outbound, bool? AllowHostPolicyMerge, bool? LoopbackEnabled, string BuiltinAllowRules);

public sealed record WslConfigSettings(string Path, string? NetworkingMode, bool? Firewall, bool? DnsTunneling, bool? AutoProxy);

public sealed record RegistryValueSpec(string Id, string Path, string Name, string Type, string Value);

public sealed record AuditSettings(IReadOnlyDictionary<string, string> Subcategories, int? SecurityLogMaxSizeMB);

public sealed record CaptureSettings(bool Enabled, string Components, int PacketSize, int FileSizeMB, string? Directory, int Rotate);

/// <summary>
/// How this file must be applied (<c>apply</c>). It belongs to the file, not to the machine's state: merge
/// never copies it, and <c>--mode remove</c> ignores it.
/// </summary>
public sealed record ApplyRequirements(bool RequireConfirmTimeout, bool Monitor)
{
    /// <summary>The longest <c>--confirm-timeout</c> a monitored apply accepts: the longest capture.</summary>
    public const int MaxMonitoredSeconds = 3600;

    /// <summary>The range of <c>--confirm-timeout</c>.</summary>
    public const int MinSeconds = 30, MaxSeconds = 86400;

    /// <summary>With <see cref="Monitor"/>: where the traffic report goes, a .json file or a folder. Null = beside the capture.</summary>
    public string? ReportOutput { get; init; }

    /// <summary>What <c>wfpu apply</c> uses for the options the command line leaves out.</summary>
    public ApplyDefaults? Defaults { get; init; }

    /// <summary>A confirm timeout in seconds: a bare number is seconds, otherwise 90s, 10m or 1h. Null when it is neither.</summary>
    public static int? ParseSeconds(string text)
    {
        if (text.Length == 0 || !char.IsAsciiDigit(text[0])) return null;
        long unit = text[^1] switch { 's' => 1, 'm' => 60, 'h' => 3600, _ => 0 };
        string digits = unit == 0 ? text : text[..^1];
        if (digits.Length == 0 || !digits.All(char.IsAsciiDigit)) return null;
        return long.TryParse(digits, out long n) ? (int)Math.Min(n * Math.Max(unit, 1), int.MaxValue) : int.MaxValue;
    }
}

/// <summary><c>apply.defaults</c>: <c>--mode</c>, <c>--confirm-timeout</c> and <c>--yes</c> when they are not given.</summary>
public sealed record ApplyDefaults(string? Mode, int? ConfirmTimeoutSeconds, bool Yes);

/// <summary>Binding key: (interface name, component id).</summary>
public readonly record struct BindingKey(string Interface, string Component)
{
    public override string ToString() => $"{Interface}/{Component}";
}

/// <summary>A parsed, structurally valid configuration document.</summary>
public sealed record WfpuConfig
{
    public const string WslCreatorIdDefault = "40E0AC32-46A5-438A-A0B2-2B479E8F2E90";

    public int SchemaVersion { get; init; } = 1;
    public string? Name { get; init; }
    public string? Description { get; init; }
    public PersistenceSettings? Persistence { get; init; }
    public IReadOnlyDictionary<string, InterfaceSelector> Interfaces { get; init; } = Empty<InterfaceSelector>();
    public IReadOnlyDictionary<string, IReadOnlyList<string>> AddressSets { get; init; } = Empty<IReadOnlyList<string>>();
    public IReadOnlyDictionary<string, IReadOnlyList<string>> MacSets { get; init; } = Empty<IReadOnlyList<string>>();
    public IReadOnlyDictionary<string, ProgramSpec> Programs { get; init; } = Empty<ProgramSpec>();
    public IReadOnlyDictionary<string, LinkPolicy> Link { get; init; } = Empty<LinkPolicy>();
    public WfpDefaults? DefaultsWfp { get; init; }
    public FirewallDefaults? DefaultsFirewall { get; init; }
    public IReadOnlyList<RuleSpec> Rules { get; init; } = [];
    public FirewallSettings? Firewall { get; init; }
    public string? WslVmCreatorId { get; init; }
    public HyperVSettings? WslHyperV { get; init; }
    public WslConfigSettings? WslConfig { get; init; }
    public IReadOnlyList<string> WlanAllow { get; init; } = [];
    public IReadOnlyList<string> WlanBlock { get; init; } = [];
    public bool? WlanDenyAllOthers { get; init; }
    /// <summary>hosts pins keyed by name (each name maps to exactly one address).</summary>
    public IReadOnlyDictionary<string, string> Hosts { get; init; } = Empty<string>();
    /// <summary>Adapter bindings: true = enable, false = disable.</summary>
    public IReadOnlyDictionary<BindingKey, bool> Bindings { get; init; } = new Dictionary<BindingKey, bool>();
    public IReadOnlyDictionary<string, RegistryValueSpec> Registry { get; init; } = Empty<RegistryValueSpec>();
    public AuditSettings? Audit { get; init; }
    public CaptureSettings? Capture { get; init; }
    /// <summary>Read from the file being applied only; see <see cref="ApplyRequirements"/>.</summary>
    public ApplyRequirements? Apply { get; init; }

    /// <summary>Effective WSL VM creator id (braced, upper case).</summary>
    public string EffectiveWslCreatorId => ConfigText.BracedGuid(WslVmCreatorId ?? WslCreatorIdDefault);

    /// <summary>Firewall group used as the ownership marker.</summary>
    public string RuleGroup => Firewall?.RuleGroup ?? Ownership.FirewallGroup;

    public static WfpuConfig EmptyConfig { get; } = new();

    private static Dictionary<string, T> Empty<T>() => new(StringComparer.Ordinal);
}

/// <summary>
/// The keys named by a remove-profile file (02, "Item identity"): what <c>--mode remove</c> deletes.
/// Singletons are named by their section path, e.g. <c>defaults.wfp</c>.
/// </summary>
public sealed record RemoveSpec
{
    public IReadOnlySet<string> Interfaces { get; init; } = new HashSet<string>();
    public IReadOnlySet<string> AddressSets { get; init; } = new HashSet<string>();
    public IReadOnlySet<string> MacSets { get; init; } = new HashSet<string>();
    public IReadOnlySet<string> Programs { get; init; } = new HashSet<string>();
    public IReadOnlySet<string> Link { get; init; } = new HashSet<string>();
    public IReadOnlySet<string> Rules { get; init; } = new HashSet<string>();
    public IReadOnlySet<string> WlanAllow { get; init; } = new HashSet<string>();
    public IReadOnlySet<string> WlanBlock { get; init; } = new HashSet<string>();
    public IReadOnlySet<string> Hosts { get; init; } = new HashSet<string>();
    public IReadOnlySet<BindingKey> Bindings { get; init; } = new HashSet<BindingKey>();
    public IReadOnlySet<string> Registry { get; init; } = new HashSet<string>();
    public IReadOnlySet<string> Singletons { get; init; } = new HashSet<string>();

    /// <summary>Singleton section paths a remove file can name.</summary>
    public static readonly IReadOnlyList<string> SingletonPaths =
    [
        "persistence", "defaults.wfp", "defaults.firewall", "firewall", "wsl.hyperv", "wsl.wslconfig",
        "wlan.denyAllOthers", "audit", "capture",
    ];
}

/// <summary>Text helpers shared by the parser, compiler and planner.</summary>
public static class ConfigText
{
    /// <summary>Expands <c>%ENV%</c> references; unknown variables are left as written.</summary>
    public static string ExpandEnv(string s) => Environment.ExpandEnvironmentVariables(s);

    /// <summary>"{40E0AC32-...}" form, as the Hyper-V cmdlets print creator ids.</summary>
    public static string BracedGuid(string g) => "{" + Guid.Parse(g).ToString("D").ToUpperInvariant() + "}";
}
