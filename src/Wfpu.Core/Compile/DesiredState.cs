using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;
using Wfpu.Config;
using Wfpu.Native;

namespace Wfpu.Compile;

/// <summary>
/// One object wfpu wants to exist: a WFP filter, a firewall rule, a hosts pin, a registry value, …
/// <para><c>Kind</c> + <c>Id</c> identify the object on the machine (a WFP filter key, a firewall rule
/// name, an SSID, …). <c>Item</c> is the config item it came from (<c>rules.claude-https</c>).
/// <c>Props</c> are canonical strings compared against the live object; the live side
/// (<see cref="Plan.LiveObject"/>) produces the same strings. <c>Signature</c> is the content
/// without ownership markers, used to recognise an equivalent hand-made (foreign) object.</para>
/// </summary>
public sealed record DesiredObject(
    string Scope,
    string Kind,
    string Id,
    string Item,
    string Component,
    string Label,
    IReadOnlyDictionary<string, string> Props,
    string? Signature = null,
    bool Verifiable = true)
{
    /// <summary>Typed specification for apply (e.g. <see cref="WfpFilterSpec"/>). Not part of the JSON output.</summary>
    [JsonIgnore] public object? Spec { get; init; }
}

/// <summary>Object kinds (stable tokens used in plan output).</summary>
public static class Kinds
{
    public const string WfpProvider = "wfp-provider";
    public const string WfpSublayer = "wfp-sublayer";
    public const string WfpFilter = "wfp-filter";
    public const string FirewallRule = "firewall-rule";
    public const string FirewallProfile = "firewall-profile";
    public const string FirewallForeignAllow = "firewall-foreign-allow";
    public const string HyperVRule = "hyperv-rule";
    public const string HyperVSetting = "hyperv-vm-setting";
    public const string HyperVForeignAllow = "hyperv-foreign-allow";
    public const string WslConfigKey = "wslconfig-key";
    public const string WlanFilter = "wlan-filter";
    public const string HostsPin = "hosts-pin";
    public const string Binding = "adapter-binding";
    public const string Registry = "registry-value";
    public const string AuditSubcategory = "audit-subcategory";
    public const string EventLogSize = "eventlog-size";
    public const string Task = "scheduled-task";

    /// <summary>
    /// Kinds whose ownership is marked on the object itself (provider key, rule group, NA- name,
    /// hosts tag, the wfpu-capture task name). For every other kind, ownership comes from the ledger, so a live object of
    /// that kind that is not desired is only deleted when the ledger says wfpu created it.
    /// </summary>
    public static readonly IReadOnlySet<string> Marked = new HashSet<string>
    {
        WfpProvider, WfpSublayer, WfpFilter, FirewallRule, HyperVRule, HostsPin, Task,
    };
}

/// <summary>A WFP condition value, as FwpmFilterAdd0 will need it.</summary>
public abstract record WfpValue
{
    public abstract string DataType { get; }
    public abstract string Display(string field);
}

public sealed record WfpUInt8(byte Value) : WfpValue
{
    public override string DataType => "UInt8";
    public override string Display(string field) => field == "IP_PROTOCOL" ? WfpFormat.Protocol(Value) : Value.ToString();
}

public sealed record WfpUInt16(ushort Value) : WfpValue
{
    public override string DataType => "UInt16";
    public override string Display(string field) => field == "ETHER_TYPE" ? WfpFormat.EtherType(Value) : Value.ToString();
}

public sealed record WfpUInt32(uint Value) : WfpValue
{
    public override string DataType => "UInt32";
    public override string Display(string field) =>
        field.Contains("ADDRESS", StringComparison.Ordinal) ? WfpFormat.Ipv4HostOrder(Value)
        : field.Contains("FLAGS", StringComparison.Ordinal) ? $"0x{Value:X8}" : Value.ToString();
}

/// <summary>
/// An interface LUID (FWPM_CONDITION_IP_LOCAL_INTERFACE, UINT64). The LUID is derived from the
/// adapter GUID and survives reboots and adapter disable/enable, unlike the ifIndex. Canonical text
/// names the adapter GUID, so plans compare by adapter identity, not by a machine-local number.
/// </summary>
public sealed record WfpLuid(ulong Luid, string AdapterGuid) : WfpValue
{
    public override string DataType => "UInt64";
    public override string Display(string field) => $"0x{Luid:X16}";
}

public sealed record WfpV4AddrMask(uint Address, uint Mask) : WfpValue
{
    public override string DataType => "V4AddrMask";
    public override string Display(string field) => WfpFormat.Ipv4WithMask(Address, Mask);
}

public sealed record WfpRange(WfpValue Low, WfpValue High) : WfpValue
{
    public override string DataType => "Range";
    public override string Display(string field) => $"{Low.Display(field)}-{High.Display(field)}";
}

public sealed record WfpMac(string Canonical) : WfpValue
{
    public override string DataType => "ByteArray6";
    public override string Display(string field) => Canonical;
}

/// <summary>One filter condition. <c>Field</c> is the short name (INTERFACE_INDEX); <c>Match</c> as the reader prints it.</summary>
public sealed record WfpConditionSpec(Guid FieldKey, string Field, string Match, WfpValue Value)
{
    /// <summary>"IP_REMOTE_ADDRESS==160.79.104.10", the same text the reader produces for a live filter.</summary>
    public string Display => $"{Field}{Match}{Value.Display(Field)}";

    /// <summary>Text used in props and signatures: <see cref="Display"/>, except interface conditions read <c>INTERFACE=={guid}</c>.</summary>
    public string Canonical => Value is WfpLuid l && Match == "==" ? Canon.InterfaceText(l.AdapterGuid) : Display;
}

/// <summary>Everything FwpmFilterAdd0 needs for one wfpu filter.</summary>
public sealed record WfpFilterSpec(
    Guid Key,
    string Name,
    string Description,
    Guid LayerKey,
    string Layer,
    Guid SublayerKey,
    byte Weight,
    string Action,
    string Persistence,
    IReadOnlyList<WfpConditionSpec> Conditions)
{
    /// <summary>Canonical condition text: sorted, joined with " &amp; "; interfaces by adapter GUID.</summary>
    public string ConditionText => Canon.Conditions(Conditions.Select(c => c.Canonical));
}

/// <summary>Sublayer to create (FwpmSubLayerAdd0). The weight is requested; BFE may bump it (F#24).</summary>
public sealed record WfpSublayerSpec(Guid Key, string Name, ushort RequestedWeight, bool Persistent);

/// <summary>Canonical text forms shared by the compiler and the live-state builder.</summary>
public static class Canon
{
    public static string Conditions(IEnumerable<string> conditions) =>
        string.Join(" & ", conditions.OrderBy(c => c, StringComparer.Ordinal));

    /// <summary>Lower-case braced GUID ("{0f59…}"), or the input unchanged if it is not a GUID.</summary>
    public static string IfGuid(string g) => System.Guid.TryParse(g, out var x) ? x.ToString("B") : g;

    /// <summary>"INTERFACE=={guid}": the canonical form of an interface-equality condition.</summary>
    public static string InterfaceText(string adapterGuid) => $"INTERFACE=={IfGuid(adapterGuid)}";

    /// <summary>
    /// Canonical text of one live condition. An equality on INTERFACE_INDEX (by ifIndex) or
    /// IP_LOCAL_INTERFACE (by LUID) that names a known adapter becomes <c>INTERFACE=={guid}</c>, so a
    /// hand-made ifIndex filter and a wfpu LUID filter on the same adapter compare equal, and an
    /// ifIndex reshuffle after a reboot does not look like drift. Unknown values stay as they are.
    /// </summary>
    public static string LiveCondition(string field, string match, string value, InterfaceMap map)
    {
        if (match == "==" && map.Resolve(field, value) is { } g) return InterfaceText(g);
        return $"{field}{match}{value}";
    }

    /// <summary>Comma-joined sorted list; "*" for empty.</summary>
    public static string List(IEnumerable<string> items)
    {
        var l = items.Where(s => s.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(s => s, StringComparer.OrdinalIgnoreCase).ToList();
        return l.Count == 0 ? "*" : string.Join(",", l);
    }

    public static string Bool(bool b) => b ? "true" : "false";

    /// <summary>Parses "true"/"True"/"1" style strings from readers.</summary>
    public static string BoolText(string? s) =>
        s is null ? "" : s.Equals("true", StringComparison.OrdinalIgnoreCase) || s == "1" ? "true"
        : s.Equals("false", StringComparison.OrdinalIgnoreCase) || s == "0" ? "false" : s;

    /// <summary>
    /// Firewall address list in canonical form: "*" for any; otherwise single addresses, a.b.c.d/n
    /// subnets and a-b ranges, sorted. Accepts the forms the firewall COM API returns
    /// (a.b.c.d/255.255.255.0, a-a).
    /// </summary>
    public static string Addresses(string text)
    {
        if (string.IsNullOrWhiteSpace(text) || text.Trim() is "*" or "Any") return "*";
        var parts = new List<string>();
        foreach (var raw in text.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            string p = raw;
            int slash = p.IndexOf('/');
            if (slash > 0 && p[(slash + 1)..].Contains('.') && Ipv4.TryParse(p[(slash + 1)..], out uint mask))
            {
                int prefix = Ipv4.PrefixOf(mask);
                if (prefix >= 0) p = $"{p[..slash]}/{prefix}";
            }
            parts.Add(AddressSpec.TryParse(p, out _)?.ToString() ?? p);
        }
        return List(parts);
    }

    /// <summary>Port list canonical form: "*" for any, else sorted "68,100-200".</summary>
    public static string Ports(string text) =>
        string.IsNullOrWhiteSpace(text) || text.Trim() is "*" or "Any" ? "*"
        : List(text.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));

    public static string Path(string? p) => p is null ? "" : ConfigText.ExpandEnv(p).ToLowerInvariant();

    /// <summary>ICMP type:code list; "" when the rule has none ("*" from the firewall means the same).</summary>
    public static string Icmp(string? s) => string.IsNullOrWhiteSpace(s) || s.Trim() == "*" ? "" : List(s.Split(',', StringSplitOptions.TrimEntries));

    /// <summary>Firewall rule content without the ownership markers (name, group, enabled).</summary>
    public static string FirewallSignature(IReadOnlyDictionary<string, string> p) =>
        string.Join("|", new[] { "direction", "action", "program", "service", "protocol", "localPorts", "remotePorts", "remoteAddresses", "icmpTypes", "interfaces" }
            .Select(k => p.GetValueOrDefault(k, "")));
}

/// <summary>RFC 4122 name-based UUID, version 5 (SHA-1).</summary>
public static class Uuid5
{
    public static Guid Create(Guid ns, string name)
    {
        byte[] nsBytes = ns.ToByteArray(bigEndian: true);
        byte[] nameBytes = Encoding.UTF8.GetBytes(name);
        byte[] input = new byte[nsBytes.Length + nameBytes.Length];
        nsBytes.CopyTo(input, 0);
        nameBytes.CopyTo(input, nsBytes.Length);
#pragma warning disable CA5350 // SHA-1 is what RFC 4122 version 5 specifies; this is an identifier, not security.
        byte[] hash = SHA1.HashData(input);
#pragma warning restore CA5350
        var b = hash.AsSpan(0, 16).ToArray();
        b[6] = (byte)((b[6] & 0x0F) | 0x50);
        b[8] = (byte)((b[8] & 0x3F) | 0x80);
        return new Guid(b, bigEndian: true);
    }

    /// <summary>wfpu filter key: UUIDv5(NS_WFPU, "&lt;scope&gt;/&lt;section&gt;/&lt;item-key&gt;/&lt;component&gt;").</summary>
    public static Guid FilterKey(string scope, string section, string itemKey, string component) =>
        Create(Ownership.NsWfpu, $"{scope}/{section}/{itemKey}/{component}");
}

/// <summary>Adapter lookup for <see cref="Canon.LiveCondition"/>: ifIndex and LUID → adapter GUID.</summary>
public sealed class InterfaceMap
{
    private readonly Dictionary<uint, string> _byIndex = [];
    private readonly Dictionary<ulong, string> _byLuid = [];

    /// <summary>Empty map: interface conditions keep their raw text.</summary>
    public static readonly InterfaceMap Empty = new([]);

    /// <param name="adapters">Adapters as the interface reader lists them.</param>
    public InterfaceMap(IEnumerable<Readers.InterfaceInfo> adapters)
    {
        foreach (var a in adapters)
        {
            string g = Canon.IfGuid(a.Guid);
            if (a.IfIndex is int ix) _byIndex.TryAdd((uint)ix, g);
            if (a.Luid is ulong l) _byLuid.TryAdd(l, g);
        }
    }

    /// <summary>Adapter GUID for an interface condition value, or null.</summary>
    public string? Resolve(string field, string value) => field switch
    {
        "INTERFACE_INDEX" when uint.TryParse(value, out var ix) => _byIndex.GetValueOrDefault(ix),
        "IP_LOCAL_INTERFACE" when value.StartsWith("0x", StringComparison.Ordinal)
            && ulong.TryParse(value[2..], System.Globalization.NumberStyles.HexNumber, null, out var l) => _byLuid.GetValueOrDefault(l),
        _ => null,
    };

    /// <summary>True when the condition names one of <paramref name="guids"/>.</summary>
    public bool Names(string field, string value, IReadOnlySet<string> guids) => Resolve(field, value) is { } g && guids.Contains(g);
}
