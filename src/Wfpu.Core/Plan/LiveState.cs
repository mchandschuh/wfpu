using System.Globalization;
using Microsoft.Win32;
using Wfpu.Compile;
using Wfpu.Config;
using Wfpu.Readers;

namespace Wfpu.Plan;

/// <summary>
/// One object found on the machine, in the same canonical shape as <see cref="DesiredObject"/>.
/// <c>Managed</c> means it carries a wfpu ownership marker. <c>Foreign</c> objects are never
/// changed by wfpu; they are reported, and matched by <c>Signature</c> against desired objects
/// so a migration plan can say which hand-made object each new object replaces.
/// </summary>
public sealed record LiveObject(
    string Scope,
    string Kind,
    string Id,
    string? Item,
    bool Managed,
    string Label,
    IReadOnlyDictionary<string, string> Props,
    string? Signature = null,
    string? Note = null);

/// <summary>Raw reader output for one plan run. A null member means that source could not be read.</summary>
public sealed record LiveSnapshot
{
    public WfpSnapshot? Wfp { get; init; }
    public FirewallState? Firewall { get; init; }
    public HyperVState? HyperV { get; init; }
    public WlanSnapshot? Wlan { get; init; }
    public IReadOnlyList<HostsEntry>? Hosts { get; init; }
    public AuditInfo? Audit { get; init; }
    /// <summary>.wslconfig sections; empty when the file does not exist; null when unreadable.</summary>
    public IReadOnlyDictionary<string, Dictionary<string, string>>? WslConfig { get; init; }
    /// <summary>Registry values keyed by desired object id (path\name, lower case); a null value = absent.</summary>
    public IReadOnlyDictionary<string, (string Type, string Value)?>? Registry { get; init; }

    /// <summary>Why a source is missing, keyed by object kind ("wfp-filter": "needs elevation").</summary>
    public IReadOnlyDictionary<string, string> Unavailable { get; init; } = new Dictionary<string, string>();
}

/// <summary>Canonical live objects plus the kinds that could not be read.</summary>
public sealed record LiveState(IReadOnlyList<LiveObject> Objects, IReadOnlyDictionary<string, string> Unavailable)
{
    /// <summary>
    /// Builds live objects from reader output. <paramref name="config"/> supplies the firewall rule
    /// group and WSL creator id. <paramref name="adapters"/> canonicalises interface conditions
    /// (ifIndex or LUID → <c>INTERFACE=={guid}</c>); <paramref name="managedGuids"/> limits which
    /// foreign WFP filters are reported (those on adapters the config manages, by GUID).
    /// </summary>
    /// <param name="s">Reader output.</param>
    /// <param name="config">Effective config.</param>
    /// <param name="adapters">Adapter lookup for interface conditions.</param>
    /// <param name="managedGuids">Adapter GUIDs (any case/brace form) the config manages.</param>
    public static LiveState Build(LiveSnapshot s, WfpuConfig config, InterfaceMap adapters, IEnumerable<string> managedGuids)
    {
        var list = new List<LiveObject>();
        var unavailable = new Dictionary<string, string>(s.Unavailable, StringComparer.Ordinal);
        var guids = managedGuids.Select(Canon.IfGuid).ToHashSet(StringComparer.Ordinal);

        if (s.Wfp is { } w)
        {
            Wfp(w, adapters, guids, list);
            // BFE's normal enumeration also returns boot-time filters (observed: every entry of
            // 'netsh wfp show boottimepolicy' was in it). Only when it shows none at all, and the
            // boot-time-only enumeration failed, is the boot-time policy actually unread.
            if (w.BootTimeError is { } be && !w.Filters.Any(f => f.Persistence == "boottime"))
                unavailable.TryAdd($"{Kinds.WfpFilter}@boottime", be);
        }
        else Mark(unavailable, "WFP not read", Kinds.WfpProvider, Kinds.WfpSublayer, Kinds.WfpFilter);

        if (s.Firewall is { } fw) Firewall(fw, config.RuleGroup, list);
        else Mark(unavailable, "firewall not read", Kinds.FirewallProfile, Kinds.FirewallRule, Kinds.FirewallForeignAllow);

        if (s.HyperV is { } hv) HyperV(hv, config.EffectiveWslCreatorId, list);
        else Mark(unavailable, "Hyper-V firewall not read", Kinds.HyperVSetting, Kinds.HyperVRule, Kinds.HyperVForeignAllow);

        if (s.WslConfig is { } wc)
        {
            if (wc.TryGetValue("wsl2", out var sec))
                foreach (var (k, v) in sec)
                    list.Add(new LiveObject("wsl", Kinds.WslConfigKey, $"wsl2.{k}", "wsl.wslconfig", false, $"[wsl2] {k}={v}",
                        Compiler.Props(("value", v.Trim().ToLowerInvariant()), ("path", Canon.Path(config.WslConfig?.Path ?? "")))));
        }
        else Mark(unavailable, ".wslconfig not read", Kinds.WslConfigKey);

        if (s.Wlan is { Error: null } wl)
        {
            foreach (var f in wl.Filters.Where(f => f.BssType == "infrastructure"))
            {
                bool permit = f.List.EndsWith("permit", StringComparison.Ordinal);
                bool deny = f.List.EndsWith("deny", StringComparison.Ordinal);
                if (!permit && !deny) continue;
                string id = permit ? $"allow/{f.Ssid}" : f.Ssid.Length == 0 ? "denyall" : $"block/{f.Ssid}";
                string item = permit ? $"wlan.allow.{f.Ssid}" : f.Ssid.Length == 0 ? "wlan.denyAllOthers" : $"wlan.block.{f.Ssid}";
                list.Add(new LiveObject("wlan", Kinds.WlanFilter, id, item, false, $"{f.List} \"{f.Ssid}\"",
                    Compiler.Props(("list", permit ? "permit" : "deny"))));
            }
        }
        else Mark(unavailable, s.Wlan?.Error ?? "WLAN not read", Kinds.WlanFilter);

        if (s.Hosts is { } hosts)
        {
            foreach (var h in hosts)
                foreach (var n in h.Names)
                    list.Add(new LiveObject("hosts", Kinds.HostsPin, n.ToLowerInvariant(), h.Managed ? $"hosts.{n.ToLowerInvariant()}" : null, h.Managed,
                        $"hosts line {h.Line}: {h.Address} {n}", Compiler.Props(("address", h.Address)), Signature: $"{n.ToLowerInvariant()}|{h.Address}"));
        }
        else Mark(unavailable, "hosts file not read", Kinds.HostsPin);

        if (s.Registry is { } reg)
        {
            foreach (var (id, v) in reg)
                if (v is { } val)
                    list.Add(new LiveObject("host", Kinds.Registry, id, null, false, $"{id} = {val.Value}", Compiler.Props(("type", val.Type), ("value", val.Value))));
        }
        else Mark(unavailable, "registry not read", Kinds.Registry);

        // Adapter bindings have no reader yet (Get-NetAdapterBinding is CDXML-only); plan reports them as unknown.
        Mark(unavailable, "adapter bindings are not read in this version", Kinds.Binding);

        if (s.Audit is { } a)
        {
            foreach (var sub in a.Subcategories)
            {
                if (sub.Setting is null) { unavailable.TryAdd($"{Kinds.AuditSubcategory}/{sub.Name}", sub.Error ?? "not read"); continue; }
                list.Add(new LiveObject("audit", Kinds.AuditSubcategory, sub.Name, "audit", false, $"audit \"{sub.Name}\" = {sub.Setting}",
                    Compiler.Props(("setting", sub.Setting))));
            }
            if (a.SecurityLogMaxSizeMB is { } mb)
                list.Add(new LiveObject("audit", Kinds.EventLogSize, "Security", "audit", false, $"Security log {mb} MB", Compiler.Props(("maxSizeMB", mb))));
            if (a.CaptureTask is { } t)
            {
                bool ours = string.Equals(t.Path, AuditReader.WfpuCaptureTask, StringComparison.OrdinalIgnoreCase);
                list.Add(new LiveObject("capture", Kinds.Task, t.Path, ours ? "capture" : null, ours, $"scheduled task {t.Path} ({t.State})",
                    Compiler.Props(("enabled", Canon.Bool(t.Enabled))), Note: ours ? null : "hand-made capture task (not wfpu's)"));
            }
        }
        else Mark(unavailable, "audit not read", Kinds.AuditSubcategory, Kinds.EventLogSize, Kinds.Task);

        return new LiveState(list, unavailable);
    }

    private static void Mark(Dictionary<string, string> u, string why, params string[] kinds)
    {
        foreach (var k in kinds) u.TryAdd(k, why);
    }

    private static readonly HashSet<Guid> OurSublayers = [Ownership.SublayerLink, Ownership.SublayerGuard, Ownership.SublayerDeny];

    private static void Wfp(WfpSnapshot w, InterfaceMap map, IReadOnlySet<string> guids, List<LiveObject> list)
    {
        foreach (var p in w.Providers.Where(p => p.Key == Ownership.ProviderKey))
            list.Add(new LiveObject("wfp", Kinds.WfpProvider, p.Key.ToString(), "wfp", true, $"provider {p.Name}",
                Compiler.Props(("name", p.Name), ("persistent", Canon.Bool(p.Persistent)))));

        var usedSublayers = new HashSet<Guid>();
        foreach (var f in w.Filters.Concat(w.BootTimeFilters))
        {
            bool managed = f.ProviderKey == Ownership.ProviderKey || OurSublayers.Contains(f.SublayerKey);
            bool relevant = managed || (f.Persistence == "boottime" && f.LayerKind == "IP")
                || (QueryKinds.Contains(f.LayerKind) && f.Conditions.Any(c => c.Match == "==" && map.Names(c.Field, c.Value, guids)));
            if (!relevant) continue;
            string conds = Canon.Conditions(f.Conditions.Select(c => Canon.LiveCondition(c.Field, c.Match, c.Value, map)));
            string? item = null;
            if (managed)
            {
                // Name is "wfpu <item> <component>" (Compiler).
                var parts = f.Name.Split(' ');
                if (parts.Length == 3 && parts[0] == "wfpu") item = parts[1];
            }
            else usedSublayers.Add(f.SublayerKey);
            list.Add(new LiveObject(f.LayerKind == "L2" ? "link" : "wfp", Kinds.WfpFilter, f.Key.ToString(), item, managed,
                $"#{f.Id} \"{f.Name}\" ({f.Layer} {f.Action} w{f.Weight}, sublayer {f.Sublayer}, {f.Persistence})",
                Compiler.Props(
                    ("layer", f.Layer),
                    ("sublayer", Ownership.SublayerName(f.SublayerKey) ?? f.Sublayer),
                    ("weight", f.Weight),
                    ("action", f.Action),
                    ("persistence", f.Persistence),
                    ("conditions", conds)),
                Signature: $"{f.Layer}|{f.Action}|{f.Weight}|{conds}"));
        }

        foreach (var s in w.Sublayers)
        {
            bool managed = OurSublayers.Contains(s.Key);
            // Foreign sublayers are reported when they hold relevant foreign filters, or share a name with one that does.
            bool relevant = managed || usedSublayers.Contains(s.Key)
                || w.Sublayers.Any(o => usedSublayers.Contains(o.Key) && o.Name == s.Name && o.Key != s.Key);
            if (!relevant) continue;
            int count = w.Filters.Count(f => f.SublayerKey == s.Key);
            list.Add(new LiveObject(s.Key == Ownership.SublayerLink ? "link" : "wfp", Kinds.WfpSublayer, s.Key.ToString(), managed ? "wfp" : null, managed,
                $"sublayer \"{s.Name}\" weight 0x{s.Weight:X4}, {count} filter(s){(s.Persistent ? "" : ", volatile")}",
                Compiler.Props(("name", s.Name), ("persistent", Canon.Bool(s.Persistent))),
                Note: count == 0 ? "empty" : null));
        }
    }

    private static readonly HashSet<string> QueryKinds = ["L2", "IP", "TP", "FWD"];

    private static void Firewall(FirewallState fw, string group, List<LiveObject> list)
    {
        foreach (var p in fw.Profiles)
            list.Add(new LiveObject("firewall", Kinds.FirewallProfile, p.Profile.ToLowerInvariant(), "defaults.firewall", false, $"profile {p.Profile}",
                Compiler.Props(("enabled", Canon.Bool(p.Enabled)), ("inbound", p.DefaultInbound.ToLowerInvariant()), ("outbound", p.DefaultOutbound.ToLowerInvariant()))));

        var foreignAllow = new List<string>();
        foreach (var r in fw.Rules)
        {
            bool managed = string.Equals(r.Group, group, StringComparison.Ordinal);
            if (!managed && !(r.Enabled && r.Action == "Allow")) continue;
            if (!managed) foreignAllow.Add(r.Name);
            var props = Compiler.Props(
                ("group", r.Group ?? ""),
                ("enabled", Canon.Bool(r.Enabled)),
                ("direction", r.Direction),
                ("action", r.Action),
                ("program", Canon.Path(r.Program)),
                ("service", r.Service?.ToLowerInvariant() ?? ""),
                ("protocol", r.Protocol),
                ("localPorts", Canon.Ports(r.LocalPorts)),
                ("remotePorts", Canon.Ports(r.RemotePorts)),
                ("remoteAddresses", Canon.Addresses(r.RemoteAddresses)),
                ("icmpTypes", Canon.Icmp(r.IcmpTypes)),
                ("interfaces", Canon.List(r.Interfaces)),
                ("profiles", r.Profiles));
            string? item = managed && r.Name.StartsWith(Ownership.RulePrefix, StringComparison.Ordinal) ? $"rules.{r.Name[Ownership.RulePrefix.Length..]}" : null;
            list.Add(new LiveObject("firewall", Kinds.FirewallRule, r.Name, item, managed,
                $"rule \"{r.Name}\" ({r.Direction} {r.Action} {r.Protocol} {props["remoteAddresses"]}:{props["remotePorts"]})",
                props, Signature: Canon.FirewallSignature(props)));
        }
        list.Add(new LiveObject("firewall", Kinds.FirewallForeignAllow, "host", "firewall", false, "enabled foreign allow rules",
            Compiler.Props(("enabledForeignAllowRules", foreignAllow.Count.ToString(CultureInfo.InvariantCulture))),
            Note: foreignAllow.Count == 0 ? null : string.Join(", ", foreignAllow.Take(10)) + (foreignAllow.Count > 10 ? $", … ({foreignAllow.Count})" : "")));
    }

    private static void HyperV(HyperVState hv, string creator, List<LiveObject> list)
    {
        foreach (var st in hv.Settings.Where(x => string.Equals(x.Name, creator, StringComparison.OrdinalIgnoreCase)))
            list.Add(new LiveObject("hyperv", Kinds.HyperVSetting, creator, "wsl.hyperv", false, $"Hyper-V VM setting {creator}",
                Compiler.Props(
                    ("enabled", Canon.BoolText(st.Enabled)),
                    ("defaultInboundAction", st.DefaultInboundAction),
                    ("defaultOutboundAction", st.DefaultOutboundAction),
                    ("loopbackEnabled", Canon.BoolText(st.LoopbackEnabled)),
                    ("allowHostPolicyMerge", Canon.BoolText(st.AllowHostPolicyMerge)))));

        var foreignAllow = new List<string>();
        foreach (var r in hv.Rules)
        {
            bool managed = r.Name.StartsWith(Ownership.RulePrefix, StringComparison.Ordinal);
            bool forCreator = string.Equals(r.VMCreatorId, creator, StringComparison.OrdinalIgnoreCase);
            if (!managed)
            {
                if (forCreator && Canon.BoolText(r.Enabled) == "true" && r.Action == "Allow") foreignAllow.Add(r.Name);
                continue;
            }
            list.Add(new LiveObject("hyperv", Kinds.HyperVRule, r.Name, $"rules.{r.Name[Ownership.RulePrefix.Length..]}", true, $"Hyper-V rule {r.Name}",
                Compiler.Props(
                    ("enabled", Canon.BoolText(r.Enabled)),
                    ("direction", r.Direction),
                    ("action", r.Action),
                    ("vmCreatorId", r.VMCreatorId.ToUpperInvariant()),
                    ("protocol", r.Protocol),
                    ("localPorts", Canon.Ports(string.Join(",", r.LocalPorts))),
                    ("remotePorts", Canon.Ports(string.Join(",", r.RemotePorts))),
                    ("remoteAddresses", Canon.Addresses(string.Join(",", r.RemoteAddresses))))));
        }
        list.Add(new LiveObject("hyperv", Kinds.HyperVForeignAllow, creator, "wsl.hyperv", false, "enabled foreign Hyper-V allow rules",
            Compiler.Props(("enabledForeignAllowRules", foreignAllow.Count.ToString(CultureInfo.InvariantCulture))),
            Note: foreignAllow.Count == 0 ? null : string.Join(", ", foreignAllow)));
    }

    /// <summary>Reads the registry values that desired objects name (read-only).</summary>
    public static IReadOnlyDictionary<string, (string Type, string Value)?> ReadRegistry(IEnumerable<RegistryValueSpec> specs)
    {
        var result = new Dictionary<string, (string, string)?>(StringComparer.Ordinal);
        foreach (var v in specs)
        {
            string id = $@"{v.Path}\{v.Name}".ToLowerInvariant();
            var hive = v.Path.StartsWith("HKLM:", StringComparison.OrdinalIgnoreCase) ? Microsoft.Win32.Registry.LocalMachine : Microsoft.Win32.Registry.CurrentUser;
            string sub = v.Path[(v.Path.IndexOf('\\') + 1)..];
            try
            {
                using var key = hive.OpenSubKey(sub, writable: false);
                object? raw = key?.GetValue(v.Name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                if (key is null || raw is null) { result[id] = null; continue; }
                var kind = key.GetValueKind(v.Name);
                result[id] = kind switch
                {
                    RegistryValueKind.DWord => ("dword", unchecked((uint)(int)raw).ToString(CultureInfo.InvariantCulture)),
                    RegistryValueKind.QWord => ("qword", unchecked((ulong)(long)raw).ToString(CultureInfo.InvariantCulture)),
                    RegistryValueKind.String => ("string", (string)raw),
                    RegistryValueKind.ExpandString => ("expandString", (string)raw),
                    _ => (kind.ToString(), raw.ToString() ?? ""),
                };
            }
            catch (Exception e) when (e is System.Security.SecurityException or UnauthorizedAccessException or IOException)
            {
                result[id] = null;
            }
        }
        return result;
    }
}
