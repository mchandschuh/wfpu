using System.Globalization;
using Wfpu.Config;
using Wfpu.Native;
using Wfpu.Readers;

namespace Wfpu.Compile;

/// <summary>Result of compiling a config: the objects apply would create, in safe order.</summary>
public sealed record CompiledState(
    IReadOnlyList<DesiredObject> Objects,
    IReadOnlyDictionary<string, InterfaceInfo> Interfaces,
    IReadOnlyList<ConfigDiagnostic> Diagnostics);

/// <summary>
/// Turns a validated <see cref="WfpuConfig"/> into the exact objects <c>apply</c> would create
/// (.docs/cli/02-config-format.md "What a rule compiles to", 04 "Deterministic keys"). Pure: the
/// only machine input is the adapter list, used to resolve interface selectors to adapters.
/// Interface conditions use the adapter LUID (derived from its GUID, stable across reboots), never
/// the ifIndex; component names are content-based (the address, not its position in a list), so
/// keys and plans are the same on every run and after every reboot.
/// </summary>
public static class Compiler
{
    public const byte PermitWeight = 15;
    public const byte BlockWeight = 0;

    private static readonly Lazy<Dictionary<string, Guid>> LayerKeys = new(() =>
        WfpNames.Layers.ToDictionary(kv => kv.Value["FWPM_LAYER_".Length..], kv => kv.Key, StringComparer.Ordinal));

    private static readonly Lazy<Dictionary<string, Guid>> FieldKeys = new(() =>
        WfpNames.Conditions.ToDictionary(kv => kv.Value["FWPM_CONDITION_".Length..], kv => kv.Key, StringComparer.Ordinal));

    internal static Guid Layer(string name) => LayerKeys.Value[name];

    private static WfpConditionSpec Cond(string field, WfpValue v, string match = "==") => new(FieldKeys.Value[field], field, match, v);

    public static CompiledState Compile(WfpuConfig c, IReadOnlyList<InterfaceInfo> adapters)
    {
        var ctx = new Ctx(c, adapters);
        ctx.ResolveInterfaces();
        ctx.Link();
        ctx.Defaults();
        ctx.BootTime();
        foreach (var r in c.Rules) ctx.Rule(r);
        ctx.WfpInfrastructure();
        ctx.Firewall();
        ctx.HyperV();
        ctx.Wlan();
        ctx.Hosts();
        ctx.Host();
        ctx.AuditAndCapture();
        return new CompiledState(ctx.Ordered(), ctx.Resolved, ctx.Bag.Items);
    }

    /// <summary>A WFP interface target: a resolved adapter, or null for "*" (no interface condition).</summary>
    private sealed record Target(string Name, InterfaceInfo? Adapter, string KeySuffix);

    private sealed class Ctx(WfpuConfig c, IReadOnlyList<InterfaceInfo> adapters)
    {
        public readonly DiagnosticBag Bag = new();
        public readonly Dictionary<string, InterfaceInfo> Resolved = new(StringComparer.Ordinal);
        private readonly List<DesiredObject> _objects = [];
        private readonly string _persistence = c.Persistence?.Mode == PersistenceMode.Dynamic ? "volatile" : "persistent";
        private readonly bool _bootBlocks = c.Persistence?.Mode != PersistenceMode.Dynamic && (c.Persistence?.BootTimeBlock ?? true);
        private readonly HashSet<Guid> _sublayersUsed = [];

        public void ResolveInterfaces()
        {
            foreach (var (name, sel) in c.Interfaces)
                if (InterfaceResolver.Resolve(sel, adapters) is { } info) Resolved[name] = info;
        }

        private IReadOnlyList<Target> Targets(string iface, string path)
        {
            if (iface == "*") return [new Target("*", null, "")];
            if (iface == "*physical")
                return adapters.Where(a => a.Physical && a.Luid is not null)
                    .Select(a => new Target(a.Alias, a, "@" + Canon.IfGuid(a.Guid))).ToList();
            if (Resolved.TryGetValue(iface, out var info))
            {
                if (info.Luid is not null) return [new Target(iface, info, "")];
                Bag.Warning("interface", path, $"interface '{iface}' ({info.Alias}) has no LUID; its WFP objects are not compiled");
                return [];
            }
            Bag.Warning("interface", path, $"interface '{iface}' is not resolved on this machine; its WFP objects are not compiled");
            return [];
        }

        // ------------------------------------------------------------------ WFP

        private void Filter(string scope, string section, string itemKey, string item, string component, string layer,
            Guid sublayer, byte weight, string action, IEnumerable<WfpConditionSpec> conds, string persistence)
        {
            _sublayersUsed.Add(sublayer);
            Guid key = Uuid5.FilterKey(scope, section, itemKey, component);
            var spec = new WfpFilterSpec(key, $"wfpu {item} {component}", $"wfpu-managed; item={item}; component={component}",
                Layer(layer), layer, sublayer, weight, action, persistence, conds.ToList());
            var props = new SortedDictionary<string, string>(StringComparer.Ordinal)
            {
                ["layer"] = layer,
                ["sublayer"] = Ownership.SublayerName(sublayer)!,
                ["weight"] = weight.ToString(CultureInfo.InvariantCulture),
                ["action"] = action,
                ["persistence"] = persistence,
                ["conditions"] = spec.ConditionText,
            };
            _objects.Add(new DesiredObject(scope, Kinds.WfpFilter, key.ToString(), item, component,
                Label(layer, action, component, spec), props,
                Signature: $"{layer}|{action}|{weight}|{spec.ConditionText}",
                Verifiable: persistence != "boottime") { Spec = spec });
        }

        private string Label(string layer, string action, string component, WfpFilterSpec spec)
        {
            var conds = spec.Conditions.Where(x => x.Value is not WfpLuid).Select(x => x.Display).ToList();
            string ifc = spec.Conditions.Select(x => x.Value).OfType<WfpLuid>().FirstOrDefault() is { } l
                ? $" on {adapters.FirstOrDefault(a => Canon.IfGuid(a.Guid) == Canon.IfGuid(l.AdapterGuid))?.Alias ?? l.AdapterGuid}" : "";
            return $"{Short(layer)} {action} [{component}]{ifc}{(conds.Count > 0 ? " " + string.Join(" & ", conds) : "")}";
        }

        private static string Short(string layer) => layer switch
        {
            "INBOUND_MAC_FRAME_ETHERNET" => "l2-in",
            "OUTBOUND_MAC_FRAME_ETHERNET" => "l2-out",
            "INBOUND_IPPACKET_V4" => "ip-in",
            "OUTBOUND_IPPACKET_V4" => "ip-out",
            "INBOUND_IPPACKET_V6" => "ip6-in",
            "OUTBOUND_IPPACKET_V6" => "ip6-out",
            "INBOUND_TRANSPORT_V4" => "tp-in",
            "OUTBOUND_TRANSPORT_V4" => "tp-out",
            _ => layer,
        };

        // FWPM_CONDITION_INTERFACE == FWPM_CONDITION_IP_LOCAL_INTERFACE (fwpmu.h): the NET_LUID, valid at L2, IP-packet and transport layers.
        private static WfpConditionSpec IfCond(InterfaceInfo a) => Cond("IP_LOCAL_INTERFACE", new WfpLuid(a.Luid!.Value, Canon.IfGuid(a.Guid)));

        private static IEnumerable<WfpConditionSpec> IfConds(Target t) => t.Adapter is null ? [] : [IfCond(t.Adapter)];

        public void Link()
        {
            // L2 peer allowlists from remoteMac on allow rules (02, "MAC pinning").
            var peers = new Dictionary<string, List<MacAddress>>(StringComparer.Ordinal);
            foreach (var r in c.Rules.Where(r => r.IsAllow && r.RemoteMac.Count > 0 && ConfigValidator.Enforce(r, c).Contains("link")))
            {
                if (!peers.TryGetValue(r.Interface, out var list)) peers[r.Interface] = list = [];
                list.AddRange(ConfigValidator.ExpandMacs(r, c).Where(m => !list.Contains(m)));
            }

            foreach (var (ifName, policy) in c.Link)
            {
                if (policy.Default != "block") continue;
                string item = $"link.{ifName}";
                foreach (var t in Targets(ifName, $"$.link.{ifName}"))
                {
                    peers.TryGetValue(ifName, out var allow);
                    foreach (var (dir, layer) in new[] { ("in", "INBOUND_MAC_FRAME_ETHERNET"), ("out", "OUTBOUND_MAC_FRAME_ETHERNET") })
                    {
                        Filter("link", "link", ifName, item, $"{dir}-block{t.KeySuffix}", layer, Ownership.SublayerLink, BlockWeight, "BLOCK",
                            IfConds(t), _persistence);
                        foreach (var et in policy.AllowEtherTypes)
                        {
                            var conds = IfConds(t).Append(Cond("ETHER_TYPE", new WfpUInt16(et))).ToList();
                            if (allow is { Count: > 0 } && policy.MacPinEtherTypes.Contains(et))
                            {
                                // Same-field conditions are OR'ed by WFP: one filter matches any listed peer.
                                var macs = dir == "out" ? allow.Append(MacAddress.Broadcast).Distinct() : allow;
                                conds.AddRange(macs.Select(m => Cond("MAC_REMOTE_ADDRESS", new WfpMac(m.Canonical))));
                            }
                            Filter("link", "link", ifName, item, $"{dir}-permit-0x{et:X4}{t.KeySuffix}", layer, Ownership.SublayerLink,
                                PermitWeight, "PERMIT", conds, _persistence);
                        }
                    }
                }
            }
        }

        public void Defaults()
        {
            if (c.DefaultsWfp is not { } d) return;
            foreach (var ifName in d.Interfaces)
            {
                foreach (var t in Targets(ifName, "$.defaults.wfp"))
                {
                    foreach (var (dir, setting) in new[] { ("in", d.Inbound), ("out", d.Outbound) })
                    {
                        if (setting != "block") continue;
                        string inOut = dir == "in" ? "INBOUND" : "OUTBOUND";
                        if (d.Layers.Contains("ip"))
                        {
                            Filter("wfp", "defaults.wfp", t.Name, "defaults.wfp", $"ip-{dir}-block{Sfx(t)}", $"{inOut}_IPPACKET_V4",
                                Ownership.SublayerGuard, BlockWeight, "BLOCK", IfConds(t), _persistence);
                        }
                        if (d.Layers.Contains("transport"))
                            Filter("wfp", "defaults.wfp", t.Name, "defaults.wfp", $"tp-{dir}-block{Sfx(t)}", $"{inOut}_TRANSPORT_V4",
                                Ownership.SublayerGuard, BlockWeight, "BLOCK", IfConds(t), _persistence);
                    }
                }
            }
        }

        /// <summary>
        /// Boot-time policy (.docs/research/boot-time-filtering.md): BFE enforces boot-time filters from
        /// TCP/IP driver start until BFE itself starts, then replaces them with persistent policy. During
        /// that window no adapter LUID is meaningful yet, so the blocks are global (IPv4 and IPv6, both
        /// directions) with loopback exempt. Emitted when any defaults.wfp direction blocks.
        /// </summary>
        public void BootTime()
        {
            if (!_bootBlocks || c.DefaultsWfp is not { } d || (d.Inbound != "block" && d.Outbound != "block")) return;
            foreach (var v in new[] { "V4", "V6" })
                foreach (var (dir, setting) in new[] { ("in", d.Inbound), ("out", d.Outbound) })
                {
                    if (setting != "block") continue;
                    string inOut = dir == "in" ? "INBOUND" : "OUTBOUND";
                    string ip = v == "V4" ? "ip" : "ip6";
                    Filter("wfp", "boot", "global", "persistence.bootTimeBlock", $"{ip}-{dir}-boot-block", $"{inOut}_IPPACKET_{v}",
                        Ownership.SublayerGuard, BlockWeight, "BLOCK", [Cond("FLAGS", new WfpUInt32(LoopbackFlag), "has-none")], "boottime");
                }
        }

        /// <summary>FWP_CONDITION_FLAG_IS_LOOPBACK (fwpmu.h).</summary>
        private const uint LoopbackFlag = 0x1;

        /// <summary>Component suffix that keeps defaults.wfp keys unique per interface.</summary>
        private static string Sfx(Target t) => t.Name == "*" ? "" : "@" + t.Name + t.KeySuffix;

        private static WfpValue Addr(AddressSpec a) => a.Kind switch
        {
            AddressKind.Single => new WfpUInt32(a.Start),
            AddressKind.Cidr => new WfpV4AddrMask(a.Start, a.Mask),
            _ => new WfpRange(new WfpUInt32(a.Start), new WfpUInt32(a.End)),
        };

        private static WfpConditionSpec AddrCond(AddressSpec a) =>
            Cond("IP_REMOTE_ADDRESS", Addr(a), a.Kind == AddressKind.Range ? "in" : "==");

        private static IEnumerable<WfpConditionSpec> PortConds(string field, IReadOnlyList<PortRange> ports) =>
            ports.Select(p => p.IsSingle
                ? Cond(field, new WfpUInt16(p.Low))
                : Cond(field, new WfpRange(new WfpUInt16(p.Low), new WfpUInt16(p.High)), "in"));

        public void Rule(RuleSpec r)
        {
            var enforce = ConfigValidator.Enforce(r, c);
            if (!enforce.Contains("wfp")) return;
            if (!r.IsAllow && r.Program is not null) return; // a WFP block would hit every program (02).

            string item = $"rules.{r.Id}";
            List<AddressSpec?> addrs = r.RemoteIsAny ? [null] : ConfigValidator.ExpandRemote(r, c).Select(x => (AddressSpec?)x).ToList();
            var dirs = new List<string> { r.Outbound ? "out" : "in" };
            if (r.EffectiveReturnTraffic) dirs.Add(r.Outbound ? "in" : "out");

            foreach (var t in Targets(r.Interface, $"$.rules[{r.Id}].interface"))
            {
                for (int i = 0; i < addrs.Count; i++)
                {
                    var a = addrs[i];
                    // Content-based: the address itself, so reordering or extending the list keeps keys stable.
                    string n = a is null ? "" : $"/{a}";
                    var baseConds = IfConds(t).ToList();
                    if (a is not null) baseConds.Add(AddrCond(a));

                    var tp = new List<WfpConditionSpec>(baseConds);
                    if (r.Protocol.Number is { } proto) tp.Add(Cond("IP_PROTOCOL", new WfpUInt8(proto)));
                    tp.AddRange(PortConds("IP_REMOTE_PORT", r.RemotePort));
                    tp.AddRange(PortConds("IP_LOCAL_PORT", r.LocalPort));
                    if (r.Icmp is { } icmp)
                    {
                        // FWPM_CONDITION_ICMP_TYPE/CODE are aliases of IP_LOCAL_PORT/IP_REMOTE_PORT (fwpmu.h).
                        tp.Add(Cond("IP_LOCAL_PORT", new WfpUInt16(icmp.Type)));
                        if (icmp.Code is { } code) tp.Add(Cond("IP_REMOTE_PORT", new WfpUInt16(code)));
                    }
                    bool narrowed = tp.Count > baseConds.Count;

                    foreach (var dir in dirs)
                    {
                        string inOut = dir == "in" ? "INBOUND" : "OUTBOUND";
                        if (r.IsAllow)
                        {
                            Filter("wfp", "rules", r.Id, item, $"ip-{dir}{n}{t.KeySuffix}", $"{inOut}_IPPACKET_V4", Ownership.SublayerGuard,
                                PermitWeight, "PERMIT", baseConds, _persistence);
                            Filter("wfp", "rules", r.Id, item, $"tp-{dir}{n}{t.KeySuffix}", $"{inOut}_TRANSPORT_V4", Ownership.SublayerGuard,
                                PermitWeight, "PERMIT", tp, _persistence);
                        }
                        else if (!narrowed)
                        {
                            // A deny of everything to an address is enforced at the IP layer.
                            Filter("wfp", "rules", r.Id, item, $"ip-{dir}-deny{n}{t.KeySuffix}", $"{inOut}_IPPACKET_V4", Ownership.SublayerDeny,
                                PermitWeight, "BLOCK", baseConds, _persistence);
                        }
                        else
                        {
                            // Protocol/port-specific denies need the transport layer.
                            Filter("wfp", "rules", r.Id, item, $"tp-{dir}-deny{n}{t.KeySuffix}", $"{inOut}_TRANSPORT_V4", Ownership.SublayerDeny,
                                PermitWeight, "BLOCK", tp, _persistence);
                        }
                    }
                }
            }
        }

        public void WfpInfrastructure()
        {
            if (_sublayersUsed.Count == 0) return;
            bool persistent = _persistence == "persistent";
            _objects.Insert(0, new DesiredObject("wfp", Kinds.WfpProvider, Ownership.ProviderKey.ToString(), "wfp", "provider", "provider wfpu",
                Props(("name", "wfpu"), ("persistent", Canon.Bool(persistent)))));
            int at = 1;
            foreach (var key in new[] { Ownership.SublayerLink, Ownership.SublayerGuard, Ownership.SublayerDeny }.Where(_sublayersUsed.Contains))
            {
                string name = Ownership.SublayerName(key)!;
                ushort w = Ownership.RequestedSublayerWeight(key);
                _objects.Insert(at++, new DesiredObject(key == Ownership.SublayerLink ? "link" : "wfp", Kinds.WfpSublayer, key.ToString(), "wfp",
                    name, $"sublayer {name} (requested weight 0x{w:X4})", Props(("name", name), ("persistent", Canon.Bool(persistent))))
                { Spec = new WfpSublayerSpec(key, name, w, persistent) });
            }
        }

        // ------------------------------------------------------------------ firewall

        public void Firewall()
        {
            if (c.DefaultsFirewall is { } d)
            {
                foreach (var p in d.Profiles)
                    _objects.Add(new DesiredObject("firewall", Kinds.FirewallProfile, p, "defaults.firewall", p, $"profile {p}",
                        Props(("enabled", Canon.Bool(d.Enabled)), ("inbound", d.Inbound), ("outbound", d.Outbound))));
            }
            if (c.Firewall?.BuiltinAllowRules == "disabled")
                _objects.Add(new DesiredObject("firewall", Kinds.FirewallForeignAllow, "host", "firewall", "builtinAllowRules",
                    "foreign allow rules disabled", Props(("enabledForeignAllowRules", "0"))));

            foreach (var r in c.Rules)
            {
                if (!ConfigValidator.Enforce(r, c).Contains("firewall")) continue;
                var prog = ConfigValidator.ProgramOf(r, c);
                if (prog?.IsVm == true) continue;
                string name = Ownership.RulePrefix + r.Id;
                string ifaces = r.Interface switch
                {
                    "*" => "*",
                    "*physical" => Canon.List(adapters.Where(a => a.Physical).Select(a => a.Alias)),
                    _ => Resolved.TryGetValue(r.Interface, out var info) ? info.Alias : c.Interfaces.GetValueOrDefault(r.Interface)?.Alias ?? r.Interface,
                };
                var props = Props(
                    ("group", c.RuleGroup),
                    ("enabled", "true"),
                    ("direction", r.Outbound ? "out" : "in"),
                    ("action", r.IsAllow ? "Allow" : "Block"),
                    ("program", Canon.Path(prog?.Path)),
                    ("service", prog?.Service?.ToLowerInvariant() ?? ""),
                    ("protocol", FirewallReader.ProtocolName(r.Protocol.Number ?? 256)),
                    ("localPorts", Canon.Ports(string.Join(",", r.LocalPort))),
                    ("remotePorts", Canon.Ports(string.Join(",", r.RemotePort))),
                    ("remoteAddresses", r.RemoteIsAny ? "*" : Canon.Addresses(string.Join(",", ConfigValidator.ExpandRemote(r, c)))),
                    ("icmpTypes", Canon.Icmp(r.Icmp is { } ic ? $"{ic.Type}:{(ic.Code is { } code ? code.ToString(CultureInfo.InvariantCulture) : "*")}" : null)),
                    ("interfaces", ifaces),
                    ("profiles", "All"));
                var spec = new FirewallRule(name, c.RuleGroup, true, props["direction"], props["action"],
                    prog?.Path is { } path ? ConfigText.ExpandEnv(path) : null, prog?.Service, props["protocol"],
                    props["localPorts"], props["remotePorts"], "*", props["remoteAddresses"],
                    props["icmpTypes"].Length == 0 ? null : props["icmpTypes"], "All", "All",
                    ifaces is "*" or "" ? [] : ifaces.Split(','), Managed: true);
                _objects.Add(new DesiredObject("firewall", Kinds.FirewallRule, name, $"rules.{r.Id}", "rule", $"rule {name}", props,
                    Signature: Canon.FirewallSignature(props)) { Spec = spec });
            }
        }

        // ------------------------------------------------------------------ Hyper-V / WSL

        public void HyperV()
        {
            string creator = c.EffectiveWslCreatorId;
            if (c.WslHyperV is { } h)
            {
                var props = new List<(string, string)>
                {
                    ("enabled", Canon.Bool(h.Enabled)),
                    ("defaultInboundAction", Cap(h.Inbound)),
                    ("defaultOutboundAction", Cap(h.Outbound)),
                };
                if (h.LoopbackEnabled is { } lb) props.Add(("loopbackEnabled", Canon.Bool(lb)));
                if (h.AllowHostPolicyMerge is { } m) props.Add(("allowHostPolicyMerge", Canon.Bool(m)));
                _objects.Add(new DesiredObject("hyperv", Kinds.HyperVSetting, creator, "wsl.hyperv", "vm-setting", $"Hyper-V VM setting {creator}", Props([.. props])));
                if (h.BuiltinAllowRules == "disabled")
                    _objects.Add(new DesiredObject("hyperv", Kinds.HyperVForeignAllow, creator, "wsl.hyperv", "builtinAllowRules",
                        "foreign Hyper-V allow rules disabled", Props(("enabledForeignAllowRules", "0"))));
            }

            foreach (var r in c.Rules)
            {
                var prog = ConfigValidator.ProgramOf(r, c);
                if (prog?.IsVm != true || !ConfigValidator.Enforce(r, c).Contains("hyperv")) continue;
                string name = Ownership.RulePrefix + r.Id;
                var props = Props(
                    ("enabled", "true"),
                    ("direction", r.Outbound ? "Outbound" : "Inbound"),
                    ("action", r.IsAllow ? "Allow" : "Block"),
                    ("vmCreatorId", ConfigText.BracedGuid(prog.VmCreatorId!)),
                    ("protocol", r.Protocol.Name switch { "any" => "Any", "icmp" => "ICMPv4", "tcp" => "TCP", "udp" => "UDP", var n => n }),
                    ("localPorts", Canon.Ports(string.Join(",", r.LocalPort))),
                    ("remotePorts", Canon.Ports(string.Join(",", r.RemotePort))),
                    ("remoteAddresses", r.RemoteIsAny ? "*" : Canon.Addresses(string.Join(",", ConfigValidator.ExpandRemote(r, c)))));
                static string[] Split(string v) => v == "*" ? [] : v.Split(',');
                var spec = new HyperVRule(name, name, props["direction"], props["action"], "True", props["vmCreatorId"], props["protocol"],
                    Split(props["localPorts"]), Split(props["remotePorts"]), [], Split(props["remoteAddresses"]));
                _objects.Add(new DesiredObject("hyperv", Kinds.HyperVRule, name, $"rules.{r.Id}", "hyperv-rule", $"Hyper-V rule {name}", props) { Spec = spec });
            }

            if (c.WslConfig is { } w)
            {
                void Key(string k, string? v)
                {
                    if (v is null) return;
                    _objects.Add(new DesiredObject("wsl", Kinds.WslConfigKey, $"wsl2.{k}", "wsl.wslconfig", k, $"{w.Path} [wsl2] {k}",
                        Props(("value", v), ("path", Canon.Path(w.Path)))));
                }
                Key("networkingMode", w.NetworkingMode);
                Key("firewall", w.Firewall is { } f ? Canon.Bool(f) : null);
                Key("dnsTunneling", w.DnsTunneling is { } d ? Canon.Bool(d) : null);
                Key("autoProxy", w.AutoProxy is { } a ? Canon.Bool(a) : null);
            }
        }

        private static string Cap(string s) => char.ToUpperInvariant(s[0]) + s[1..];

        // ------------------------------------------------------------------ other scopes

        public void Wlan()
        {
            foreach (var s in c.WlanAllow)
                _objects.Add(new DesiredObject("wlan", Kinds.WlanFilter, $"allow/{s}", $"wlan.allow.{s}", "filter", $"allow SSID \"{s}\"", Props(("list", "permit"))));
            foreach (var s in c.WlanBlock)
                _objects.Add(new DesiredObject("wlan", Kinds.WlanFilter, $"block/{s}", $"wlan.block.{s}", "filter", $"block SSID \"{s}\"", Props(("list", "deny"))));
            if (c.WlanDenyAllOthers == true)
                _objects.Add(new DesiredObject("wlan", Kinds.WlanFilter, "denyall", "wlan.denyAllOthers", "filter", "deny all other infrastructure networks", Props(("list", "deny"))));
        }

        public void Hosts()
        {
            foreach (var (name, addr) in c.Hosts)
                _objects.Add(new DesiredObject("hosts", Kinds.HostsPin, name.ToLowerInvariant(), $"hosts.{name.ToLowerInvariant()}", "pin",
                    $"{addr} {name} {Ownership.HostsTag}", Props(("address", addr)), Signature: $"{name.ToLowerInvariant()}|{addr}"));
        }

        public void Host()
        {
            foreach (var (k, enable) in c.Bindings)
            {
                string alias = Resolved.TryGetValue(k.Interface, out var info) ? info.Alias : k.Interface;
                _objects.Add(new DesiredObject("host", Kinds.Binding, $"{alias}/{k.Component}", $"host.bindings.{k}", k.Component,
                    $"{alias}: {k.Component} {(enable ? "enabled" : "disabled")}", Props(("enabled", Canon.Bool(enable)))));
            }
            foreach (var (id, v) in c.Registry)
                _objects.Add(new DesiredObject("host", Kinds.Registry, $@"{v.Path}\{v.Name}".ToLowerInvariant(), $"host.registry.{id}", id,
                    $@"{v.Path}\{v.Name} = {v.Value}", Props(("type", v.Type), ("value", v.Value))));
        }

        public void AuditAndCapture()
        {
            if (c.Audit is { } a)
            {
                foreach (var (name, setting) in a.Subcategories)
                    _objects.Add(new DesiredObject("audit", Kinds.AuditSubcategory, name, "audit", name, $"audit \"{name}\"", Props(("setting", setting))));
                if (a.SecurityLogMaxSizeMB is { } mb)
                    _objects.Add(new DesiredObject("audit", Kinds.EventLogSize, "Security", "audit", "securityLogMaxSizeMB", "Security log size",
                        Props(("maxSizeMB", mb.ToString(CultureInfo.InvariantCulture)))));
            }
            if (c.Capture is { } cap)
            {
                string dir = cap.Directory ?? @"%ProgramData%\wfpu\capture";
                string file = cap.Rotate > 1 ? $@"{dir}\boot-<timestamp>.etl" : $@"{dir}\boot.etl";
                string cmd = $"pktmon.exe start --capture --comp {cap.Components} --pkt-size {cap.PacketSize} --file-size {cap.FileSizeMB} --file-name {file} --log-mode circular";
                _objects.Add(new DesiredObject("capture", Kinds.Task, @"\wfpu-capture", "capture", "bootTask", $@"scheduled task \wfpu-capture: {cmd}",
                    Props(("enabled", Canon.Bool(cap.Enabled))), Signature: cmd.ToLowerInvariant()));
            }
        }

        // ------------------------------------------------------------------ ordering

        private static readonly string[] KindOrder =
        [
            Kinds.WfpProvider, Kinds.WfpSublayer, Kinds.WfpFilter, Kinds.FirewallProfile, Kinds.FirewallForeignAllow, Kinds.FirewallRule,
            Kinds.HyperVSetting, Kinds.HyperVForeignAllow, Kinds.HyperVRule, Kinds.WslConfigKey, Kinds.WlanFilter, Kinds.HostsPin,
            Kinds.Binding, Kinds.Registry, Kinds.AuditSubcategory, Kinds.EventLogSize, Kinds.Task,
        ];

        /// <summary>Stable order: by kind, then compile order (config order) within a kind.</summary>
        public IReadOnlyList<DesiredObject> Ordered() =>
            _objects.Select((o, i) => (o, i)).OrderBy(x => Array.IndexOf(KindOrder, x.o.Kind)).ThenBy(x => x.i).Select(x => x.o).ToList();
    }

    internal static SortedDictionary<string, string> Props(params (string Key, string Value)[] items)
    {
        var d = new SortedDictionary<string, string>(StringComparer.Ordinal);
        foreach (var (k, v) in items) d[k] = v;
        return d;
    }
}
