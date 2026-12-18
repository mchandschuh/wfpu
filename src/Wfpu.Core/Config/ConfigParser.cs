using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Wfpu.Config;

/// <summary>Result of parsing a config file. Exactly one of Config/Remove is set when there are no errors.</summary>
public sealed record ParsedConfig(WfpuConfig? Config, RemoveSpec? Remove, IReadOnlyList<ConfigDiagnostic> Diagnostics)
{
    public bool Ok => Diagnostics.All(d => d.Severity != DiagnosticSeverity.Error);
}

/// <summary>
/// Structural validation and binding for wfpu config JSON. Hand-written against System.Text.Json
/// (no schema package is available offline); it enforces what .docs/cli/schema/wfpu.schema.json
/// states, with precise paths. <c>removeProfile</c> selects the relaxed remove profile
/// (02, "Item identity"): null map values, key-only list items, null singletons.
/// </summary>
public static partial class ConfigParser
{
    [GeneratedRegex("^[a-z0-9][a-z0-9-]{0,62}$")] private static partial Regex NameRx();
    [GeneratedRegex(@"^\{?[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}?$")] private static partial Regex GuidRx();
    [GeneratedRegex(@"\.exe$", RegexOptions.IgnoreCase)] private static partial Regex ExeRx();
    [GeneratedRegex(@"^[A-Za-z0-9_.-]+$")] private static partial Regex ServiceRx();
    [GeneratedRegex(@"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")] private static partial Regex HostnameRx();
    [GeneratedRegex("^[a-z0-9_]+$")] private static partial Regex ComponentRx();
    [GeneratedRegex(@"^HK(LM|CU):\\")] private static partial Regex RegPathRx();
    [GeneratedRegex(@"^\d{1,5}-\d{1,5}$")] private static partial Regex PortRangeRx();

    private static readonly string[] TopKeys =
    [
        "$schema", "schemaVersion", "name", "description", "persistence", "interfaces", "addressSets", "macSets",
        "programs", "link", "defaults", "rules", "firewall", "wsl", "wlan", "hosts", "host", "audit", "capture", "apply",
    ];

    private static readonly string[] RuleKeys =
    [
        "id", "description", "action", "direction", "interface", "program", "protocol", "remote", "remotePort",
        "localPort", "remoteMac", "icmp", "enforce", "returnTraffic", "allowBroad",
    ];

    private static readonly JsonDocumentOptions DocOptions = new() { AllowTrailingCommas = false, CommentHandling = JsonCommentHandling.Skip, MaxDepth = 32 };

    public static ParsedConfig Load(string path, bool removeProfile)
    {
        string text;
        try { text = File.ReadAllText(path); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return new ParsedConfig(null, null, [new(DiagnosticSeverity.Error, "file", path, e.Message)]);
        }
        return Parse(text, removeProfile);
    }

    public static ParsedConfig Parse(string json, bool removeProfile)
    {
        var bag = new DiagnosticBag();
        JsonDocument doc;
        try { doc = JsonDocument.Parse(json, DocOptions); }
        catch (JsonException e)
        {
            bag.Error("schema", $"$ (line {e.LineNumber + 1})", $"not valid JSON: {e.Message}");
            return new ParsedConfig(null, null, bag.Items);
        }
        using (doc)
        {
            var w = new Walker(bag);
            if (removeProfile)
            {
                var r = w.Remove(doc.RootElement);
                return new ParsedConfig(null, bag.HasErrors ? null : r, bag.Items);
            }
            var c = w.Full(doc.RootElement);
            return new ParsedConfig(bag.HasErrors ? null : c, null, bag.Items);
        }
    }

    private sealed class Walker(DiagnosticBag bag)
    {
        // ---------------------------------------------------------------- primitives

        private void Err(string path, string msg) => bag.Error("schema", path, msg);

        private bool IsObject(JsonElement e, string path)
        {
            if (e.ValueKind == JsonValueKind.Object)
            {
                var seen = new HashSet<string>(StringComparer.Ordinal);
                foreach (var p in e.EnumerateObject())
                    if (!seen.Add(p.Name)) bag.Error("duplicate", $"{path}.{p.Name}", "duplicate key");
                return true;
            }
            Err(path, $"expected an object, got {Kind(e)}");
            return false;
        }

        private bool IsArray(JsonElement e, string path, int minItems = 0)
        {
            if (e.ValueKind != JsonValueKind.Array) { Err(path, $"expected an array, got {Kind(e)}"); return false; }
            if (e.GetArrayLength() < minItems) { Err(path, $"needs at least {minItems} item(s)"); return false; }
            return true;
        }

        private static string Kind(JsonElement e) => e.ValueKind switch
        {
            JsonValueKind.Object => "an object",
            JsonValueKind.Array => "an array",
            JsonValueKind.String => "a string",
            JsonValueKind.Number => "a number",
            JsonValueKind.True or JsonValueKind.False => "a boolean",
            JsonValueKind.Null => "null",
            _ => e.ValueKind.ToString(),
        };

        private void OnlyKeys(JsonElement obj, string path, IReadOnlyCollection<string> allowed)
        {
            foreach (var p in obj.EnumerateObject())
                if (!allowed.Contains(p.Name)) Err($"{path}.{p.Name}", $"unknown property (allowed: {string.Join(", ", allowed)})");
        }

        private static bool Has(JsonElement obj, string key, out JsonElement v) => obj.TryGetProperty(key, out v);

        private string? Str(JsonElement e, string path, Regex? pattern = null, int min = 0, int max = int.MaxValue, string? what = null)
        {
            if (e.ValueKind != JsonValueKind.String) { Err(path, $"expected a string, got {Kind(e)}"); return null; }
            string s = e.GetString()!;
            if (s.Length < min) { Err(path, min == 1 ? "must not be empty" : $"must be at least {min} characters"); return null; }
            if (s.Length > max) { Err(path, $"must be at most {max} characters"); return null; }
            if (pattern is not null && !pattern.IsMatch(s)) { Err(path, $"'{s}' is not a valid {what ?? "value"}"); return null; }
            return s;
        }

        private string? Enum(JsonElement e, string path, params string[] values)
        {
            if (e.ValueKind == JsonValueKind.String && values.Contains(e.GetString(), StringComparer.Ordinal)) return e.GetString();
            Err(path, $"must be one of: {string.Join(", ", values)}");
            return null;
        }

        private bool? Bool(JsonElement e, string path)
        {
            if (e.ValueKind is JsonValueKind.True or JsonValueKind.False) return e.GetBoolean();
            Err(path, $"expected a boolean, got {Kind(e)}");
            return null;
        }

        private int? Int(JsonElement e, string path, int min, int max)
        {
            if (e.ValueKind != JsonValueKind.Number || !e.TryGetInt32(out int v)) { Err(path, $"expected an integer, got {Kind(e)}"); return null; }
            if (v < min || v > max) { Err(path, $"must be between {min} and {max}"); return null; }
            return v;
        }

        private string? Name(string key, string path)
        {
            if (NameRx().IsMatch(key)) return key;
            Err(path, $"'{key}' is not a valid name (lower-case letters, digits and '-', up to 63 characters)");
            return null;
        }

        private string? GuidText(JsonElement e, string path) => Str(e, path, GuidRx(), what: "GUID");

        /// <summary>Unique list of strings, each validated by <paramref name="item"/>.</summary>
        private List<T> UniqueList<T>(JsonElement e, string path, int minItems, Func<JsonElement, string, T?> item, Func<T, string>? key = null) where T : class
        {
            var list = new List<T>();
            if (!IsArray(e, path, minItems)) return list;
            var seen = new HashSet<string>(StringComparer.Ordinal);
            int i = 0;
            foreach (var x in e.EnumerateArray())
            {
                string p = $"{path}[{i++}]";
                var v = item(x, p);
                if (v is null) continue;
                if (!seen.Add(key?.Invoke(v) ?? v.ToString()!)) { Err(p, "duplicate item"); continue; }
                list.Add(v);
            }
            return list;
        }

        private string? Address(JsonElement e, string path)
        {
            var s = Str(e, path);
            if (s is null) return null;
            if (AddressSpec.TryParse(s, out var err) is null) { bag.Error("address", path, err!); return null; }
            return s;
        }

        private string? Mac(JsonElement e, string path)
        {
            var s = Str(e, path);
            if (s is null) return null;
            if (MacAddress.TryParse(s) is null) { Err(path, $"'{s}' is not a MAC address (aa-bb-cc-dd-ee-ff)"); return null; }
            return s;
        }

        private string? Ref(string s, string path)
        {
            if (s.Length > 1 && s[0] == '@' && NameRx().IsMatch(s[1..])) return s;
            Err(path, $"'{s}' is not a valid @reference");
            return null;
        }

        // ---------------------------------------------------------------- full profile

        public WfpuConfig Full(JsonElement root)
        {
            var c = new WfpuConfig();
            if (!IsObject(root, "$")) return c;
            OnlyKeys(root, "$", TopKeys);

            if (!Has(root, "schemaVersion", out var sv)) Err("$", "missing required property 'schemaVersion'");
            else if (sv.ValueKind != JsonValueKind.Number || !sv.TryGetInt32(out int ver) || ver != 1)
                Err("$.schemaVersion", "unsupported schemaVersion (this build reads version 1)");

            if (Has(root, "$schema", out var sc)) Str(sc, "$.$schema");
            if (Has(root, "name", out var n)) c = c with { Name = Str(n, "$.name", min: 1, max: 100) };
            if (Has(root, "description", out var d)) c = c with { Description = Str(d, "$.description") };
            if (Has(root, "persistence", out var pe)) c = c with { Persistence = Persistence(pe, "$.persistence") };
            if (Has(root, "interfaces", out var ifs)) c = c with { Interfaces = Map(ifs, "$.interfaces", Interface) };
            if (Has(root, "addressSets", out var a)) c = c with { AddressSets = Map(a, "$.addressSets", (e, p) => (IReadOnlyList<string>)UniqueList(e, p, 1, Address, x => AddressSpec.Parse(x).ToString())) };
            if (Has(root, "macSets", out var m)) c = c with { MacSets = Map(m, "$.macSets", (e, p) => (IReadOnlyList<string>)UniqueList(e, p, 1, Mac, x => MacAddress.TryParse(x)!.Canonical)) };
            if (Has(root, "programs", out var pr)) c = c with { Programs = Map(pr, "$.programs", Program) };
            if (Has(root, "link", out var l)) c = c with { Link = Map(l, "$.link", Link) };
            if (Has(root, "defaults", out var df) && IsObject(df, "$.defaults"))
            {
                OnlyKeys(df, "$.defaults", ["wfp", "firewall"]);
                if (Has(df, "wfp", out var dw)) c = c with { DefaultsWfp = DefaultsWfp(dw, "$.defaults.wfp") };
                if (Has(df, "firewall", out var dfw)) c = c with { DefaultsFirewall = DefaultsFirewall(dfw, "$.defaults.firewall") };
            }
            if (Has(root, "rules", out var rs) && IsArray(rs, "$.rules"))
            {
                var rules = new List<RuleSpec>();
                var ids = new HashSet<string>(StringComparer.Ordinal);
                int i = 0;
                foreach (var r in rs.EnumerateArray())
                {
                    string p = $"$.rules[{i++}]";
                    var rule = Rule(r, p);
                    if (rule is null) continue;
                    if (!ids.Add(rule.Id)) { bag.Error("duplicate", $"{p}.id", $"duplicate rule id '{rule.Id}'"); continue; }
                    rules.Add(rule);
                }
                c = c with { Rules = rules };
            }
            if (Has(root, "firewall", out var fw)) c = c with { Firewall = Firewall(fw, "$.firewall") };
            if (Has(root, "wsl", out var wsl) && IsObject(wsl, "$.wsl"))
            {
                OnlyKeys(wsl, "$.wsl", ["vmCreatorId", "hyperv", "wslconfig"]);
                if (Has(wsl, "vmCreatorId", out var vc)) c = c with { WslVmCreatorId = GuidText(vc, "$.wsl.vmCreatorId") };
                if (Has(wsl, "hyperv", out var hv)) c = c with { WslHyperV = HyperV(hv, "$.wsl.hyperv") };
                if (Has(wsl, "wslconfig", out var wc)) c = c with { WslConfig = WslConfig(wc, "$.wsl.wslconfig") };
            }
            if (Has(root, "wlan", out var wl) && IsObject(wl, "$.wlan"))
            {
                OnlyKeys(wl, "$.wlan", ["allow", "block", "denyAllOthers"]);
                if (Has(wl, "allow", out var al)) c = c with { WlanAllow = UniqueList(al, "$.wlan.allow", 0, Ssid) };
                if (Has(wl, "block", out var bl)) c = c with { WlanBlock = UniqueList(bl, "$.wlan.block", 0, Ssid) };
                if (Has(wl, "denyAllOthers", out var da)) c = c with { WlanDenyAllOthers = Bool(da, "$.wlan.denyAllOthers") };
            }
            if (Has(root, "hosts", out var h)) c = c with { Hosts = Hosts(h, "$.hosts") };
            if (Has(root, "host", out var host) && IsObject(host, "$.host"))
            {
                OnlyKeys(host, "$.host", ["bindings", "registry"]);
                if (Has(host, "bindings", out var b)) c = c with { Bindings = Bindings(b, "$.host.bindings") };
                if (Has(host, "registry", out var reg)) c = c with { Registry = Registry(reg, "$.host.registry") };
            }
            if (Has(root, "audit", out var au)) c = c with { Audit = Audit(au, "$.audit") };
            if (Has(root, "capture", out var ca) && IsObject(ca, "$.capture"))
            {
                OnlyKeys(ca, "$.capture", ["bootTask"]);
                if (Has(ca, "bootTask", out var bt)) c = c with { Capture = Capture(bt, "$.capture.bootTask") };
            }
            if (Has(root, "apply", out var ap) && IsObject(ap, "$.apply"))
            {
                OnlyKeys(ap, "$.apply", ["requireConfirmTimeout", "monitor", "reportOutput", "defaults"]);
                string? reportOutput = Has(ap, "reportOutput", out var ro) ? Str(ro, "$.apply.reportOutput", min: 3) : null;
                ApplyDefaults? defaults = null;
                if (Has(ap, "defaults", out var de) && IsObject(de, "$.apply.defaults"))
                {
                    OnlyKeys(de, "$.apply.defaults", ["mode", "confirmTimeout", "yes"]);
                    string? mode = Has(de, "mode", out var dm) ? Enum(dm, "$.apply.defaults.mode", "merge", "replace") : null;
                    bool yes = Has(de, "yes", out var dy) && (Bool(dy, "$.apply.defaults.yes") ?? false);
                    int? seconds = null;
                    if (Has(de, "confirmTimeout", out var dt))
                    {
                        const string path = "$.apply.defaults.confirmTimeout";
                        seconds = dt.ValueKind == JsonValueKind.Number ? Int(dt, path, ApplyRequirements.MinSeconds, ApplyRequirements.MaxSeconds)
                            : Str(dt, path) is { } text ? ApplyRequirements.ParseSeconds(text) ?? -1 : null;
                        if (seconds == -1) Err(path, "must be a duration such as \"90s\", \"10m\" or \"1h\", or a number of seconds");
                        else if (seconds is < ApplyRequirements.MinSeconds or > ApplyRequirements.MaxSeconds) Err(path, "must be between 30s and 24h");
                        else if (seconds > ApplyRequirements.MaxMonitoredSeconds && Has(ap, "monitor", out var dmo) && dmo.ValueKind == JsonValueKind.True)
                            Err(path, "can be at most 1h with \"monitor\": true");
                    }
                    defaults = new ApplyDefaults(mode, seconds, yes);
                }
                bool timeout = Has(ap, "requireConfirmTimeout", out var rt) && (Bool(rt, "$.apply.requireConfirmTimeout") ?? false);
                bool monitor = Has(ap, "monitor", out var mo) && (Bool(mo, "$.apply.monitor") ?? false);
                if (monitor && !timeout) Err("$.apply.monitor", "monitor needs \"requireConfirmTimeout\": true: the capture runs until the change is reverted");
                if (reportOutput is not null && !monitor) Err("$.apply.reportOutput", "reportOutput needs \"monitor\": true: the report is made from the capture");
                c = c with { Apply = new ApplyRequirements(timeout, monitor) { Defaults = defaults, ReportOutput = reportOutput } };
            }
            return c;
        }

        private Dictionary<string, T> Map<T>(JsonElement e, string path, Func<JsonElement, string, T?> value) where T : class
        {
            var map = new Dictionary<string, T>(StringComparer.Ordinal);
            if (!IsObject(e, path)) return map;
            foreach (var p in e.EnumerateObject())
            {
                string ip = $"{path}.{p.Name}";
                if (Name(p.Name, ip) is null) continue;
                var v = value(p.Value, ip);
                if (v is not null) map[p.Name] = v;
            }
            return map;
        }

        private PersistenceSettings? Persistence(JsonElement e, string path)
        {
            if (!IsObject(e, path)) return null;
            OnlyKeys(e, path, ["mode", "bootTimeBlock"]);
            var mode = PersistenceMode.Persistent;
            bool boot = true;
            if (Has(e, "mode", out var m) && Enum(m, $"{path}.mode", "persistent", "dynamic") is { } ms)
                mode = ms == "dynamic" ? PersistenceMode.Dynamic : PersistenceMode.Persistent;
            if (Has(e, "bootTimeBlock", out var b)) boot = Bool(b, $"{path}.bootTimeBlock") ?? boot;
            return new PersistenceSettings(mode, boot);
        }

        private InterfaceSelector? Interface(JsonElement e, string path)
        {
            if (!IsObject(e, path)) return null;
            OnlyKeys(e, path, ["guid", "alias", "description"]);
            string? g = Has(e, "guid", out var gv) ? GuidText(gv, $"{path}.guid") : null;
            string? a = Has(e, "alias", out var av) ? Str(av, $"{path}.alias", min: 1) : null;
            string? d = Has(e, "description", out var dv) ? Str(dv, $"{path}.description", min: 1) : null;
            if (g is null && a is null && d is null) { Err(path, "needs at least one of guid, alias, description"); return null; }
            return new InterfaceSelector(g, a, d);
        }

        private ProgramSpec? Program(JsonElement e, string path)
        {
            if (!IsObject(e, path)) return null;
            OnlyKeys(e, path, ["path", "service", "requireSignature", "vmCreatorId"]);
            string? p = Has(e, "path", out var pv) ? Str(pv, $"{path}.path", ExeRx(), what: "program path (must end in .exe)") : null;
            string? s = Has(e, "service", out var sv) ? Str(sv, $"{path}.service", ServiceRx(), what: "service name") : null;
            string? r = Has(e, "requireSignature", out var rv) ? Str(rv, $"{path}.requireSignature", min: 1) : null;
            string? v = Has(e, "vmCreatorId", out var vv) ? GuidText(vv, $"{path}.vmCreatorId") : null;
            if (p is null && s is null && r is null && v is null) { Err(path, "needs at least one of path, service, requireSignature, vmCreatorId"); return null; }
            if (v is not null && (p is not null || s is not null || r is not null))
            {
                Err(path, "vmCreatorId (a VM principal) cannot be combined with path, service or requireSignature");
                return null;
            }
            return new ProgramSpec(p, s, r, v);
        }

        private LinkPolicy? Link(JsonElement e, string path)
        {
            if (!IsObject(e, path)) return null;
            OnlyKeys(e, path, ["default", "allowEtherTypes", "macPinEtherTypes"]);
            if (!Has(e, "default", out var dv)) { Err(path, "missing required property 'default'"); return null; }
            var def = Enum(dv, $"{path}.default", "block", "permit");
            var allow = new List<ushort>();
            if (Has(e, "allowEtherTypes", out var at) && IsArray(at, $"{path}.allowEtherTypes"))
            {
                int i = 0;
                foreach (var x in at.EnumerateArray())
                {
                    string p = $"{path}.allowEtherTypes[{i++}]";
                    var s = Str(x, p);
                    if (s is null) continue;
                    if (EtherTypes.TryParse(s) is not { } t) { Err(p, $"'{s}' is not eapol, arp, ipv4, ipv6 or a 0xNNNN EtherType"); continue; }
                    if (allow.Contains(t)) { Err(p, "duplicate item"); continue; }
                    allow.Add(t);
                }
            }
            var pin = new List<ushort> { EtherTypes.Named["arp"], EtherTypes.Named["ipv4"] };
            if (Has(e, "macPinEtherTypes", out var mp) && IsArray(mp, $"{path}.macPinEtherTypes"))
            {
                pin.Clear();
                int i = 0;
                foreach (var x in mp.EnumerateArray())
                {
                    string p = $"{path}.macPinEtherTypes[{i++}]";
                    if (Enum(x, p, "eapol", "arp", "ipv4", "ipv6") is not { } s) continue;
                    var t = EtherTypes.Named[s];
                    if (pin.Contains(t)) { Err(p, "duplicate item"); continue; }
                    pin.Add(t);
                }
            }
            return def is null ? null : new LinkPolicy(def, allow, pin);
        }

        private string? InterfaceRef(JsonElement e, string path)
        {
            var s = Str(e, path);
            if (s is null) return null;
            if (s is "*" or "*physical" || NameRx().IsMatch(s)) return s;
            Err(path, $"'{s}' is not an interface name, \"*\" or \"*physical\"");
            return null;
        }

        private WfpDefaults? DefaultsWfp(JsonElement e, string path)
        {
            if (!IsObject(e, path)) return null;
            OnlyKeys(e, path, ["interfaces", "inbound", "outbound", "layers"]);
            if (!Has(e, "interfaces", out var iv)) { Err(path, "missing required property 'interfaces'"); return null; }
            var ifs = UniqueList(iv, $"{path}.interfaces", 1, InterfaceRef);
            string inb = Has(e, "inbound", out var i) ? Enum(i, $"{path}.inbound", "block", "permit") ?? "block" : "block";
            string outb = Has(e, "outbound", out var o) ? Enum(o, $"{path}.outbound", "block", "permit") ?? "block" : "block";
            IReadOnlyList<string> layers = ["ip", "transport"];
            if (Has(e, "layers", out var l)) layers = UniqueList(l, $"{path}.layers", 0, (x, p) => Enum(x, p, "ip", "transport"));
            return new WfpDefaults(ifs, inb, outb, layers);
        }

        private FirewallDefaults? DefaultsFirewall(JsonElement e, string path)
        {
            if (!IsObject(e, path)) return null;
            OnlyKeys(e, path, ["profiles", "enabled", "inbound", "outbound"]);
            IReadOnlyList<string> profiles = ["domain", "private", "public"];
            if (Has(e, "profiles", out var p)) profiles = UniqueList(p, $"{path}.profiles", 0, (x, q) => Enum(x, q, "domain", "private", "public"));
            bool enabled = !Has(e, "enabled", out var en) || (Bool(en, $"{path}.enabled") ?? true);
            string inb = Has(e, "inbound", out var i) ? Enum(i, $"{path}.inbound", "block", "allow", "notConfigured") ?? "block" : "block";
            string outb = Has(e, "outbound", out var o) ? Enum(o, $"{path}.outbound", "block", "allow", "notConfigured") ?? "block" : "block";
            return new FirewallDefaults(profiles, enabled, inb, outb);
        }

        private List<PortRange> Ports(JsonElement e, string path)
        {
            var list = new List<PortRange>();
            void One(JsonElement x, string p)
            {
                PortRange? r = null;
                if (x.ValueKind == JsonValueKind.Number && x.TryGetInt32(out int n) && n is >= 0 and <= 65535) r = new PortRange((ushort)n, (ushort)n);
                else if (x.ValueKind == JsonValueKind.String && PortRangeRx().IsMatch(x.GetString()!)) r = PortRange.TryParse(x.GetString()!);
                if (r is null) { Err(p, "expected a port 0-65535 or an \"a-b\" range with a <= b"); return; }
                if (list.Contains(r.Value)) { Err(p, "duplicate item"); return; }
                list.Add(r.Value);
            }
            if (e.ValueKind == JsonValueKind.Array)
            {
                if (IsArray(e, path, 1)) { int i = 0; foreach (var x in e.EnumerateArray()) One(x, $"{path}[{i++}]"); }
            }
            else One(e, path);
            return list;
        }

        /// <summary>remote: "any" (empty list), @ref, literal, or a list of refs/literals.</summary>
        private List<string>? Remote(JsonElement e, string path)
        {
            string? One(JsonElement x, string p)
            {
                var s = Str(x, p);
                if (s is null) return null;
                if (s.StartsWith('@')) return Ref(s, p);
                return Address(x, p);
            }
            if (e.ValueKind == JsonValueKind.String && e.GetString() == "any") return [];
            if (e.ValueKind == JsonValueKind.Array) return UniqueList(e, path, 1, One);
            return One(e, path) is { } v ? [v] : null;
        }

        private List<string> MacList(JsonElement e, string path)
        {
            string? One(JsonElement x, string p)
            {
                var s = Str(x, p);
                if (s is null) return null;
                return s.StartsWith('@') ? Ref(s, p) : Mac(x, p);
            }
            if (e.ValueKind == JsonValueKind.Array) return UniqueList(e, path, 1, One);
            return One(e, path) is { } v ? [v] : [];
        }

        private RuleSpec? Rule(JsonElement r, string path)
        {
            if (!IsObject(r, path)) return null;
            OnlyKeys(r, path, RuleKeys);
            bool ok = true;
            JsonElement Need(string key)
            {
                if (Has(r, key, out var v)) return v;
                Err(path, $"missing required property '{key}'");
                ok = false;
                return default;
            }
            var idE = Need("id"); var actE = Need("action"); var dirE = Need("direction");
            var ifE = Need("interface"); var protoE = Need("protocol"); var remE = Need("remote");
            if (!ok) return null;

            string? id = Str(idE, $"{path}.id", NameRx(), what: "rule id ([a-z0-9][a-z0-9-]{0,62})");
            string? action = Enum(actE, $"{path}.action", "allow", "deny");
            string? dir = Enum(dirE, $"{path}.direction", "outbound", "inbound");
            string? iface = InterfaceRef(ifE, $"{path}.interface");
            ProtocolSpec? proto = Protocol(protoE, $"{path}.protocol");
            var remote = Remote(remE, $"{path}.remote");
            string? desc = Has(r, "description", out var dv) ? Str(dv, $"{path}.description") : null;
            string? program = null;
            if (Has(r, "program", out var pv))
            {
                var s = Str(pv, $"{path}.program");
                if (s is not null)
                {
                    if (s.StartsWith('@')) program = Ref(s, $"{path}.program");
                    else if (ExeRx().IsMatch(s)) program = s;
                    else Err($"{path}.program", $"'{s}' is neither an @program reference nor an .exe path");
                }
            }
            var rport = Has(r, "remotePort", out var rp) ? Ports(rp, $"{path}.remotePort") : [];
            var lport = Has(r, "localPort", out var lp) ? Ports(lp, $"{path}.localPort") : [];
            var mac = Has(r, "remoteMac", out var mv) ? MacList(mv, $"{path}.remoteMac") : [];
            IcmpSpec? icmp = null;
            if (Has(r, "icmp", out var ic) && IsObject(ic, $"{path}.icmp"))
            {
                OnlyKeys(ic, $"{path}.icmp", ["type", "code"]);
                if (!Has(ic, "type", out var t)) Err($"{path}.icmp", "missing required property 'type'");
                else if (Int(t, $"{path}.icmp.type", 0, 255) is { } tv)
                {
                    int? cv = Has(ic, "code", out var cd) ? Int(cd, $"{path}.icmp.code", 0, 255) : null;
                    icmp = new IcmpSpec((byte)tv, cv is null ? null : (byte)cv);
                }
            }
            List<string>? enforce = Has(r, "enforce", out var en)
                ? UniqueList(en, $"{path}.enforce", 1, (x, p) => Enum(x, p, "link", "wfp", "firewall", "hyperv"))
                : null;
            bool? ret = Has(r, "returnTraffic", out var rt) ? Bool(rt, $"{path}.returnTraffic") : null;
            bool broad = Has(r, "allowBroad", out var ab) && (Bool(ab, $"{path}.allowBroad") ?? false);

            if (id is null || action is null || dir is null || iface is null || proto is null || remote is null) return null;
            return new RuleSpec(id, desc, action, dir, iface, program, proto, remote, rport, lport, mac, icmp, enforce, ret, broad);
        }

        private ProtocolSpec? Protocol(JsonElement e, string path)
        {
            if (e.ValueKind == JsonValueKind.Number && e.TryGetInt32(out int n) && n is >= 0 and <= 255)
                return n switch { 6 => ProtocolSpec.Tcp, 17 => ProtocolSpec.Udp, 1 => ProtocolSpec.Icmp, _ => new ProtocolSpec(n.ToString(CultureInfo.InvariantCulture), (byte)n) };
            return Enum(e, path, "tcp", "udp", "icmp", "any") switch
            {
                "tcp" => ProtocolSpec.Tcp,
                "udp" => ProtocolSpec.Udp,
                "icmp" => ProtocolSpec.Icmp,
                "any" => ProtocolSpec.Any,
                _ => null,
            };
        }

        private FirewallSettings? Firewall(JsonElement e, string path)
        {
            if (!IsObject(e, path)) return null;
            OnlyKeys(e, path, ["builtinAllowRules", "ruleGroup"]);
            string b = Has(e, "builtinAllowRules", out var bv) ? Enum(bv, $"{path}.builtinAllowRules", "disabled", "unmanaged") ?? "unmanaged" : "unmanaged";
            string g = Has(e, "ruleGroup", out var gv) ? Str(gv, $"{path}.ruleGroup", min: 1) ?? Ownership.FirewallGroup : Ownership.FirewallGroup;
            return new FirewallSettings(b, g);
        }

        private HyperVSettings? HyperV(JsonElement e, string path)
        {
            if (!IsObject(e, path)) return null;
            OnlyKeys(e, path, ["enabled", "inbound", "outbound", "allowHostPolicyMerge", "loopbackEnabled", "builtinAllowRules"]);
            bool en = !Has(e, "enabled", out var ev) || (Bool(ev, $"{path}.enabled") ?? true);
            string inb = Has(e, "inbound", out var i) ? Enum(i, $"{path}.inbound", "block", "allow") ?? "block" : "block";
            string outb = Has(e, "outbound", out var o) ? Enum(o, $"{path}.outbound", "block", "allow") ?? "block" : "block";
            bool? merge = Has(e, "allowHostPolicyMerge", out var m) ? Bool(m, $"{path}.allowHostPolicyMerge") : null;
            bool? loop = Has(e, "loopbackEnabled", out var l) ? Bool(l, $"{path}.loopbackEnabled") : null;
            string b = Has(e, "builtinAllowRules", out var bv) ? Enum(bv, $"{path}.builtinAllowRules", "disabled", "unmanaged") ?? "unmanaged" : "unmanaged";
            return new HyperVSettings(en, inb, outb, merge, loop, b);
        }

        private WslConfigSettings? WslConfig(JsonElement e, string path)
        {
            if (!IsObject(e, path)) return null;
            OnlyKeys(e, path, ["path", "networkingMode", "firewall", "dnsTunneling", "autoProxy"]);
            string p = Has(e, "path", out var pv) ? Str(pv, $"{path}.path", min: 1) ?? "" : @"%USERPROFILE%\.wslconfig";
            string? nm = Has(e, "networkingMode", out var n) ? Enum(n, $"{path}.networkingMode", "nat", "mirrored", "none") : null;
            bool? fw = Has(e, "firewall", out var f) ? Bool(f, $"{path}.firewall") : null;
            bool? dns = Has(e, "dnsTunneling", out var d) ? Bool(d, $"{path}.dnsTunneling") : null;
            bool? ap = Has(e, "autoProxy", out var a) ? Bool(a, $"{path}.autoProxy") : null;
            return new WslConfigSettings(p, nm, fw, dns, ap);
        }

        private string? Ssid(JsonElement e, string path) => Str(e, path, min: 1, max: 32);

        private Dictionary<string, string> Hosts(JsonElement e, string path)
        {
            var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (!IsArray(e, path)) return map;
            int i = 0;
            foreach (var x in e.EnumerateArray())
            {
                string p = $"{path}[{i++}]";
                if (!IsObject(x, p)) continue;
                OnlyKeys(x, p, ["address", "names"]);
                if (!Has(x, "address", out var av) || !Has(x, "names", out var nv)) { Err(p, "needs 'address' and 'names'"); continue; }
                var addr = Str(av, $"{p}.address");
                if (addr is not null && !Ipv4.TryParse(addr, out _)) { bag.Error("address", $"{p}.address", $"'{addr}' is not an IPv4 address"); addr = null; }
                var names = UniqueList(nv, $"{p}.names", 1, (y, q) => Str(y, q, HostnameRx(), what: "host name"), s => s.ToLowerInvariant());
                if (addr is null) continue;
                foreach (var name in names)
                {
                    if (!map.TryAdd(name, addr)) bag.Error("duplicate", $"{p}.names", $"host name '{name}' is pinned more than once");
                }
            }
            return map;
        }

        private Dictionary<BindingKey, bool> Bindings(JsonElement e, string path)
        {
            var map = new Dictionary<BindingKey, bool>();
            if (!IsObject(e, path)) return map;
            foreach (var p in e.EnumerateObject())
            {
                string ip = $"{path}.{p.Name}";
                if (Name(p.Name, ip) is null || !IsObject(p.Value, ip)) continue;
                OnlyKeys(p.Value, ip, ["disable", "enable"]);
                foreach (var (key, enable) in new[] { ("disable", false), ("enable", true) })
                {
                    if (!Has(p.Value, key, out var list)) continue;
                    foreach (var comp in UniqueList(list, $"{ip}.{key}", 0, (x, q) => Str(x, q, ComponentRx(), what: "component id")))
                        if (!map.TryAdd(new BindingKey(p.Name, comp), enable))
                            bag.Error("duplicate", $"{ip}.{key}", $"'{comp}' is listed under both enable and disable");
                }
            }
            return map;
        }

        private Dictionary<string, RegistryValueSpec> Registry(JsonElement e, string path)
        {
            var map = new Dictionary<string, RegistryValueSpec>(StringComparer.Ordinal);
            if (!IsArray(e, path)) return map;
            int i = 0;
            foreach (var x in e.EnumerateArray())
            {
                string p = $"{path}[{i++}]";
                if (!IsObject(x, p)) continue;
                OnlyKeys(x, p, ["id", "path", "name", "type", "value"]);
                if (!(Has(x, "id", out var idv) & Has(x, "path", out var pv) & Has(x, "name", out var nv) & Has(x, "type", out var tv) & Has(x, "value", out var vv)))
                {
                    Err(p, "needs id, path, name, type and value");
                    continue;
                }
                var id = Str(idv, $"{p}.id", NameRx(), what: "id");
                var rp = Str(pv, $"{p}.path", RegPathRx(), what: @"registry path (HKLM:\ or HKCU:\)");
                var n = Str(nv, $"{p}.name", min: 1);
                var t = Enum(tv, $"{p}.type", "dword", "qword", "string", "expandString");
                string? v = null;
                if (vv.ValueKind == JsonValueKind.Number && vv.TryGetInt64(out long lv)) v = lv.ToString(CultureInfo.InvariantCulture);
                else if (vv.ValueKind == JsonValueKind.String) v = vv.GetString();
                else Err($"{p}.value", "expected an integer or a string");
                if (t is "dword" or "qword" && v is not null && !long.TryParse(v, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out _))
                {
                    Err($"{p}.value", $"a {t} value must be an integer");
                    v = null;
                }
                if (id is null || rp is null || n is null || t is null || v is null) continue;
                if (!map.TryAdd(id, new RegistryValueSpec(id, rp, n, t, v))) bag.Error("duplicate", $"{p}.id", $"duplicate registry id '{id}'");
            }
            return map;
        }

        private AuditSettings? Audit(JsonElement e, string path)
        {
            if (!IsObject(e, path)) return null;
            OnlyKeys(e, path, ["subcategories", "securityLogMaxSizeMB"]);
            var subs = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (Has(e, "subcategories", out var s) && IsObject(s, $"{path}.subcategories"))
                foreach (var p in s.EnumerateObject())
                    if (Enum(p.Value, $"{path}.subcategories.{p.Name}", "none", "success", "failure", "success,failure") is { } v)
                        subs[p.Name] = v;
            int? size = Has(e, "securityLogMaxSizeMB", out var sz) ? Int(sz, $"{path}.securityLogMaxSizeMB", 20, 4096) : null;
            return new AuditSettings(subs, size);
        }

        private CaptureSettings? Capture(JsonElement e, string path)
        {
            if (!IsObject(e, path)) return null;
            OnlyKeys(e, path, ["enabled", "components", "packetSize", "fileSizeMB", "directory", "rotate"]);
            if (!Has(e, "enabled", out var en)) { Err(path, "missing required property 'enabled'"); return null; }
            bool enabled = Bool(en, $"{path}.enabled") ?? false;
            string comps = Has(e, "components", out var c) ? Enum(c, $"{path}.components", "nics", "all") ?? "nics" : "nics";
            int pkt = Has(e, "packetSize", out var ps) ? Int(ps, $"{path}.packetSize", 0, int.MaxValue) ?? 0 : 0;
            int size = Has(e, "fileSizeMB", out var fs) ? Int(fs, $"{path}.fileSizeMB", 1, 8192) ?? 512 : 512;
            string? dir = Has(e, "directory", out var d) ? Str(d, $"{path}.directory", min: 3) : null;
            int rot = Has(e, "rotate", out var r) ? Int(r, $"{path}.rotate", 1, 100) ?? 1 : 1;
            return new CaptureSettings(enabled, comps, pkt, size, dir, rot);
        }

        // ---------------------------------------------------------------- remove profile

        public RemoveSpec Remove(JsonElement root)
        {
            var r = new RemoveSpec();
            if (!IsObject(root, "$")) return r;
            OnlyKeys(root, "$", TopKeys);
            if (!Has(root, "schemaVersion", out var sv)) Err("$", "missing required property 'schemaVersion'");
            else if (sv.ValueKind != JsonValueKind.Number || !sv.TryGetInt32(out int ver) || ver != 1)
                Err("$.schemaVersion", "unsupported schemaVersion (this build reads version 1)");

            var singletons = new HashSet<string>(StringComparer.Ordinal);
            if (Has(root, "persistence", out _)) singletons.Add("persistence");
            if (Has(root, "firewall", out _)) singletons.Add("firewall");
            if (Has(root, "audit", out _)) singletons.Add("audit");
            if (Has(root, "capture", out _)) singletons.Add("capture");

            HashSet<string> Keys(string section)
            {
                var set = new HashSet<string>(StringComparer.Ordinal);
                if (!Has(root, section, out var m) || !IsObject(m, $"$.{section}")) return set;
                foreach (var p in m.EnumerateObject())
                    if (Name(p.Name, $"$.{section}.{p.Name}") is not null) set.Add(p.Name);
                return set;
            }
            r = r with
            {
                Interfaces = Keys("interfaces"), AddressSets = Keys("addressSets"), MacSets = Keys("macSets"),
                Programs = Keys("programs"), Link = Keys("link"),
            };

            if (Has(root, "defaults", out var df) && IsObject(df, "$.defaults"))
            {
                OnlyKeys(df, "$.defaults", ["wfp", "firewall"]);
                if (Has(df, "wfp", out _)) singletons.Add("defaults.wfp");
                if (Has(df, "firewall", out _)) singletons.Add("defaults.firewall");
            }
            if (Has(root, "rules", out var rs) && IsArray(rs, "$.rules"))
            {
                var ids = new HashSet<string>(StringComparer.Ordinal);
                int i = 0;
                foreach (var x in rs.EnumerateArray())
                {
                    string p = $"$.rules[{i++}]";
                    if (!IsObject(x, p)) continue;
                    OnlyKeys(x, p, RuleKeys);
                    if (!Has(x, "id", out var idv)) { Err(p, "missing required property 'id'"); continue; }
                    if (Str(idv, $"{p}.id", NameRx(), what: "rule id") is { } id && !ids.Add(id)) bag.Error("duplicate", $"{p}.id", $"duplicate rule id '{id}'");
                }
                r = r with { Rules = ids };
            }
            if (Has(root, "wsl", out var wsl) && IsObject(wsl, "$.wsl"))
            {
                OnlyKeys(wsl, "$.wsl", ["vmCreatorId", "hyperv", "wslconfig"]);
                if (Has(wsl, "hyperv", out _)) singletons.Add("wsl.hyperv");
                if (Has(wsl, "wslconfig", out _)) singletons.Add("wsl.wslconfig");
            }
            if (Has(root, "wlan", out var wl) && IsObject(wl, "$.wlan"))
            {
                OnlyKeys(wl, "$.wlan", ["allow", "block", "denyAllOthers"]);
                if (Has(wl, "allow", out var al)) r = r with { WlanAllow = UniqueList(al, "$.wlan.allow", 0, Ssid).ToHashSet(StringComparer.Ordinal) };
                if (Has(wl, "block", out var bl)) r = r with { WlanBlock = UniqueList(bl, "$.wlan.block", 0, Ssid).ToHashSet(StringComparer.Ordinal) };
                if (Has(wl, "denyAllOthers", out _)) singletons.Add("wlan.denyAllOthers");
            }
            if (Has(root, "hosts", out var h) && IsArray(h, "$.hosts"))
            {
                var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                int i = 0;
                foreach (var x in h.EnumerateArray())
                {
                    string p = $"$.hosts[{i++}]";
                    if (!IsObject(x, p)) continue;
                    OnlyKeys(x, p, ["address", "names"]);
                    if (!Has(x, "names", out var nv)) { Err(p, "missing required property 'names'"); continue; }
                    foreach (var n in UniqueList(nv, $"{p}.names", 1, (y, q) => Str(y, q, HostnameRx(), what: "host name"))) names.Add(n);
                }
                r = r with { Hosts = names };
            }
            if (Has(root, "host", out var host) && IsObject(host, "$.host"))
            {
                OnlyKeys(host, "$.host", ["bindings", "registry"]);
                if (Has(host, "bindings", out var b) && IsObject(b, "$.host.bindings"))
                {
                    var keys = new HashSet<BindingKey>();
                    foreach (var p in b.EnumerateObject())
                    {
                        string ip = $"$.host.bindings.{p.Name}";
                        if (Name(p.Name, ip) is null) continue;
                        if (p.Value.ValueKind == JsonValueKind.Null) { keys.Add(new BindingKey(p.Name, "*")); continue; }
                        if (!IsObject(p.Value, ip)) continue;
                        OnlyKeys(p.Value, ip, ["disable", "enable"]);
                        foreach (var k in new[] { "disable", "enable" })
                            if (Has(p.Value, k, out var list))
                                foreach (var comp in UniqueList(list, $"{ip}.{k}", 0, (x, q) => Str(x, q, ComponentRx(), what: "component id")))
                                    keys.Add(new BindingKey(p.Name, comp));
                    }
                    r = r with { Bindings = keys };
                }
                if (Has(host, "registry", out var reg) && IsArray(reg, "$.host.registry"))
                {
                    var ids = new HashSet<string>(StringComparer.Ordinal);
                    int i = 0;
                    foreach (var x in reg.EnumerateArray())
                    {
                        string p = $"$.host.registry[{i++}]";
                        if (!IsObject(x, p)) continue;
                        OnlyKeys(x, p, ["id", "path", "name", "type", "value"]);
                        if (!Has(x, "id", out var idv)) { Err(p, "missing required property 'id'"); continue; }
                        if (Str(idv, $"{p}.id", NameRx(), what: "id") is { } id) ids.Add(id);
                    }
                    r = r with { Registry = ids };
                }
            }
            return r with { Singletons = singletons };
        }
    }
}
