using Wfpu.Compile;
using Wfpu.Config;
using Wfpu.Plan;
using Wfpu.Query;
using Wfpu.Readers;

namespace Wfpu.Tests;

/// <summary>
/// Shared fixtures. Everything machine-like here is synthetic (made-up adapter GUIDs, LUIDs, MACs,
/// SSIDs): the tests never depend on, or record, the machine they run on.
/// </summary>
internal static class Fx
{
    public static string RepoRoot { get; } = FindRoot();

    private static string FindRoot()
    {
        for (var d = new DirectoryInfo(AppContext.BaseDirectory); d is not null; d = d.Parent)
            if (File.Exists(Path.Combine(d.FullName, "wfpu.slnx"))) return d.FullName;
        throw new InvalidOperationException("repository root not found");
    }

    public static string Example(string name) => Path.Combine(RepoRoot, ".docs", "cli", "examples", name);
    public static string Profile(string name) => Path.Combine(RepoRoot, "profiles", name);

    public static readonly string[] ExistingFiles =
    [
        @"C:\Program Files\claude\claude.exe",
        Environment.ExpandEnvironmentVariables(@"%USERPROFILE%\.local\bin\claude.exe"),
        Environment.ExpandEnvironmentVariables(@"%SystemRoot%\System32\svchost.exe"),
        Environment.ExpandEnvironmentVariables(@"%SystemRoot%\System32\nslookup.exe"),
        Environment.ExpandEnvironmentVariables(@"%SystemRoot%\System32\OpenSSH\ssh.exe"),
        @"C:\Program Files\Git\clangarm64\libexec\git-core\git-remote-https.exe",
        @"C:\Program Files\Git\usr\bin\ssh.exe",
        @"C:\Program Files\Google\Chrome\Application\chrome.exe",
    ];

    public const string WifiGuid = "{0a1b2c3d-0000-4000-8000-00000000f1f1}";
    public const string EthGuid = "{0a1b2c3d-0000-4000-8000-00000000e7e7}";
    public const ulong WifiLuid = 0x0047000001000000; // IF_TYPE_IEEE80211 (71) << 48 | NetLuidIndex 1 << 24
    public const ulong EthLuid = 0x0006000001000000;  // IF_TYPE_ETHERNET_CSMACD (6)

    public static InterfaceInfo Wifi(int? ifIndex = 5) => new("Wi-Fi", "Example Wireless Adapter", ifIndex, WifiGuid, "Wireless80211", "Up",
        "02-00-00-00-00-01", ["192.168.1.50"], ["192.168.1.1"], ["02-11-22-33-44-55"], [], "HomeWiFi", null, true, WifiLuid);

    public static InterfaceInfo Ethernet(int? ifIndex = 9) => new("Ethernet", "Example Ethernet Adapter", ifIndex, EthGuid, "Ethernet", "Disconnected",
        "02-00-00-00-00-02", [], [], [], [], null, null, true, EthLuid);

    public static IReadOnlyList<InterfaceInfo> Interfaces { get; } = [Wifi(), Ethernet()];

    public static WfpuConfig Load(string example) => ConfigParser.Load(Example(example), false).Config!;

    public static CompiledState Compile(WfpuConfig c, IReadOnlyList<InterfaceInfo>? adapters = null) => Compiler.Compile(c, adapters ?? Interfaces);

    public static IEnumerable<WfpFilterSpec> Filters(CompiledState c) => c.Objects.Select(o => o.Spec).OfType<WfpFilterSpec>();

    // ------------------------------------------------------------------ synthetic live state

    public static readonly Guid HandSublayer = new("5a5a5a5a-0000-4000-8000-000000000001");

    private static WfpCondition LiveCond(WfpConditionSpec c, bool byIfIndex, int ifIndex) =>
        c.Value is WfpLuid && byIfIndex
            ? new WfpCondition("INTERFACE_INDEX", "==", ifIndex.ToString(), "UInt32")
            : new WfpCondition(c.Field, c.Match, c.Value.Display(c.Field), c.Value.DataType);

    /// <summary>A reader record for a compiled filter, as BFE would return it.</summary>
    public static WfpFilter LiveFilter(WfpFilterSpec s, ulong id, bool managed, Guid? key = null, bool byIfIndex = false, int ifIndex = 5) =>
        new(id, key ?? s.Key, managed ? s.Name : $"Hand {s.Name}", null, s.Layer, s.Layer.Contains("MAC") ? "L2" : s.Layer.Contains("IPPACKET") ? "IP" : "TP",
            managed ? Ownership.SublayerName(s.SublayerKey)! : "Hand Lockdown", managed ? s.SublayerKey : HandSublayer, 0x8000, s.Weight.ToString(), null,
            s.Action, managed ? s.Persistence : "volatile", [], managed ? Ownership.ProviderKey : null, managed ? "wfpu" : null, managed,
            byIfIndex ? (uint)ifIndex : null, s.Conditions.Select(c => LiveCond(c, byIfIndex, ifIndex)).ToList());

    /// <summary>
    /// A hand-built lockdown equivalent to <c>home-lockdown.json</c>: volatile, provider-less filters that
    /// name the interface by ifIndex (as hand-made filters do), a foreign sublayer, an orphan duplicate
    /// DHCP filter, foreign firewall rules, unmarked hosts lines, and matching WLAN/registry/audit state.
    /// </summary>
    public static LiveSnapshot HandBuilt(WfpuConfig c)
    {
        var compiled = Compile(c);
        var specs = Filters(compiled).Where(f => f.Persistence != "boottime").ToList();
        ulong id = 1000;
        var filters = specs.Select(s => LiveFilter(s, id++, managed: false, key: Uuid5.Create(HandSublayer, s.Name), byIfIndex: true)).ToList();
        var orphanSpec = specs.First(s => s.Name.StartsWith("wfpu rules.dhcp-reply-home ip-in", StringComparison.Ordinal));
        var orphan = LiveFilter(orphanSpec, id++, false, Uuid5.Create(HandSublayer, "orphan"), byIfIndex: true);
        orphan = orphan with
        {
            Name = "Hand DHCP Server IP (old)",
            Conditions = orphan.Conditions.Select(x => x.Field == "IP_REMOTE_ADDRESS" ? x with { Value = "192.168.1.254" } : x).ToList(),
        };
        filters.Add(orphan);

        var rules = compiled.Objects.Where(o => o.Kind == Kinds.FirewallRule).Select(o => new FirewallRule(
            "Hand " + o.Id, null, true, o.Props["direction"], o.Props["action"], o.Props["program"], o.Props["service"], o.Props["protocol"],
            o.Props["localPorts"], o.Props["remotePorts"], "*", o.Props["remoteAddresses"], o.Props["icmpTypes"], o.Props["profiles"], "All",
            o.Props["interfaces"] == "*" ? [] : o.Props["interfaces"].Split(','), false)).ToList();

        return new LiveSnapshot
        {
            Wfp = new WfpSnapshot
            {
                Providers = [],
                Sublayers = [new WfpSublayer(HandSublayer, "Hand Lockdown", 0x8000, false, null, null, false)],
                Filters = filters,
                Sessions = [],
            },
            Firewall = new FirewallState(
                [new("Domain", true, "Block", "Block", false), new("Private", true, "Block", "Block", true), new("Public", true, "Block", "Block", false)],
                rules),
            Wlan = new WlanSnapshot([], [.. c.WlanAllow.Select(s => new WlanFilter("permit", s, "infrastructure")), new WlanFilter("deny", "", "infrastructure")], [], null),
            Hosts = c.Hosts.GroupBy(kv => kv.Value).Select((g, i) => new HostsEntry(20 + i, g.Key, [.. g.Select(kv => kv.Key)], false)).ToList(),
            Audit = new AuditInfo((c.Audit?.Subcategories ?? new Dictionary<string, string>()).Select(kv => new AuditSubcategory(kv.Key, kv.Value, null)).ToList(), "128", "overwrite", null, "not found"),
            WslConfig = new Dictionary<string, Dictionary<string, string>>(),
            Registry = compiled.Objects.Where(o => o.Kind == Kinds.Registry)
                .ToDictionary(o => o.Id, o => ((string, string)?)(o.Props["type"], o.Props["value"])),
        };
    }

    /// <summary>The WFP state wfpu itself would leave after applying <paramref name="c"/> (managed, LUID conditions).</summary>
    public static WfpSnapshot AppliedWfp(WfpuConfig c, IReadOnlyList<InterfaceInfo>? adapters = null, string? providerData = null)
    {
        var all = Filters(Compile(c, adapters)).ToList();
        ulong id = 5000;
        var normal = all.Where(f => f.Persistence != "boottime").Select(f => LiveFilter(f, id++, managed: true)).ToList();
        var boot = all.Where(f => f.Persistence == "boottime").Select(f => LiveFilter(f, id++, managed: true)).ToList();
        return new WfpSnapshot
        {
            Providers = [new WfpProvider(Ownership.ProviderKey, "wfpu", true, null, providerData, providerData?.Length ?? 0)],
            Sublayers = [.. all.Select(f => f.SublayerKey).Distinct().Select(k => new WfpSublayer(k, Ownership.SublayerName(k)!, 0x8101, true, Ownership.ProviderKey, "wfpu", true))],
            Filters = normal,
            BootTimeFilters = boot,
            Sessions = [],
        };
    }
}

internal sealed class FakeEnv(IReadOnlyList<InterfaceInfo>? interfaces = null) : IConfigEnvironment
{
    public IReadOnlyList<InterfaceInfo> Interfaces { get; } = interfaces ?? Fx.Interfaces;
    public HashSet<string> Files { get; } = new(Fx.ExistingFiles, StringComparer.OrdinalIgnoreCase);
    public bool FileExists(string path) => Files.Contains(path);
    public string? SignerSubject(string path) => path.EndsWith("claude.exe", StringComparison.OrdinalIgnoreCase) ? "CN=Anthropic, PBC" : null;
}

internal sealed class FixtureLiveSource(LiveSnapshot? snapshot = null, Ledger? ledger = null) : ILiveSource
{
    public LiveSnapshot Read(WfpuConfig effective, IReadOnlyList<DesiredObject> desired, IReadOnlySet<string> scopes) =>
        snapshot ?? Fx.HandBuilt(effective);
    public Ledger? Ledger() => ledger;
}

public class AddressTests
{
    [Theory]
    [InlineData("160.79.104.10", "160.79.104.10", AddressKind.Single)]
    [InlineData("192.168.50.0/24", "192.168.50.0/24", AddressKind.Cidr)]
    [InlineData("10.0.0.7/32", "10.0.0.7", AddressKind.Single)]
    [InlineData("192.168.50.200-192.168.50.210", "192.168.50.200-192.168.50.210", AddressKind.Range)]
    [InlineData("1.2.3.4-1.2.3.4", "1.2.3.4", AddressKind.Single)]
    [InlineData("0.0.0.0/0", "0.0.0.0/0", AddressKind.Cidr)]
    public void ParsesAndCanonicalises(string text, string canonical, AddressKind kind)
    {
        var a = AddressSpec.Parse(text);
        Assert.Equal(canonical, a.ToString());
        Assert.Equal(kind, a.Kind);
    }

    [Theory]
    [InlineData("10.0.0.1/8", "host bits")]
    [InlineData("192.168.50.210-192.168.50.200", "starts after it ends")]
    [InlineData("256.1.1.1", "not a valid")]
    [InlineData("10.0.0.0/33", "not a valid")]
    [InlineData("01.2.3.4", "not a valid")]
    public void RejectsBadAddresses(string text, string message)
    {
        Assert.Null(AddressSpec.TryParse(text, out var err));
        Assert.Contains(message, err);
    }

    [Fact]
    public void HostOrderMatchesWfp()
    {
        // WFP stores IPv4 addresses as host-order UINT32.
        Assert.Equal(2689558538u, AddressSpec.Parse("160.79.104.10").Start);
        Assert.Equal(3232235777u, AddressSpec.Parse("192.168.1.1").Start);
    }

    [Fact]
    public void FirewallAddressCanonicalisation()
    {
        Assert.Equal("172.20.10.1,192.168.1.1", Canon.Addresses("192.168.1.1, 172.20.10.1"));
        Assert.Equal("10.0.0.0/8", Canon.Addresses("10.0.0.0/255.0.0.0"));
        Assert.Equal("*", Canon.Addresses("Any"));
    }

    [Fact]
    public void Uuid5MatchesRfcVector()
    {
        // uuid5(NAMESPACE_DNS, "python.org"), the Python documentation example.
        Assert.Equal(new Guid("886313e1-3b8a-5372-9b90-0c9aee199e5d"),
            Uuid5.Create(new Guid("6ba7b810-9dad-11d1-80b4-00c04fd430c8"), "python.org"));
    }

    [Fact]
    public void InterfaceConditionsCanonicaliseToTheAdapterGuid()
    {
        var map = new InterfaceMap(Fx.Interfaces);
        string expected = $"INTERFACE=={Fx.WifiGuid}";
        Assert.Equal(expected, Canon.LiveCondition("INTERFACE_INDEX", "==", "5", map));
        Assert.Equal(expected, Canon.LiveCondition("IP_LOCAL_INTERFACE", "==", "0x0047000001000000", map));
        Assert.Equal("INTERFACE_INDEX==77", Canon.LiveCondition("INTERFACE_INDEX", "==", "77", map)); // unknown adapter: raw
        Assert.Equal("IP_REMOTE_ADDRESS==1.2.3.4", Canon.LiveCondition("IP_REMOTE_ADDRESS", "==", "1.2.3.4", map));
        Assert.Equal(Fx.WifiGuid, Canon.IfGuid("0A1B2C3D-0000-4000-8000-00000000F1F1"));
    }
}

public class ConfigValidationTests
{
    private static string Home => Fx.Example("home-lockdown.json");

    public static TheoryData<string, string, string?> Examples() => new()
    {
        { "home-lockdown.json", "replace", null },
        { "merge-add-dhcp-server.json", "merge", "home-lockdown.json" },
        { "merge-pin-gateway-mac.json", "merge", "home-lockdown.json" },
        { "merge-wsl-claude.json", "merge", "home-lockdown.json" },
        { "remove-phone-hotspot.json", "remove", "home-lockdown.json" },
    };

    [Theory]
    [MemberData(nameof(Examples))]
    public void ExamplesAreValid(string file, string mode, string? baseFile)
    {
        var svc = new ConfigService(new FakeEnv(), new FixtureLiveSource());
        var r = svc.Validate(new ValidateRequest(Fx.Example(file), Enum.Parse<PlanMode>(mode, true), baseFile is null ? null : Fx.Example(baseFile)));
        Assert.True(r.Data!.Valid, string.Join("\n", r.Data.Diagnostics));
        Assert.Equal(ExitCodes.Ok, r.ExitCode);
    }

    [Theory]
    [InlineData("block-all.json", null)]
    [InlineData("claude-only.json", null)]
    [InlineData("claude-wsl.json", "claude-only.json")]
    public void ProfilesAreValid(string file, string? baseFile)
    {
        var svc = new ConfigService(new FakeEnv(), new FixtureLiveSource());
        var r = svc.Validate(new ValidateRequest(Fx.Profile(file), baseFile is null ? PlanMode.Replace : PlanMode.Merge,
            baseFile is null ? null : Fx.Profile(baseFile)));
        Assert.True(r.Data!.Valid, string.Join("\n", r.Data.Diagnostics));
        Assert.DoesNotContain(r.Data.Diagnostics, d => d.Severity == DiagnosticSeverity.Warning);
    }

    /// <summary>Every shipped set merges onto the base it documents, without warnings, and removes cleanly.</summary>
    [Theory]
    [InlineData("anthropic-connectors")]
    [InlineData("anthropic-connectors-wsl", "anthropic-connectors")]
    [InlineData("dhcp-any")]
    [InlineData("dhcp-private")]
    [InlineData("dns-lookup")]
    [InlineData("github")]
    [InlineData("github-wsl", "github")]
    [InlineData("outbound-http-and-https")]
    [InlineData("outbound-http-and-https-website")]
    public void RuleSetsAreValid(string set, string? needs = null)
    {
        string json = ConfigJson.Merge(File.ReadAllText(Fx.Profile("claude-only.json")), File.ReadAllText(Fx.Profile("claude-wsl.json")));
        if (needs is not null) json = ConfigJson.Merge(json, File.ReadAllText(Fx.Profile($"sets/{needs}.json")));
        string basePath = Path.Combine(Path.GetTempPath(), $"wfpu-set-base-{Guid.NewGuid():N}.json");
        File.WriteAllText(basePath, json);
        try
        {
            var svc = new ConfigService(new FakeEnv(), new FixtureLiveSource());
            foreach (var mode in new[] { PlanMode.Merge, PlanMode.Remove })
            {
                // Remove is checked against a base that has the set applied.
                if (mode == PlanMode.Remove) File.WriteAllText(basePath, ConfigJson.Merge(json, File.ReadAllText(Fx.Profile($"sets/{set}.json"))));
                var r = svc.Validate(new ValidateRequest(Fx.Profile($"sets/{set}.json"), mode, basePath));
                Assert.True(r.Data!.Valid, string.Join("\n", r.Data.Diagnostics));
                // Pinning DHCP servers is what dhcp-private is for.
                Assert.DoesNotContain(r.Data.Diagnostics, d => d.Severity == DiagnosticSeverity.Warning && !(set == "dhcp-private" && d.Code == "dhcp-pinned"));
            }
        }
        finally { File.Delete(basePath); }
    }

    [Fact]
    public void HomeLockdownCompiles()
    {
        var r = new ConfigService(new FakeEnv(), new FixtureLiveSource()).Validate(new ValidateRequest(Home));
        var c = r.Data!.Compiled!;
        Assert.Equal(26, c[Kinds.WfpFilter]);       // 8 L2 + 4 default blocks + 10 permits + 4 global boot-time blocks
        Assert.Equal(4, c[Kinds.FirewallRule]);
        Assert.Equal(3, c[Kinds.WlanFilter]);
        Assert.Equal(4, c[Kinds.HostsPin]);
        Assert.Equal(7, c[Kinds.Binding]);
        Assert.Equal(5, c[Kinds.Registry]);
        Assert.Contains(r.Data.Diagnostics, d => d.Code == "dhcp-pinned");
    }

    private static IReadOnlyList<ConfigDiagnostic> Check(string json, bool remove = false, WfpuConfig? baseConfig = null)
    {
        var parsed = ConfigParser.Parse(json, remove);
        if (!parsed.Ok) return parsed.Diagnostics;
        var effective = remove ? ConfigOps.Remove(baseConfig!, parsed.Remove!) : parsed.Config!;
        return [.. parsed.Diagnostics, .. ConfigValidator.Validate(effective, new FakeEnv(), removedFrom: remove ? baseConfig : null)];
    }

    private const string Head = """
        "schemaVersion": 1,
        "interfaces": { "wifi": { "alias": "Wi-Fi" } },
        "addressSets": { "api": ["160.79.104.10"] },
        "macSets": { "gw": ["02-11-22-33-44-55"] },
        "programs": { "claude": { "path": "C:\\Program Files\\claude\\claude.exe" }, "wsl": { "vmCreatorId": "40E0AC32-46A5-438A-A0B2-2B479E8F2E90" } },
        """;

    private static string WithRule(string rule) => "{" + Head + "\"rules\": [" + rule + "] }";

    private const string Ok = """{ "id": "r", "action": "allow", "direction": "outbound", "interface": "wifi", "program": "@claude", "protocol": "tcp", "remote": "@api", "remotePort": 443 }""";

    [Fact]
    public void MinimalRuleIsValid() => Assert.DoesNotContain(Check(WithRule(Ok)), d => d.Severity == DiagnosticSeverity.Error);

    [Theory]
    [InlineData("""{ "id": "r", "action": "deny", "direction": "outbound", "interface": "wifi", "protocol": "any", "remote": "@api", "remoteMac": "02-11-22-33-44-55" }""", "deny-field")]
    [InlineData("""{ "id": "r", "action": "deny", "direction": "outbound", "interface": "wifi", "protocol": "any", "remote": "@api", "returnTraffic": true }""", "deny-field")]
    [InlineData("""{ "id": "Claude_HTTPS", "action": "allow", "direction": "outbound", "interface": "wifi", "protocol": "tcp", "remote": "@api", "remotePort": 443 }""", "schema")]
    [InlineData("""{ "id": "r", "action": "allow", "direction": "outbound", "interface": "wifi", "protocol": "icmp", "remote": "@api", "remotePort": 443 }""", "ports")]
    [InlineData("""{ "id": "r", "action": "allow", "direction": "outbound", "interface": "wifi", "protocol": "tcp", "remote": "@api", "remotePort": 443, "icmp": { "type": 8 } }""", "icmp")]
    [InlineData("""{ "id": "r", "action": "allow", "direction": "outbound", "interface": "wifi", "protocol": "tcp", "remote": "@api", "remotePort": 443, "colour": "red" }""", "schema")]
    [InlineData("""{ "id": "r", "action": "allow", "direction": "outbound", "interface": "wifi", "protocol": "tcp", "remote": "@api", "remotePort": 443, "remoteMac": "02-11-22-33-44" }""", "schema")]
    [InlineData("""{ "id": "r", "action": "allow", "direction": "outbound", "interface": "wifi", "protocol": "tcp", "remote": "10.0.0.9-10.0.0.1", "remotePort": 443 }""", "address")]
    [InlineData("""{ "id": "r", "action": "allow", "direction": "outbound", "interface": "wifi", "protocol": "tcp", "remote": "10.0.0.1/8", "remotePort": 443 }""", "address")]
    [InlineData("""{ "id": "r", "action": "allow", "direction": "outbound", "interface": "wifi", "protocol": "tcp", "remote": "@nope", "remotePort": 443 }""", "reference")]
    [InlineData("""{ "id": "r", "action": "allow", "direction": "outbound", "interface": "wifi", "protocol": "tcp", "remote": "@gw", "remotePort": 443 }""", "reference")]
    [InlineData("""{ "id": "r", "action": "allow", "direction": "outbound", "interface": "lan", "protocol": "tcp", "remote": "@api", "remotePort": 443 }""", "reference")]
    [InlineData("""{ "id": "r", "action": "allow", "direction": "outbound", "interface": "wifi", "protocol": "any", "remote": "any" }""", "broad")]
    [InlineData("""{ "id": "r", "action": "allow", "direction": "outbound", "interface": "wifi", "program": "@wsl", "protocol": "tcp", "remote": "@api", "remotePort": 443, "enforce": ["wfp", "firewall"] }""", "principal")]
    [InlineData("""{ "id": "r", "action": "allow", "direction": "outbound", "interface": "wifi", "program": "@claude", "protocol": "tcp", "remote": "@api", "remotePort": 443, "enforce": ["hyperv"] }""", "principal")]
    [InlineData("""{ "id": "r", "action": "allow", "direction": "outbound", "interface": "wifi", "protocol": "tcp", "remote": "@api", "remotePort": 443, "remoteMac": "@gw" }""", "mac-pin")]
    [InlineData("""{ "id": "r", "action": "allow", "direction": "outbound", "interface": "wifi", "program": "C:\\missing\\x.exe", "protocol": "tcp", "remote": "@api", "remotePort": 443 }""", "program")]
    [InlineData(Ok + ", " + Ok, "duplicate")]
    public void RuleErrors(string rule, string code)
    {
        var d = Check(WithRule(rule));
        Assert.Contains(d, x => x.Severity == DiagnosticSeverity.Error && x.Code == code);
    }

    [Theory]
    [InlineData("""{ "schemaVersion": 2 }""", "schema")]
    [InlineData("""{ "schemaVersion": 1, "programs": { "x": { "vmCreatorId": "40E0AC32-46A5-438A-A0B2-2B479E8F2E90", "path": "C:\\a.exe" } } }""", "schema")]
    [InlineData("""{ "schemaVersion": 1, "rules": [], }""", "schema")]
    [InlineData("""{ "schemaVersion": 1, "addressSets": { "a": ["1.1.1.1"], "a": ["2.2.2.2"] } }""", "duplicate")]
    [InlineData("""{ "schemaVersion": 1, "addressSets": { "Bad_Name": ["1.1.1.1"] } }""", "schema")]
    [InlineData("""{ "schemaVersion": 1, "addressSets": { "a": [] } }""", "schema")]
    [InlineData("""{ "schemaVersion": 1, "link": { "wifi": { "default": "block", "allowEtherTypes": ["0x88CC", "appletalk"] } } }""", "schema")]
    [InlineData("""{ "schemaVersion": 1, "hosts": [ { "address": "1.2.3.4", "names": ["a.example"] }, { "address": "5.6.7.8", "names": ["A.example"] } ] }""", "duplicate")]
    [InlineData("""{ "schemaVersion": 1, "host": { "registry": [ { "id": "x", "path": "HKLM:\\A", "name": "n", "type": "dword", "value": "zero" } ] } }""", "schema")]
    [InlineData("""{ "schemaVersion": 1, "nme": "typo" }""", "schema")]
    public void DocumentErrors(string json, string code) =>
        Assert.Contains(Check(json), x => x.Severity == DiagnosticSeverity.Error && x.Code == code);

    [Fact]
    public void AllowBroadAcknowledgesBroadRule() =>
        Assert.DoesNotContain(Check(WithRule("""{ "id": "r", "action": "allow", "direction": "outbound", "interface": "wifi", "protocol": "any", "remote": "any", "allowBroad": true }""")),
            d => d.Severity == DiagnosticSeverity.Error);

    [Fact]
    public void DenyWithProgramWarns() =>
        Assert.Contains(Check(WithRule("""{ "id": "r", "action": "deny", "direction": "outbound", "interface": "wifi", "program": "@claude", "protocol": "any", "remote": "@api" }""")),
            d => d.Code == "deny-program" && d.Severity == DiagnosticSeverity.Warning);

    [Fact]
    public void RemoveThatLeavesDanglingReferenceFails()
    {
        var b = Fx.Load("home-lockdown.json");
        var d = Check("""{ "schemaVersion": 1, "addressSets": { "dhcp-phone": null } }""", remove: true, baseConfig: b);
        Assert.Contains(d, x => x.Code == "dangling" && x.Path == "$.rules[3].remote");
    }

    [Fact]
    public void RemoveProfileAcceptsKeysOnly()
    {
        var p = ConfigParser.Load(Fx.Example("remove-phone-hotspot.json"), removeProfile: true);
        Assert.True(p.Ok, string.Join("\n", p.Diagnostics));
        Assert.Equal(["dhcp-reply-phone"], p.Remove!.Rules);
        Assert.Equal(["dhcp-phone"], p.Remove.AddressSets);
        Assert.Equal(["Phone Hotspot"], p.Remove.WlanAllow);
        // The same file is not a valid full config (rules need more than an id).
        Assert.False(ConfigParser.Load(Fx.Example("remove-phone-hotspot.json"), removeProfile: false).Ok);
    }

    [Fact]
    public void UnresolvedInterfaceIsErrorUnlessAllowed()
    {
        var env = new FakeEnv([]);
        var c = Fx.Load("home-lockdown.json");
        Assert.Contains(ConfigValidator.Validate(c, env), d => d.Code == "interface" && d.Severity == DiagnosticSeverity.Error);
        Assert.Contains(ConfigValidator.Validate(c, env, new ValidateOptions(AllowMissingInterfaces: true)), d => d.Code == "interface" && d.Severity == DiagnosticSeverity.Warning);
    }

    [Fact]
    public void MacPinningWarnsAboutUnpinnedRulesButNotBroadcast()
    {
        var m = ConfigOps.Merge(Fx.Load("home-lockdown.json"), Fx.Load("merge-pin-gateway-mac.json"));
        var d = ConfigValidator.Validate(m, new FakeEnv());
        Assert.Contains(d, x => x.Code == "unpinned-rule" && x.Message.Contains("dhcp-reply-phone"));
        Assert.DoesNotContain(d, x => x.Code == "unpinned-rule" && x.Message.Contains("dhcp-discover"));
    }
}

public class ConfigOpsTests
{
    [Fact]
    public void MergeReplacesWholeItemsAndKeepsTheRest()
    {
        var b = Fx.Load("home-lockdown.json");
        var m = ConfigOps.Merge(b, Fx.Load("merge-add-dhcp-server.json"));
        Assert.Equal(["192.168.43.1", "172.20.10.1"], m.AddressSets["dhcp-phone"]);
        Assert.Equal(b.Rules.Count, m.Rules.Count);
        Assert.Equal(b.Hosts.Count, m.Hosts.Count);
        Assert.Equal(b.Name, m.Name);
    }

    [Fact]
    public void MergeReplacesRulesById()
    {
        var m = ConfigOps.Merge(Fx.Load("home-lockdown.json"), Fx.Load("merge-pin-gateway-mac.json"));
        Assert.Equal(4, m.Rules.Count);
        Assert.Equal(["@trusted-gateways"], m.Rules.Single(r => r.Id == "claude-https").RemoteMac);
        Assert.Equal("claude-https", m.Rules[0].Id); // position kept
    }

    [Fact]
    public void RemoveDropsOnlyNamedKeys()
    {
        var r = ConfigOps.Remove(Fx.Load("home-lockdown.json"), ConfigParser.Load(Fx.Example("remove-phone-hotspot.json"), true).Remove!);
        Assert.DoesNotContain(r.Rules, x => x.Id == "dhcp-reply-phone");
        Assert.False(r.AddressSets.ContainsKey("dhcp-phone"));
        Assert.Equal(["HomeWiFi"], r.WlanAllow);
        Assert.True(r.WlanDenyAllOthers);
        Assert.Equal(3, r.Rules.Count);
    }
}

public class CompilerTests
{
    private static CompiledState Compile(string json, IReadOnlyList<InterfaceInfo>? adapters = null)
    {
        var p = ConfigParser.Parse(json, false);
        Assert.True(p.Ok, string.Join("\n", p.Diagnostics));
        return Fx.Compile(p.Config!, adapters);
    }

    private static CompiledState Home(IReadOnlyList<InterfaceInfo>? adapters = null) => Fx.Compile(Fx.Load("home-lockdown.json"), adapters);

    private static string IfText => $"INTERFACE=={Fx.WifiGuid}";

    [Fact]
    public void KeysAreDeterministicContentBasedAndUnique()
    {
        var a = Home().Objects.Select(o => (o.Kind, o.Id)).ToList();
        var b = Home().Objects.Select(o => (o.Kind, o.Id)).ToList();
        Assert.Equal(a, b);
        Assert.Equal(a.Count, a.Distinct().Count());
        Assert.Equal(Uuid5.FilterKey("wfp", "rules", "claude-https", "ip-out/160.79.104.10"),
            Fx.Filters(Home()).Single(f => f.Name == "wfpu rules.claude-https ip-out/160.79.104.10").Key);
    }

    [Fact]
    public void ObjectsDoNotDependOnIfIndexOrListOrder()
    {
        // Same adapter, new ifIndex (after a reboot or adapter re-enable): identical keys and props.
        var before = Home().Objects.Select(o => (o.Id, Props: string.Join(";", o.Props.Select(kv => kv.Key + "=" + kv.Value)))).ToList();
        var after = Home([Fx.Wifi(ifIndex: 23), Fx.Ethernet(ifIndex: 4)]).Objects
            .Select(o => (o.Id, Props: string.Join(";", o.Props.Select(kv => kv.Key + "=" + kv.Value)))).ToList();
        Assert.Equal(before, after);

        // An address set listed in another order yields the same filter keys.
        var m1 = ConfigOps.Merge(Fx.Load("home-lockdown.json"), Fx.Load("merge-add-dhcp-server.json"));
        var m2 = m1 with { AddressSets = new Dictionary<string, IReadOnlyList<string>>(m1.AddressSets) { ["dhcp-phone"] = ["172.20.10.1", "192.168.43.1"] } };
        Assert.Equal(Fx.Compile(m1).Objects.Select(o => o.Id).Order(), Fx.Compile(m2).Objects.Select(o => o.Id).Order());
    }

    [Fact]
    public void ClaudeRuleCompilesToFourLuidPermits()
    {
        var f = Fx.Filters(Home()).Where(x => x.Name.StartsWith("wfpu rules.claude-https", StringComparison.Ordinal)).ToList();
        Assert.Equal(["INBOUND_IPPACKET_V4", "INBOUND_TRANSPORT_V4", "OUTBOUND_IPPACKET_V4", "OUTBOUND_TRANSPORT_V4"], f.Select(x => x.Layer).Order());
        Assert.All(f, x => Assert.Equal(Ownership.SublayerGuard, x.SublayerKey));
        Assert.All(f, x => Assert.Equal((byte)15, x.Weight));
        Assert.All(f, x => Assert.Equal("persistent", x.Persistence));
        var tp = f.Single(x => x.Layer == "OUTBOUND_TRANSPORT_V4");
        Assert.Equal($"{IfText} & IP_PROTOCOL==6 (tcp) & IP_REMOTE_ADDRESS==160.79.104.10 & IP_REMOTE_PORT==443", tp.ConditionText);
        // On the wire it is FWPM_CONDITION_IP_LOCAL_INTERFACE with the LUID, in the reader's text form.
        Assert.Contains(tp.Conditions, c => c.Display == "IP_LOCAL_INTERFACE==0x0047000001000000" && c.Value.DataType == "UInt64");
    }

    [Fact]
    public void DefaultsCompileToInterfaceBlocksPlusGlobalBootTimeBlocks()
    {
        var f = Fx.Filters(Home()).ToList();
        var d = f.Where(x => x.Name.StartsWith("wfpu defaults.wfp", StringComparison.Ordinal)).ToList();
        Assert.Equal(4, d.Count);
        Assert.All(d, x => Assert.Equal(("BLOCK", IfText), (x.Action, x.ConditionText)));

        var boot = f.Where(x => x.Persistence == "boottime").ToList();
        Assert.Equal(["INBOUND_IPPACKET_V4", "INBOUND_IPPACKET_V6", "OUTBOUND_IPPACKET_V4", "OUTBOUND_IPPACKET_V6"], boot.Select(x => x.Layer).Order());
        Assert.All(boot, x => Assert.Equal(("BLOCK", "FLAGShas-none0x00000001"), (x.Action, x.ConditionText))); // loopback exempt
        Assert.All(boot, x => Assert.StartsWith("wfpu persistence.bootTimeBlock ", x.Name));
    }

    [Fact]
    public void DynamicModeIsVolatileWithoutBootBlocks()
    {
        var c = Compile("""{ "schemaVersion": 1, "persistence": { "mode": "dynamic" }, "interfaces": { "wifi": { "alias": "Wi-Fi" } }, "defaults": { "wfp": { "interfaces": ["wifi"] } } }""");
        Assert.Equal(4, Fx.Filters(c).Count());
        Assert.All(Fx.Filters(c), x => Assert.Equal("volatile", x.Persistence));
    }

    [Fact]
    public void PhysicalWildcardCoversEveryPhysicalAdapterIncludingDisconnected()
    {
        var c = Fx.Compile(ConfigParser.Load(Fx.Profile("block-all.json"), false).Config!);
        var f = Fx.Filters(c).Where(x => x.Persistence != "boottime").ToList();
        Assert.Equal(8, f.Count); // 2 adapters × ip/tp × in/out
        Assert.Equal(4, f.Count(x => x.ConditionText == $"INTERFACE=={Fx.EthGuid}"));
    }

    [Fact]
    public void AdapterWithoutLuidIsSkippedWithAWarning()
    {
        var c = Home([Fx.Wifi() with { Luid = null }]);
        Assert.DoesNotContain(Fx.Filters(c), x => x.Persistence != "boottime");
        Assert.Contains(c.Diagnostics, d => d.Code == "interface" && d.Message.Contains("no LUID"));
    }

    [Fact]
    public void LinkPinningAddsMacConditionsAndBroadcastOutbound()
    {
        var m = ConfigOps.Merge(Fx.Load("home-lockdown.json"), Fx.Load("merge-pin-gateway-mac.json"));
        var f = Fx.Filters(Fx.Compile(m)).ToList();
        var inArp = f.Single(x => x.Name == "wfpu link.wifi in-permit-0x0806");
        var outIp = f.Single(x => x.Name == "wfpu link.wifi out-permit-0x0800");
        var inEapol = f.Single(x => x.Name == "wfpu link.wifi in-permit-0x888E");
        Assert.Equal(["02-11-22-33-44-55"], inArp.Conditions.Where(c => c.Field == "MAC_REMOTE_ADDRESS").Select(c => c.Value.Display(c.Field)));
        Assert.Equal(["02-11-22-33-44-55", "FF-FF-FF-FF-FF-FF"], outIp.Conditions.Where(c => c.Field == "MAC_REMOTE_ADDRESS").Select(c => c.Value.Display(c.Field)));
        Assert.DoesNotContain(inEapol.Conditions, c => c.Field == "MAC_REMOTE_ADDRESS"); // EAPOL is not pinned by default
    }

    private const string Lan = """
        "schemaVersion": 1,
        "interfaces": { "wifi": { "alias": "Wi-Fi" } },
        "addressSets": { "lab": ["192.168.50.0/24"], "printers": ["192.168.50.200-192.168.50.210"] },
        "programs": { "claude": { "path": "C:\\Program Files\\claude\\claude.exe" } },
        """;

    [Fact]
    public void SubnetsRangesAndDenies()
    {
        var c = Compile("{" + Lan + """
            "rules": [
              { "id": "lab", "action": "allow", "direction": "outbound", "interface": "wifi", "protocol": "tcp", "remote": "@lab", "remotePort": [22, "8000-8080"] },
              { "id": "no-printers", "action": "deny", "direction": "outbound", "interface": "wifi", "protocol": "any", "remote": "@printers" },
              { "id": "no-claude-ssh", "action": "deny", "direction": "outbound", "interface": "wifi", "program": "@claude", "protocol": "tcp", "remote": "@lab", "remotePort": 22 }
            ] }
            """);
        var f = Fx.Filters(c).ToList();
        var tp = f.Single(x => x.Name == "wfpu rules.lab tp-out/192.168.50.0/24");
        Assert.Equal($"{IfText} & IP_PROTOCOL==6 (tcp) & IP_REMOTE_ADDRESS==192.168.50.0/24 & IP_REMOTE_PORT==22 & IP_REMOTE_PORTin8000-8080", tp.ConditionText);
        Assert.Contains(f, x => x.Name == "wfpu rules.lab tp-in/192.168.50.0/24"); // outbound tcp: return traffic by default
        var deny = Assert.Single(f, x => x.Name.StartsWith("wfpu rules.no-printers", StringComparison.Ordinal));
        Assert.Equal(("OUTBOUND_IPPACKET_V4", "BLOCK", Ownership.SublayerDeny), (deny.Layer, deny.Action, deny.SublayerKey));
        Assert.Equal($"{IfText} & IP_REMOTE_ADDRESSin192.168.50.200-192.168.50.210", deny.ConditionText);
        // A deny with a program never becomes a WFP block (it would hit every program); it is a firewall block rule.
        Assert.DoesNotContain(f, x => x.Name.Contains("no-claude-ssh", StringComparison.Ordinal));
        var fw = c.Objects.Single(o => o.Id == "NA-no-claude-ssh");
        Assert.Equal("Block", fw.Props["action"]);
        Assert.Equal(@"c:\program files\claude\claude.exe", fw.Props["program"]);
    }

    [Fact]
    public void VmPrincipalCompilesToHyperVRuleNotFirewallRule()
    {
        var m = ConfigOps.Merge(Fx.Load("home-lockdown.json"), Fx.Load("merge-wsl-claude.json"));
        var c = Fx.Compile(m);
        var hv = c.Objects.Single(o => o.Id == "NA-claude-https-wsl");
        Assert.Equal(Kinds.HyperVRule, hv.Kind);
        Assert.Equal("{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}", hv.Props["vmCreatorId"]);
        Assert.DoesNotContain(c.Objects, o => o.Kind == Kinds.FirewallRule && o.Id == "NA-claude-https-wsl");
        Assert.Contains(c.Objects, o => o.Item == "rules.claude-https-wsl" && o.Kind == Kinds.WfpFilter); // WFP egress permits on wifi
        Assert.Equal("false", c.Objects.Single(o => o.Kind == Kinds.HyperVSetting).Props["allowHostPolicyMerge"]);
        Assert.Equal(4, c.Objects.Count(o => o.Kind == Kinds.WslConfigKey));
    }
}

public class PlannerTests
{
    private static ConfigService Svc(LiveSnapshot? snap = null, Ledger? ledger = null, IReadOnlyList<InterfaceInfo>? adapters = null) =>
        new(new FakeEnv(adapters), new FixtureLiveSource(snap, ledger));

    private static string Home => Fx.Example("home-lockdown.json");

    [Fact]
    public void ReplacePlanAgainstAHandBuiltLockdown()
    {
        var r = Svc().Plan(new PlanRequest(Home, PlanMode.Replace));
        var v = r.Data!;
        Assert.True(v.Valid);
        Assert.Equal(0, v.Counts!.Delete); // nothing is managed yet, and foreign objects are never deleted

        // Hand-made filters name the adapter by ifIndex; wfpu's use the LUID. Both canonicalise to the
        // adapter GUID, so each of the 22 non-boot-time filters is matched to its hand-made equivalent.
        var filterCreates = v.Actions.Where(a => a.Kind == Kinds.WfpFilter && a.Action == PlanActions.Create).ToList();
        Assert.Equal(26, filterCreates.Count);
        Assert.Equal(22, filterCreates.Count(a => a.Replaces is not null));
        Assert.All(filterCreates.Where(a => a.Replaces is null), a => Assert.False(a.Verifiable)); // the 4 boot-time blocks

        // 23 foreign filters: 22 matched, and the orphan duplicate DHCP filter is left over.
        var foreignFilters = v.Foreign.Where(f => f.Kind == Kinds.WfpFilter).ToList();
        Assert.Equal(23, foreignFilters.Count);
        var unmatched = Assert.Single(foreignFilters, f => f.EquivalentTo is null);
        Assert.Contains("(old)", unmatched.Label);
        Assert.Single(v.Foreign, f => f.Kind == Kinds.WfpSublayer);

        var claude = v.Actions.Single(a => a.Id == "NA-claude-https");
        Assert.Equal(PlanActions.Create, claude.Action);
        Assert.Contains("Hand NA-claude-https", claude.Replaces);

        foreach (var kind in new[] { Kinds.FirewallProfile, Kinds.WlanFilter, Kinds.Registry, Kinds.AuditSubcategory })
            Assert.All(v.Actions.Where(a => a.Kind == kind), a => Assert.Equal(PlanActions.Unchanged, a.Action));
        Assert.All(v.Actions.Where(a => a.Kind == Kinds.HostsPin), a => Assert.NotNull(a.Replaces));
        Assert.All(v.Actions.Where(a => a.Kind == Kinds.Binding), a => Assert.Equal(PlanActions.Unknown, a.Action));
        Assert.Equal(ExitCodes.Partial, r.ExitCode); // bindings cannot be read yet
    }

    [Fact]
    public void ForeignFiltersOnOtherAdaptersAreNotReported()
    {
        var c = Fx.Load("home-lockdown.json");
        var snap = Fx.HandBuilt(c);
        var spec = Fx.Filters(Fx.Compile(c)).First(f => f.Persistence != "boottime");
        var other = Fx.LiveFilter(spec, 99, false, Guid.NewGuid(), byIfIndex: true, ifIndex: 9); // Ethernet, not managed by this config
        snap = snap with { Wfp = snap.Wfp! with { Filters = [.. snap.Wfp.Filters, other] } };
        var v = Svc(snap).Plan(new PlanRequest(Home, PlanMode.Replace, ["wfp", "link"])).Data!;
        Assert.Equal(23, v.Foreign.Count(f => f.Kind == Kinds.WfpFilter));
    }

    [Fact]
    public void ScopeLimitsThePlan()
    {
        var v = Svc().Plan(new PlanRequest(Home, PlanMode.Replace, ["wlan", "hosts"])).Data!;
        Assert.All(v.Actions, a => Assert.Contains(a.Scope, new[] { "wlan", "hosts" }));
        Assert.Equal(7, v.Actions.Count);
    }

    [Fact]
    public void UnknownScopeIsUsageError() =>
        Assert.Throws<ArgumentException>(() => Svc().Plan(new PlanRequest(Home, PlanMode.Replace, ["wfp", "dns"])));

    [Fact]
    public void InvalidConfigIsNotPlanned()
    {
        string tmp = Path.Combine(Path.GetTempPath(), $"wfpu-test-{Guid.NewGuid():N}.json");
        File.WriteAllText(tmp, """{ "schemaVersion": 1, "rules": [ { "id": "x" } ] }""");
        try
        {
            var r = Svc().Plan(new PlanRequest(tmp, PlanMode.Replace));
            Assert.Equal(ExitCodes.Usage, r.ExitCode);
            Assert.False(r.Data!.Valid);
            Assert.Empty(r.Data.Actions);
        }
        finally { File.Delete(tmp); }
    }

    /// <summary>A live state where <paramref name="applied"/> was applied by wfpu (every object present and managed).</summary>
    private static LiveState Applied(WfpuConfig applied) => new(
        Fx.Compile(applied).Objects
            .Select(d => new LiveObject(d.Scope, d.Kind, d.Id, d.Item, true, d.Label, d.Props, d.Signature)).ToList(),
        new Dictionary<string, string>());

    [Fact]
    public void ReapplyingTheSameConfigIsANoOp()
    {
        var c = Fx.Load("home-lockdown.json");
        var p = Planner.Diff(Fx.Compile(c).Objects, Applied(c));
        Assert.Equal(0, p.Counts.Changes);
        Assert.Equal(0, p.Counts.Unknown);
    }

    [Fact]
    public void AppliedWfpStateSurvivesAnIfIndexChange()
    {
        // wfpu applied the config while Wi-Fi was ifIndex 5; after a reboot it is ifIndex 23.
        var c = Fx.Load("home-lockdown.json");
        var snap = new LiveSnapshot { Wfp = Fx.AppliedWfp(c) };
        var moved = new[] { Fx.Wifi(ifIndex: 23), Fx.Ethernet(ifIndex: 4) };
        var r = Svc(snap, adapters: moved).Test(new PlanRequest(Home, PlanMode.Replace, ["wfp", "link"]));
        Assert.Equal(ExitCodes.Ok, r.ExitCode);
        Assert.False(r.Data!.Drift);
        Assert.All(r.Data.Actions, a => Assert.Equal(PlanActions.Unchanged, a.Action)); // boot-time blocks read back too
    }

    [Fact]
    public void ManagedFilterUnderAnotherKeyIsMatchedByFunction()
    {
        var c = Fx.Load("home-lockdown.json");
        var wfp = Fx.AppliedWfp(c);
        var target = wfp.Filters.First(f => f.Name.StartsWith("wfpu rules.claude-https ip-out", StringComparison.Ordinal));
        var rekeyed = target with { Key = Guid.NewGuid(), Name = "wfpu rules.claude-https ip-out#1" }; // an older key scheme
        wfp = wfp with { Filters = wfp.Filters.Select(f => f == target ? rekeyed : f).ToList() };
        var v = Svc(new LiveSnapshot { Wfp = wfp }).Plan(new PlanRequest(Home, PlanMode.Replace, ["wfp", "link"])).Data!;
        Assert.Equal(0, v.Counts!.Changes);
        var a = Assert.Single(v.Actions, x => x.Detail?.StartsWith("matched by function", StringComparison.Ordinal) == true);
        Assert.Equal(PlanActions.Unchanged, a.Action);
        Assert.Contains("ip-out#1", a.Detail);
    }

    [Fact]
    public void UnreadableBootTimePolicyIsUnknownButNotPartial()
    {
        var c = Fx.Load("home-lockdown.json");
        var wfp = Fx.AppliedWfp(c) with { BootTimeFilters = [], BootTimeError = "boot-time enumeration rejected: 0x80320009 ×10" };
        var r = Svc(new LiveSnapshot { Wfp = wfp }).Test(new PlanRequest(Home, PlanMode.Replace, ["wfp", "link"]));
        Assert.Equal(ExitCodes.Ok, r.ExitCode);
        Assert.Equal(4, r.Data!.Actions.Count(a => a.Action == PlanActions.Unknown && !a.Verifiable));
        Assert.Contains(r.Warnings, w => w.Contains("boot-time"));
    }

    [Fact]
    public void BootTimeFiltersInTheNormalEnumerationAreReadBack()
    {
        // BFE returns boot-time filters in the normal enumeration too; the boot-time-only pass then
        // adds nothing (the reader drops keys it has already seen), and may even fail.
        var c = Fx.Load("home-lockdown.json");
        var applied = Fx.AppliedWfp(c);
        foreach (var err in new string?[] { null, "boot-time enumeration rejected: 0x80320009 ×10" })
        {
            var wfp = applied with { Filters = [.. applied.Filters, .. applied.BootTimeFilters], BootTimeFilters = [], BootTimeError = err };
            Assert.Equal(4, wfp.AllBootTimeFilters.Count);
            var r = Svc(new LiveSnapshot { Wfp = wfp }).Test(new PlanRequest(Home, PlanMode.Replace, ["wfp", "link"]));
            Assert.Equal(ExitCodes.Ok, r.ExitCode);
            Assert.All(r.Data!.Actions, a => Assert.Equal(PlanActions.Unchanged, a.Action));
        }
    }

    [Fact]
    public void AllBootTimeFiltersCombinesBothEnumerations()
    {
        var applied = Fx.AppliedWfp(Fx.Load("home-lockdown.json"));
        var split = applied with { Filters = [.. applied.Filters, applied.BootTimeFilters[0]], BootTimeFilters = applied.BootTimeFilters.Skip(1).ToList() };
        Assert.Equal(applied.BootTimeFilters.Select(f => f.Key).Order(), split.AllBootTimeFilters.Select(f => f.Key).Order());
    }

    [Fact]
    public void MissingBootTimeFiltersAreDrift()
    {
        var c = Fx.Load("home-lockdown.json");
        var wfp = Fx.AppliedWfp(c) with { BootTimeFilters = [] };
        var r = Svc(new LiveSnapshot { Wfp = wfp }).Test(new PlanRequest(Home, PlanMode.Replace, ["wfp", "link"]));
        Assert.Equal(ExitCodes.Drift, r.ExitCode);
        Assert.Equal(4, r.Data!.Counts!.Create);
    }

    [Fact]
    public void MergeAddDhcpServerPlansTwoFiltersAndOneRuleUpdate()
    {
        var b = Fx.Load("home-lockdown.json");
        var effective = ConfigOps.Merge(b, Fx.Load("merge-add-dhcp-server.json"));
        var p = Planner.Diff(Fx.Compile(effective).Objects, Applied(b));
        var creates = p.Actions.Where(a => a.Action == PlanActions.Create).ToList();
        Assert.Equal(
            [Uuid5.FilterKey("wfp", "rules", "dhcp-reply-phone", "ip-in/172.20.10.1").ToString(), Uuid5.FilterKey("wfp", "rules", "dhcp-reply-phone", "tp-in/172.20.10.1").ToString()],
            creates.Select(a => a.Id).Order());
        var upd = Assert.Single(p.Actions, a => a.Action == PlanActions.Update);
        Assert.Equal("NA-dhcp-reply-phone", upd.Id);
        Assert.Equal("remoteAddresses: 192.168.43.1 → 172.20.10.1,192.168.43.1", upd.Detail);
        Assert.Equal(0, p.Counts.Delete);
    }

    [Fact]
    public void RemovePhoneHotspotDeletesItsObjects()
    {
        var b = Fx.Load("home-lockdown.json");
        var effective = ConfigOps.Remove(b, ConfigParser.Load(Fx.Example("remove-phone-hotspot.json"), true).Remove!);
        var applied = Applied(b);
        // WLAN filters carry no marker: only ledger-owned ones are deleted.
        var owned = applied.Objects.Where(o => !Kinds.Marked.Contains(o.Kind)).Select(o => (o.Kind, o.Id)).ToHashSet();
        var p = Planner.Diff(Fx.Compile(effective).Objects, applied, ledgerOwned: owned);
        var deletes = p.Actions.Where(a => a.Action == PlanActions.Delete).Select(a => a.Kind + " " + a.Item).Order().ToList();
        Assert.Equal(
        [
            "firewall-rule rules.dhcp-reply-phone",
            "wfp-filter rules.dhcp-reply-phone",
            "wfp-filter rules.dhcp-reply-phone",
            "wlan-filter wlan.allow.Phone Hotspot",
        ], deletes);
        Assert.Equal(4, p.Counts.Changes);

        // Without the ledger, the WLAN filter is not known to be wfpu's, so it stays.
        var p2 = Planner.Diff(Fx.Compile(effective).Objects, applied);
        Assert.Equal(3, p2.Counts.Delete);
    }

    [Fact]
    public void ManagedObjectsOutsideTheConfigAreDeletedInReplace()
    {
        var applied = Applied(Fx.Load("home-lockdown.json"));
        var empty = ConfigParser.Parse("""{ "schemaVersion": 1 }""", false).Config!;
        var p = Planner.Diff(Fx.Compile(empty).Objects, applied, new HashSet<string> { "wfp", "link" });
        // provider + 2 sublayers + 26 filters; firewall etc. are out of scope.
        Assert.Equal(29, p.Counts.Delete);
        Assert.All(p.Actions, a => Assert.Contains(a.Scope, new[] { "wfp", "link" }));
    }

    [Fact]
    public void DriftIsReportedPerProperty()
    {
        var c = Fx.Load("home-lockdown.json");
        var applied = Applied(c);
        var live = applied with
        {
            Objects = applied.Objects
                .Select(o => o.Id == "NA-claude-https" ? o with { Props = new Dictionary<string, string>(o.Props) { ["remotePorts"] = "443,80" } } : o)
                .ToList(),
        };
        var p = Planner.Diff(Fx.Compile(c).Objects, live);
        var changed = Assert.Single(p.Actions, a => a.Action != PlanActions.Unchanged);
        Assert.Equal("remotePorts: 443,80 → 443", changed.Detail);
    }

    [Fact]
    public void TestCommandExitCodes()
    {
        // Against a hand-built state, the config is not applied yet: drift.
        var r = Svc().Test(new PlanRequest(Home, PlanMode.Replace, ["wlan", "hosts", "firewall"]));
        Assert.Equal(ExitCodes.Drift, r.ExitCode);
        Assert.True(r.Data!.Drift);
        // WLAN alone matches.
        var w = Svc().Test(new PlanRequest(Home, PlanMode.Replace, ["wlan"]));
        Assert.Equal(ExitCodes.Ok, w.ExitCode);
        Assert.False(w.Data!.Drift);
    }

    [Fact]
    public void UnreadableWfpIsPartial()
    {
        var snap = Fx.HandBuilt(Fx.Load("home-lockdown.json")) with { Wfp = null, Unavailable = new Dictionary<string, string> { [Kinds.WfpFilter] = "needs elevation" } };
        var r = Svc(snap).Plan(new PlanRequest(Home, PlanMode.Replace, ["wfp"]));
        Assert.Equal(ExitCodes.Partial, r.ExitCode);
        Assert.Contains(r.Unavailable, u => u.Contains("needs elevation"));
        Assert.All(r.Data!.Actions, a => Assert.Equal(PlanActions.Unknown, a.Action));
    }
}

public class AppliedStateTests
{
    private static string Doc(string configJson, string? sha = null) =>
        $$"""
        { "format": 1,
          "applied": { "at": "2026-01-01T00:00:00Z", "mode": "replace", "tool": "wfpu 0.1.0", "sha256": "{{sha ?? Ledger.Hash(configJson)}}", "config": {{configJson}} },
          "objects": { "allow/HomeWiFi": { "kind": "wlan-filter", "scope": "wlan", "item": "wlan.allow.HomeWiFi", "component": "filter" } } }
        """;

    private const string Cfg = """{ "schemaVersion": 1, "name": "x", "wlan": { "allow": ["HomeWiFi"], "denyAllOthers": true } }""";

    [Fact]
    public void ReadsAppliedStateFromProviderData()
    {
        var l = Ledger.FromProvider([new WfpProvider(Ownership.ProviderKey, "wfpu", true, null, Doc(Cfg), Doc(Cfg).Length)])!;
        Assert.StartsWith("wfp-provider {", l.Source);
        Assert.Equal("x", l.AppliedConfig!.Name);
        Assert.Equal(("replace", "wfpu 0.1.0"), (l.Mode, l.Tool));
        Assert.Equal(l.Sha256, l.ComputedSha256);
        Assert.Contains(("wlan-filter", "allow/HomeWiFi"), l.Owned);
    }

    [Fact]
    public void EditedRecordIsDetected()
    {
        var l = Ledger.Parse(Doc(Cfg, sha: new string('0', 64)), "test");
        Assert.NotEqual(l.Sha256, l.ComputedSha256);
    }

    [Fact]
    public void NoProviderOrNoDataMeansNothingApplied()
    {
        Assert.Null(Ledger.FromProvider([]));
        Assert.Null(Ledger.FromProvider([new WfpProvider(Ownership.ProviderKey, "wfpu", true, null)]));
        Assert.Throws<InvalidDataException>(() => Ledger.FromProvider([new WfpProvider(Ownership.ProviderKey, "wfpu", true, null, null, 12)]));
    }

    [Fact]
    public void MergeUsesTheAppliedStateAsItsBase()
    {
        var applied = Ledger.Parse(Doc(File.ReadAllText(Fx.Example("home-lockdown.json"))), "wfp-provider test");
        var r = new ConfigService(new FakeEnv(), new FixtureLiveSource(ledger: applied))
            .Plan(new PlanRequest(Fx.Example("merge-add-dhcp-server.json"), PlanMode.Merge, ["firewall"]));
        Assert.Equal("applied state (wfp-provider test)", r.Data!.Base);
        Assert.Contains(r.Data.Actions, a => a.Id == "NA-dhcp-reply-phone");
    }
}
