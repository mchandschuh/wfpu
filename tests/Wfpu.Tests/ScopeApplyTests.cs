using Wfpu.Apply;
using Wfpu.Compile;
using Wfpu.Config;
using Wfpu.Plan;
using Wfpu.Query;
using Wfpu.Readers;

namespace Wfpu.Tests;

internal sealed class FakeFirewall : IFirewallStore
{
    public List<FirewallProfile> Profiles { get; } =
        [new("Domain", true, "Block", "Allow", false), new("Private", true, "Block", "Allow", false), new("Public", true, "Block", "Allow", true)];
    public List<FirewallRule> Rules { get; } = [Hand("Hand allow")];
    /// <summary>Throw when a rule with this name is added.</summary>
    public string? FailOnAdd { get; set; }

    public static FirewallRule Hand(string name) =>
        new(name, null, true, "out", "Allow", null, null, "tcp", "*", "8080", "*", "*", null, "All", "All", [], false);

    public FirewallState Read() => new([.. Profiles], [.. Rules]);

    public bool FailOnSetProfile { get; set; }

    public void SetProfile(string profile, bool enabled, string inbound, string outbound)
    {
        if (FailOnSetProfile) throw new InvalidOperationException("profile failed");
        int i = Profiles.FindIndex(p => p.Profile.Equals(profile, StringComparison.OrdinalIgnoreCase));
        static string Cap(string s) => char.ToUpperInvariant(s[0]) + s[1..].ToLowerInvariant();
        Profiles[i] = Profiles[i] with { Enabled = enabled, DefaultInbound = Cap(inbound), DefaultOutbound = Cap(outbound) };
    }

    public void Add(FirewallRule rule)
    {
        if (rule.Name == FailOnAdd) throw new InvalidOperationException("add failed");
        Rules.Add(rule);
    }

    public void Remove(string name) => Rules.RemoveAll(r => r.Name == name);

    public void SetEnabled(Func<FirewallRule, bool> match, bool enabled)
    {
        for (int i = 0; i < Rules.Count; i++)
            if (match(Rules[i])) Rules[i] = Rules[i] with { Enabled = enabled };
    }
}

public sealed class FirewallApplyTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "wfpu-tests-" + Guid.NewGuid().ToString("N"));
    private readonly FakeMachine _m = new();
    private readonly FakeMachine.Deadman _deadman = new();
    private DateTimeOffset _now = new(2026, 12, 15, 12, 0, 0, TimeSpan.Zero);
    private static string Home => Fx.Example("home-lockdown.json");

    public void Dispose()
    {
        if (Directory.Exists(_root)) Directory.Delete(_root, recursive: true);
    }

    private ApplyService Svc() => new(new ConfigService(new FakeEnv(), new FakeMachine.Live(_m)), new FakeMachine.Live(_m), new FakeMachine.Writer(_m),
        _deadman, new StateStore(_root, secure: false), () => true, () => _now = _now.AddSeconds(1), () => _m.Wfp, binarySource: null,
        [new FirewallApplier(_m.Firewall)]);

    private static ApplyRequest Req(int? timeout = null) => new(Home, PlanMode.Replace, ConfirmTimeoutSeconds: timeout);

    private IEnumerable<FirewallRule> Ours => _m.Firewall.Rules.Where(r => r.Group == Ownership.FirewallGroup);

    private void AssertUntouched()
    {
        Assert.Empty(Ours);
        Assert.True(_m.Firewall.Rules.Single(r => r.Name == "Hand allow").Enabled);
        Assert.All(_m.Firewall.Profiles, p => Assert.Equal("Allow", p.DefaultOutbound));
    }

    [Fact]
    public void ApplySetsDefaultsCreatesRulesAndDisablesForeignAllows()
    {
        var r = Svc().Apply(Req());
        Assert.True(r.Data!.Outcome == "applied", $"{r.Data.Outcome}: {r.Data.Message} {string.Join("; ", r.Data.VerifyProblems)}");
        Assert.NotEmpty(Ours);
        Assert.All(_m.Firewall.Profiles, p => Assert.Equal("Block", p.DefaultOutbound));
        Assert.False(_m.Firewall.Rules.Single(x => x.Name == "Hand allow").Enabled);
        Assert.Equal("unchanged", Svc().Apply(Req()).Data!.Outcome);
    }

    [Fact]
    public void RevertAndRemoveAllPutTheFirewallBack()
    {
        Svc().Apply(Req(timeout: 60));
        Assert.Equal("reverted", Svc().Revert().Data!.Outcome);
        AssertUntouched();

        Svc().Apply(Req());
        Assert.Equal("removed", Svc().RemoveAll().Data!.Outcome);
        AssertUntouched();
    }

    [Fact]
    public void AFailedRuleRollsEverythingBack()
    {
        _m.Firewall.FailOnAdd = "NA-claude-https";
        var r = Svc().Apply(Req());
        Assert.Equal("rolled-back", r.Data!.Outcome);
        Assert.Equal(ExitCodes.RolledBack, r.ExitCode);
        AssertUntouched();
        Assert.DoesNotContain(_m.Wfp.Providers, p => p.Key == Ownership.ProviderKey);
    }

    [Fact]
    public void AScopeThatCannotBeRestoredDoesNotStopTheWfpRevert()
    {
        Svc().Apply(Req(timeout: 60));
        _m.Firewall.FailOnAdd = "Hand allow";
        _m.Firewall.FailOnSetProfile = true;
        var r = Svc().Revert();
        Assert.Equal("rollback-failed", r.Data!.Outcome);
        Assert.Contains("firewall", r.Data.Message);
        Assert.DoesNotContain(_m.Wfp.Providers, p => p.Key == Ownership.ProviderKey);
    }

    [Fact]
    public void AForeignRuleWithOurNameBlocksTheApply()
    {
        _m.Firewall.Rules.Add(FakeFirewall.Hand("NA-claude-https"));
        var r = Svc().Apply(Req());
        Assert.Equal("refused", r.Data!.Outcome);
        Assert.Empty(_m.Executed);
        AssertUntouched();
    }

    /// <summary>The real COM rule object reads back as the plan expects. Builds rules; adds nothing.</summary>
    [Fact]
    public void ComRulesReadBackAsDesired()
    {
        var cfg = ConfigOps.Merge(Fx.Load("home-lockdown.json"), Fx.Load("merge-pin-gateway-mac.json"));
        var rules = Fx.Compile(cfg).Objects.Where(o => o.Kind == Kinds.FirewallRule).ToList();
        Assert.NotEmpty(rules);
        foreach (var d in rules)
        {
            // Interface aliases are validated against real adapters, so leave them out here.
            var spec = (FirewallRule)d.Spec! with { Interfaces = [] };
            var back = FirewallReader.ReadRule(ComFirewallStore.Build(spec));
            var got = LiveState.Build(new LiveSnapshot { Firewall = new FirewallState([], [back]) }, cfg, InterfaceMap.Empty, [])
                .Objects.Single(o => o.Kind == Kinds.FirewallRule);
            foreach (var (key, value) in d.Props)
                if (key != "interfaces") Assert.Equal($"{d.Id} {key}={value}", $"{d.Id} {key}={got.Props[key]}");
        }
    }
}

public sealed class HostsApplyTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "wfpu-tests-" + Guid.NewGuid().ToString("N"));
    private readonly FakeMachine _m = new();
    private DateTimeOffset _now = new(2026, 12, 15, 12, 0, 0, TimeSpan.Zero);
    private const string Foreign = "# my notes\r\n127.0.0.1 localhost\r\n";

    public HostsApplyTests()
    {
        Directory.CreateDirectory(_root);
        _m.HostsPath = Path.Combine(_root, "hosts");
        File.WriteAllText(_m.HostsPath, Foreign);
    }

    public void Dispose() => Directory.Delete(_root, recursive: true);

    private ApplyService Svc() => new(new ConfigService(new FakeEnv(), new FakeMachine.Live(_m)), new FakeMachine.Live(_m), new FakeMachine.Writer(_m),
        new FakeMachine.Deadman(), new StateStore(Path.Combine(_root, "state"), secure: false), () => true, () => _now = _now.AddSeconds(1),
        () => _m.Wfp, binarySource: null, [new HostsApplier(_m.HostsPath!)]);

    private static ApplyRequest Req(PlanMode mode, string path) => new(path, mode, ["wfp", "link", "hosts"]);

    private string Set()
    {
        string p = Path.Combine(_root, "set.json");
        File.WriteAllText(p, """{ "schemaVersion": 1, "hosts": [ { "address": "10.0.0.9", "names": ["lab.example"] } ] }""");
        return p;
    }

    [Fact]
    public void PinsAreAddedAndRemovedWithoutTouchingOtherLines()
    {
        var home = Svc().Apply(Req(PlanMode.Replace, Fx.Example("home-lockdown.json")));
        Assert.True(home.Data!.Outcome == "applied", $"{home.Data.Message} {string.Join("; ", home.Data.VerifyProblems)}");
        string before = File.ReadAllText(_m.HostsPath!);
        Assert.StartsWith(Foreign, before);
        Assert.Contains("160.79.104.10 api.anthropic.com # wfpu\r\n", before);

        Assert.Equal("applied", Svc().Apply(Req(PlanMode.Merge, Set())).Data!.Outcome);
        Assert.Contains("10.0.0.9 lab.example # wfpu", File.ReadAllText(_m.HostsPath!));
        Assert.Equal("applied", Svc().Apply(Req(PlanMode.Remove, Set())).Data!.Outcome);
        Assert.Equal(before, File.ReadAllText(_m.HostsPath!));

        Assert.Equal("removed", Svc().RemoveAll().Data!.Outcome);
        Assert.Equal(Foreign, File.ReadAllText(_m.HostsPath!));
    }

    [Fact]
    public void AConflictingHandWrittenLineBlocksTheApply()
    {
        File.WriteAllText(_m.HostsPath!, Foreign + "10.9.9.9 api.anthropic.com\r\n");
        var r = Svc().Apply(Req(PlanMode.Replace, Fx.Example("home-lockdown.json")));
        Assert.Equal("refused", r.Data!.Outcome);
        Assert.Empty(_m.Executed);
    }
}

internal sealed class FakeHyperV : IHyperVStore
{
    public HyperVSetting Setting { get; set; } =
        new(HyperVReader.WslCreatorId, "NotConfigured", "NotConfigured", "NotConfigured", "NotConfigured", "True");
    public List<HyperVRule> Rules { get; } = [];
    public bool FailOnAdd { get; set; }

    public HyperVState Read(string creator) => new([], [Setting], [.. Rules]);

    public void SetSetting(string creator, string? enabled, string? inbound, string? outbound, string? loopback, string? merge) =>
        Setting = Setting with
        {
            Enabled = enabled ?? Setting.Enabled, DefaultInboundAction = inbound ?? Setting.DefaultInboundAction,
            DefaultOutboundAction = outbound ?? Setting.DefaultOutboundAction, LoopbackEnabled = loopback ?? Setting.LoopbackEnabled,
            AllowHostPolicyMerge = merge ?? Setting.AllowHostPolicyMerge,
        };

    public void AddRule(HyperVRule rule)
    {
        if (FailOnAdd) throw new InvalidOperationException("add failed");
        Rules.Add(rule);
    }

    public void RemoveRule(string name) => Rules.RemoveAll(r => r.Name == name);
}

public sealed class HyperVApplyTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "wfpu-tests-" + Guid.NewGuid().ToString("N"));
    private readonly FakeMachine _m = new();
    private DateTimeOffset _now = new(2026, 12, 15, 12, 0, 0, TimeSpan.Zero);

    public void Dispose()
    {
        if (Directory.Exists(_root)) Directory.Delete(_root, recursive: true);
    }

    private ApplyService Svc() => new(new ConfigService(new FakeEnv(), new FakeMachine.Live(_m)), new FakeMachine.Live(_m), new FakeMachine.Writer(_m),
        new FakeMachine.Deadman(), new StateStore(_root, secure: false), () => true, () => _now = _now.AddSeconds(1),
        () => _m.Wfp, binarySource: null, [new HyperVApplier(_m.HyperV)]);

    private static ApplyRequest Req(PlanMode mode, string example) => new(Fx.Example(example), mode, ["wfp", "link", "hyperv"]);

    private void ApplyHome() => Assert.Equal("applied", Svc().Apply(Req(PlanMode.Replace, "home-lockdown.json")).Data!.Outcome);

    [Fact]
    public void MergingWslBlocksOutboundAndAddsTheRule()
    {
        ApplyHome();
        var (before, rules) = (_m.HyperV.Setting, _m.HyperV.Rules.Count);
        var r = Svc().Apply(Req(PlanMode.Merge, "merge-wsl-claude.json"));
        Assert.True(r.Data!.Outcome == "applied", $"{r.Data.Outcome}: {r.Data.Message} {string.Join("; ", r.Data.VerifyProblems)}");
        Assert.Equal("Block", _m.HyperV.Setting.DefaultOutboundAction);
        Assert.Equal("False", _m.HyperV.Setting.AllowHostPolicyMerge);
        Assert.Contains(_m.HyperV.Rules, x => x.Name == "NA-claude-https-wsl");

        Assert.Equal("reverted", Svc().Revert().Data!.Outcome);
        Assert.Equal(before, _m.HyperV.Setting);
        Assert.Equal(rules, _m.HyperV.Rules.Count);

        // remove-all goes all the way back to before wfpu.
        Assert.Equal("removed", Svc().RemoveAll().Data!.Outcome);
        Assert.Equal("NotConfigured", _m.HyperV.Setting.DefaultOutboundAction);
        Assert.Empty(_m.HyperV.Rules);
    }

    [Fact]
    public void AFailedRuleRestoresTheVmSettings()
    {
        // A base without any Hyper-V items, so the merge is the first change to the VM.
        var node = System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllText(Fx.Example("home-lockdown.json")))!.AsObject();
        node.Remove("wsl");
        Directory.CreateDirectory(_root);
        string bare = Path.Combine(_root, "bare.json");
        File.WriteAllText(bare, node.ToJsonString());
        Assert.Equal("applied", Svc().Apply(new ApplyRequest(bare, PlanMode.Replace, ["wfp", "link", "hyperv"])).Data!.Outcome);

        var before = _m.HyperV.Setting;
        _m.HyperV.FailOnAdd = true;
        Assert.Equal("rolled-back", Svc().Apply(Req(PlanMode.Merge, "merge-wsl-claude.json")).Data!.Outcome);
        Assert.Equal(before, _m.HyperV.Setting);
        Assert.Empty(_m.HyperV.Rules);
    }

    /// <summary>The writer's scripts are valid PowerShell, and values never appear in them as text.</summary>
    [Fact]
    public void WriterScriptsParse()
    {
        foreach (var body in new[] { CmdletHyperVStore.ReadScript, CmdletHyperVStore.SetScript, CmdletHyperVStore.AddScript, CmdletHyperVStore.RemoveScript })
        {
            string script = CmdletHyperVStore.Compose(body, new { name = "x'; Remove-Item" });
            Assert.DoesNotContain("Remove-Item", script);
            string encoded = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(script));
            string check = $"$e = $null; [void][Management.Automation.Language.Parser]::ParseInput([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{encoded}')), [ref]$null, [ref]$e); $e.Count";
            Assert.Equal("0", HyperVReader.Run(check, TimeSpan.FromSeconds(60)));
        }
    }
}

public sealed class TemporaryAllowTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "wfpu-tests-" + Guid.NewGuid().ToString("N"));
    private readonly FakeMachine _m = new();
    private readonly FakeMachine.Deadman _expiry = new();
    private DateTimeOffset _now = new(2026, 12, 16, 12, 0, 0, TimeSpan.Zero);
    private readonly List<string> _lookedUp = [];

    public TemporaryAllowTests()
    {
        Directory.CreateDirectory(_root);
        _m.HostsPath = Path.Combine(_root, "hosts");
        File.WriteAllText(_m.HostsPath, "127.0.0.1 localhost\r\n");
    }

    public void Dispose() => Directory.Delete(_root, recursive: true);

    private static FakeEnv Env()
    {
        var env = new FakeEnv();
        env.Files.Add(ConfigText.ExpandEnv(@"%SystemRoot%\System32\nslookup.exe"));
        return env;
    }

    private ApplyService Svc() => new(new ConfigService(Env(), new FakeMachine.Live(_m)), new FakeMachine.Live(_m), new FakeMachine.Writer(_m),
        new FakeMachine.Deadman(), new StateStore(Path.Combine(_root, "state"), secure: false), () => true, () => _now,
        () => _m.Wfp, binarySource: null, [new FirewallApplier(_m.Firewall), new HostsApplier(_m.HostsPath!)], _expiry,
        (name, _) => { _lookedUp.Add(name); return ["192.0.2.7"]; });

    private void ApplyHome()
    {
        var r = Svc().Apply(new ApplyRequest(Fx.Example("home-lockdown.json"), PlanMode.Replace));
        Assert.True(r.Data!.Outcome == "applied", $"{r.Data.Message} {string.Join("; ", r.Data.VerifyProblems)}");
    }

    private IEnumerable<string> TempRules => _m.Firewall.Rules.Where(r => r.Name.StartsWith("NA-temp-")).Select(r => r.Name);

    [Fact]
    public void AnAllowIsRemovedAfterItsDeadline()
    {
        ApplyHome();
        string hosts = File.ReadAllText(_m.HostsPath!);
        var r = Svc().Allow(new AllowRequest("Example.com", TimeSpan.FromMinutes(30)));
        Assert.True(r.Data!.Outcome == "applied", $"{r.Data.Outcome}: {r.Data.Message} {string.Join("; ", r.Data.VerifyProblems)}");
        Assert.Equal(["example.com"], _lookedUp);
        Assert.Equal(["NA-temp-example-com"], TempRules); // the DNS rule is already gone
        Assert.Contains("192.0.2.7 example.com # wfpu", File.ReadAllText(_m.HostsPath!));

        Assert.Equal("nothing-to-do", Svc().Expire().Data!.Outcome);
        _now = _now.AddMinutes(31);
        var x = Svc().Expire();
        Assert.True(x.Data!.Outcome == "applied", $"{x.Data.Outcome}: {x.Data.Message}");
        Assert.Empty(TempRules);
        Assert.Equal(hosts, File.ReadAllText(_m.HostsPath!));
    }

    [Fact]
    public void DisallowRemovesEarlyAndAPinnedNameIsRefused()
    {
        ApplyHome();
        Svc().Allow(new AllowRequest("example.com", TimeSpan.FromHours(1), [80, 443], Addresses: ["192.0.2.9"]));
        Assert.Empty(_lookedUp);
        Assert.Equal("applied", Svc().Expire("example.com").Data!.Outcome);
        Assert.Empty(TempRules);
        Assert.Equal("refused", Svc().Allow(new AllowRequest("api.anthropic.com", TimeSpan.FromHours(1))).Data!.Outcome);
        Assert.Throws<ArgumentException>(() => Svc().Allow(new AllowRequest("https://example.com", TimeSpan.FromHours(1))));
    }

    [Fact]
    public void NsLookupAnswersAreParsedWithoutTheResolversAddress() =>
        Assert.Equal(["192.0.2.1", "192.0.2.2"], ApplyService.ParseNsLookup(
            "Server:  one.one.one.one\r\nAddress:  1.1.1.1\r\n\r\nName:    example.com\r\nAddresses:  192.0.2.1\r\n\t  192.0.2.2\r\n"));
}

