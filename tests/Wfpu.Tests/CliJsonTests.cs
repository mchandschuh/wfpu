using System.CommandLine;
using System.Text.Json;
using Wfpu.Cli;
using Wfpu.Config;
using Wfpu.Plan;
using Wfpu.Query;
using Wfpu.Readers;

namespace Wfpu.Tests;

/// <summary>Canned data, so CLI tests never touch the machine.</summary>
internal sealed class FakeQueryService : IQueryService
{
    public Exception? Throw { get; set; }
    public List<string> Unavailable { get; } = [];

    private QueryResult<T> R<T>(string view, T data) where T : class
    {
        if (Throw is not null) throw Throw;
        return new QueryResult<T>(view, data, Unavailable, ["sample warning"], Unavailable.Count > 0 ? ExitCodes.Partial : ExitCodes.Ok);
    }

    private static readonly InterfaceInfo Wifi = new("Wi-Fi", "Example Wireless Adapter", 5, "0a1b2c3d-0000-4000-8000-00000000f1f1", "Wireless80211", "Up",
        "02-00-00-00-00-01", ["192.168.43.50/24"], ["192.168.43.1"], ["02-11-22-33-44-55"], ["192.168.43.1"], "Phone", "02-11-22-33-44-55", true);

    private static readonly WfpFilter Filter = new(70418, Guid.NewGuid(), "Claude HTTPS Out", null, "OUTBOUND_TRANSPORT_V4", "TP",
        "Hand IPv4 Guard", Guid.NewGuid(), 65534, "15", 1, "PERMIT", "volatile", [], null, null, false, 5,
        [new WfpCondition("IP_REMOTE_PORT", "==", "443", "UInt16")]);

    private static readonly FirewallProfile Public = new("Public", true, "Block", "Block", true);

    public QueryResult<SummaryView> Summary() => R("summary", new SummaryView(
        new PolicySummary(0, 0),
        new WfpSummary(22, new Dictionary<string, int> { ["L2"] = 8 }, new Dictionary<string, int> { ["volatile"] = 22 }, 0, 22, ["PID 4242 powershell.exe"]),
        [Wifi], new FirewallSummary([Public], 1, 2), new WlanSummary(["HomeWiFi"], true), new NamesSummary(4, 1),
        new HyperVSetting("{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}", "True", "Block", "Block", "True", "True"),
        [new AuditSubcategory("Filtering Platform Connection", "success,failure", null)]));

    public QueryResult<InterfacesView> Interfaces() => R("interfaces", new InterfacesView([new InterfaceCoverage(Wifi, 8, 14)]));
    public QueryResult<FiltersView> Filters(FilterQuery query) => R("filters", new FiltersView("L2, IP, TP, FWD layers", 1, 900, [Filter]));
    public QueryResult<SublayersView> Sublayers() => R("sublayers", new SublayersView([new SublayerInfo(Guid.NewGuid(), "Hand IPv4 Guard", 65534, false, null, false, 14)]));
    public QueryResult<SessionsView> Sessions() => R("sessions", new SessionsView(
        [new WfpSession(Guid.NewGuid(), "s", null, 4242, "powershell.exe", "u", null, true, false)],
        [new ProviderlessFilterGroup("Hand IPv4 Guard", 14, ["OUTBOUND_TRANSPORT_V4"], ["Claude HTTPS Out"])]));
    public QueryResult<FirewallView> Firewall(FirewallQuery query) => R("firewall", new FirewallView([Public], new FirewallStats(525, 3, 1, 2, 0, 522, 0), query.All,
        [new FirewallRule("NA Claude HTTPS", null, true, "out", "Allow", @"C:\Program Files\claude\claude.exe", null, "tcp", "*", "443", "*", "160.79.104.10", null, "All", "All", ["x"], false)]));
    public QueryResult<WlanView> Wlan() => R("wlan", new WlanView([], [new WlanFilter("user-deny", "", "infrastructure")], true, [new WlanProfileReach("HomeWiFi", true)]));
    public QueryResult<NamesView> Names() => R("names", new NamesView("hosts", [new HostsEntry(23, "160.79.104.10", ["api.anthropic.com"], false)], [new DnsServers("Wi-Fi", 5, ["192.168.43.1"])]));
    public QueryResult<WslView> Wsl(WslQuery query) => R("wsl", new WslView(true, [new HyperVCreator("{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}", "WSL")], null, [], query.AllRules,
        new WslConfigFile(@"C:\Users\x\.wslconfig", false, null)));
    public QueryResult<AuditInfo> Audit() => R("audit", new AuditInfo([new AuditSubcategory("Filtering Platform Packet Drop", "success,failure", null)], "128", "overwrite as needed", null, "not found"));

    public QueryResult<AppliedView> Applied() => R("applied", new AppliedView("wfp-provider {00000000-0000-0000-0000-000000000000}", "2026-01-01T00:00:00Z", "replace", "wfpu 0.1.0",
        "example", "00", true, 0, true, true, new Dictionary<string, int> { ["wfp-filter (persistent)"] = 4 }, null));
}

/// <summary>Canned validate/plan/test results.</summary>
internal sealed class FakeConfigService : IConfigService
{
    public List<PlanRequest> Requests { get; } = [];

    private static readonly ConfigDiagnostic Warn = new(DiagnosticSeverity.Warning, "dhcp-pinned", "$.rules[2]", "pinned");

    public QueryResult<ValidateView> Validate(ValidateRequest r) => new("validate",
        new ValidateView(r.Path, "replace", "none", true, 0, 1, [Warn], [new ResolvedInterface("wifi", "Wi-Fi", 5, "g", "Up")],
            new Dictionary<string, int> { ["wfp-filter"] = 24 }), [], [], ExitCodes.Ok);

    public QueryResult<PlanView> Plan(PlanRequest r)
    {
        Requests.Add(r);
        return new("plan", View(r, null), [], [], ExitCodes.Ok);
    }

    public QueryResult<PlanView> Test(PlanRequest r) => new("test", View(r, false), [], [], ExitCodes.Ok);

    private static PlanView View(PlanRequest r, bool? drift) => new(r.Path, r.Mode.ToString().ToLowerInvariant(), ["wfp"], "none", "x", true, [Warn],
        [new ResolvedInterface("wifi", "Wi-Fi", 5, "g", "Up")], new PlanCounts(1, 0, 0, 1, 0),
        [
            new PlanAction("wfp", PlanActions.Create, "wfp-filter", "k1", "rules.a", "ip-out PERMIT", null, "#70412 \"Claude IP\"", true),
            new PlanAction("wfp", PlanActions.Unchanged, "wfp-filter", "k2", "rules.a", "tp-out PERMIT", null, null, true),
        ],
        [new ForeignObject("wfp", "wfp-filter", "x", "#70500", null, null)], drift);
}

public class CliJsonTests
{
    private static (int Code, string Out, string Err) Run(IQueryService q, params string[] args)
    {
        var o = new StringWriter();
        var e = new StringWriter();
        int code = Program.Run(args, q, new FakeConfigService(), FakeApplier(), o, e);
        return (code, o.ToString(), e.ToString());
    }

    /// <summary>
    /// apply/confirm/revert/remove-all against a fake machine and a temp state folder: CLI tests must never
    /// reach WFP, even when the test run is elevated (Test-Wfpu.ps1 runs dotnet test elevated).
    /// </summary>
    private static Wfpu.Apply.ApplyService FakeApplier()
    {
        var m = new FakeMachine();
        var live = new FakeMachine.Live(m);
        var store = new Wfpu.Apply.StateStore(Path.Combine(Path.GetTempPath(), "wfpu-cli-tests", Guid.NewGuid().ToString("N")), secure: false);
        return new Wfpu.Apply.ApplyService(new ConfigService(new FakeEnv(), live), live, new FakeMachine.Writer(m), new FakeMachine.Deadman(), store,
            () => true, () => DateTimeOffset.Now, () => m.Wfp, binarySource: null);
    }

    /// <summary>Every leaf command in the tree, as its path ("query summary", "version", ...).</summary>
    public static TheoryData<string> AllCommands()
    {
        var data = new TheoryData<string>();
        var root = Program.BuildRoot(new FakeQueryService(), TextWriter.Null, TextWriter.Null);
        void Walk(Command c)
        {
            if (c.Subcommands.Count == 0) data.Add(Program.CommandPath(c));
            foreach (var s in c.Subcommands) Walk(s);
        }
        Walk(root);
        return data;
    }

    private static JsonElement SingleEnvelope(string stdout)
    {
        // Exactly one JSON document and nothing else on stdout.
        var reader = new Utf8JsonReader(System.Text.Encoding.UTF8.GetBytes(stdout), new JsonReaderOptions { AllowTrailingCommas = false });
        using var doc = JsonDocument.ParseValue(ref reader);
        Assert.True(string.IsNullOrWhiteSpace(stdout[(int)reader.BytesConsumed..]), "extra output after the JSON envelope");
        return doc.RootElement.Clone();
    }

    /// <summary>Required arguments for commands that take them.</summary>
    private static string[] SampleArgs(string command) => command switch
    {
        "validate" or "test" => ["config.json"],
        "plan" => ["config.json", "--mode", "replace"],
        "apply" => ["config.json", "--mode", "replace", "--yes"],
        "remove-all" => ["--yes-i-am-sure"],
        "allow" or "disallow" => ["example.com"],
        "monitor report" => ["capture.pcapng"],
        _ => [],
    };

    [Fact]
    public void CommandTreeIsNotEmpty() => Assert.True(AllCommands().Count >= 19);

    [Theory]
    [MemberData(nameof(AllCommands))]
    public void EveryCommandEmitsOneEnvelopeWithJson(string command)
    {
        var (code, stdout, stderr) = Run(new FakeQueryService(), [.. command.Split(' '), .. SampleArgs(command), "--json"]);
        var env = SingleEnvelope(stdout);
        Assert.Equal(WfpuJson.SchemaVersion, env.GetProperty("schemaVersion").GetInt32());
        Assert.Equal(command, env.GetProperty("command").GetString());
        Assert.Equal(code, env.GetProperty("exitCode").GetInt32());
        Assert.False(string.IsNullOrEmpty(env.GetProperty("version").GetString()));
        foreach (var p in new[] { "generatedAt", "elevated", "ok", "unavailable", "warnings", "data", "error" })
            Assert.True(env.TryGetProperty(p, out _), $"missing '{p}'");
        bool ok = env.GetProperty("ok").GetBoolean();
        Assert.Equal(ok, env.GetProperty("error").ValueKind == JsonValueKind.Null);
        if (ok) Assert.NotEqual(JsonValueKind.Null, env.GetProperty("data").ValueKind);
        else Assert.Equal("not_implemented", env.GetProperty("error").GetProperty("code").GetString());
        Assert.Equal("", stderr);
    }

    [Theory]
    [MemberData(nameof(AllCommands))]
    public void EveryCommandAlsoRendersText(string command)
    {
        var (code, stdout, stderr) = Run(new FakeQueryService(), [.. command.Split(' '), .. SampleArgs(command)]);
        Assert.True(code is ExitCodes.Ok or ExitCodes.Usage || command == "allow" && code == ExitCodes.Blocked, $"exit {code}"); // allow: no applied config
        Assert.False(stdout.TrimStart().StartsWith('{'), "text mode must not emit JSON");
        Assert.True(stdout.Length > 0 || stderr.Length > 0);
    }

    [Fact]
    public void JsonFlagWorksBeforeTheCommand()
    {
        var (_, stdout, _) = Run(new FakeQueryService(), "--json", "query", "sessions");
        Assert.Equal("query sessions", SingleEnvelope(stdout).GetProperty("command").GetString());
    }

    [Fact]
    public void SummaryDataIsCamelCaseAndTyped()
    {
        var (code, stdout, _) = Run(new FakeQueryService(), "query", "summary", "--json");
        var data = SingleEnvelope(stdout).GetProperty("data");
        Assert.Equal(0, code);
        Assert.Equal(22, data.GetProperty("wfp").GetProperty("providerlessVolatile").GetInt32());
        Assert.Equal(8, data.GetProperty("wfp").GetProperty("byKind").GetProperty("L2").GetInt32());
        Assert.Equal("Wi-Fi", data.GetProperty("interfaces")[0].GetProperty("alias").GetString());
    }

    [Theory]
    [InlineData("query", "filters", "--persistence", "sometimes", "--json")]
    [InlineData("query", "firewall", "--direction", "sideways", "--json")]
    [InlineData("query", "nonsense", "--json")]
    [InlineData("--json")]
    [InlineData("plan", "config.json", "--json")]
    [InlineData("plan", "config.json", "--mode", "append", "--json")]
    [InlineData("validate", "--json")]
    public void UsageErrorsAreEnvelopesWithExit2(params string[] args)
    {
        var (code, stdout, stderr) = Run(new FakeQueryService(), args);
        var env = SingleEnvelope(stdout);
        Assert.Equal(ExitCodes.Usage, code);
        Assert.False(env.GetProperty("ok").GetBoolean());
        Assert.Equal("usage", env.GetProperty("error").GetProperty("code").GetString());
        Assert.Equal("", stderr);
    }

    [Fact]
    public void UsageErrorsWithoutJsonGoToStderr()
    {
        var (code, stdout, stderr) = Run(new FakeQueryService(), "query", "filters", "--persistence", "sometimes");
        Assert.Equal(ExitCodes.Usage, code);
        Assert.Equal("", stdout);
        Assert.Contains("error:", stderr);
    }

    [Fact]
    public void ArgumentExceptionIsUsageEnvelope()
    {
        var q = new FakeQueryService { Throw = new ArgumentException("unknown interface 'nope'") };
        var (code, stdout, _) = Run(q, "query", "filters", "--interface", "nope", "--json");
        var env = SingleEnvelope(stdout);
        Assert.Equal(ExitCodes.Usage, code);
        Assert.Equal("unknown interface 'nope'", env.GetProperty("error").GetProperty("message").GetString());
    }

    [Fact]
    public void UnexpectedExceptionIsInternalEnvelope()
    {
        var q = new FakeQueryService { Throw = new InvalidCastException("boom") };
        var (code, stdout, _) = Run(q, "query", "summary", "--json");
        var env = SingleEnvelope(stdout);
        Assert.Equal(ExitCodes.InternalError, code);
        Assert.Equal("internal", env.GetProperty("error").GetProperty("code").GetString());
    }

    [Fact]
    public void PartialResultCarriesUnavailableAndExit7()
    {
        var q = new FakeQueryService();
        q.Unavailable.Add("WFP: needs elevation");
        var (code, stdout, _) = Run(q, "query", "summary", "--json");
        var env = SingleEnvelope(stdout);
        Assert.Equal(ExitCodes.Partial, code);
        Assert.True(env.GetProperty("ok").GetBoolean());
        Assert.Equal("WFP: needs elevation", env.GetProperty("unavailable")[0].GetString());
    }

    [Theory]
    [InlineData("query filters --persistence volatile --interface 5 --all-layers --json")]
    [InlineData("query firewall --all --direction out --program claude")]
    [InlineData("query wsl --all-rules")]
    [InlineData("--json query sessions")]
    [InlineData("version --json")]
    [InlineData("validate x.json --mode remove --base y.json --json")]
    [InlineData("plan x.json --mode merge --scope wfp,firewall --base y.json --exit-code --all")]
    [InlineData("test x.json --scope wlan --allow-missing-interfaces")]
    public void ValidCommandLinesParse(string args) =>
        Assert.Empty(Program.BuildRoot(new FakeQueryService(), TextWriter.Null, TextWriter.Null).Parse(args.Split(' ')).Errors);
}

public class CliPlanTests
{
    private static (int Code, string Out) Run(FakeConfigService c, params string[] args)
    {
        var o = new StringWriter();
        int code = Program.Run(args, new FakeQueryService(), c, o, new StringWriter());
        return (code, o.ToString());
    }

    [Fact]
    public void PlanPassesModeScopesAndBase()
    {
        var c = new FakeConfigService();
        Run(c, "plan", "f.json", "--mode", "merge", "--scope", "wfp, firewall", "--base", "b.json", "--exit-code");
        var r = Assert.Single(c.Requests);
        Assert.Equal(PlanMode.Merge, r.Mode);
        Assert.Equal(["wfp", "firewall"], r.Scopes);
        Assert.Equal("b.json", r.BasePath);
        Assert.True(r.ExitCodeOnChange);
    }

    [Fact]
    public void PlanTextHidesUnchangedUnlessAll()
    {
        var (_, text) = Run(new FakeConfigService(), "plan", "f.json", "--mode", "replace");
        Assert.Contains("ip-out PERMIT", text);
        Assert.DoesNotContain("tp-out PERMIT", text);
        Assert.Contains("replaces foreign #70412", text);
        Assert.Contains("nothing was changed", text);
        var (_, all) = Run(new FakeConfigService(), "plan", "f.json", "--mode", "replace", "--all");
        Assert.Contains("tp-out PERMIT", all);
    }

    [Fact]
    public void PlanJsonCarriesActions()
    {
        var (_, json) = Run(new FakeConfigService(), "plan", "f.json", "--mode", "remove", "--json");
        using var doc = JsonDocument.Parse(json);
        var data = doc.RootElement.GetProperty("data");
        Assert.Equal("remove", data.GetProperty("mode").GetString());
        Assert.Equal("create", data.GetProperty("actions")[0].GetProperty("action").GetString());
        Assert.Equal("warning", data.GetProperty("diagnostics")[0].GetProperty("severity").GetString());
    }
}

public class LibraryApiTests
{
    [Fact]
    public void NativeInteropIsNotPublic()
    {
        var leaked = typeof(QueryService).Assembly.GetExportedTypes()
            .Where(t => t.Namespace == "Wfpu.Native" || t.Name.StartsWith("FWP", StringComparison.Ordinal))
            .Select(t => t.FullName).ToList();
        Assert.Empty(leaked);
    }

    [Fact]
    public void PublicSurfaceIncludesQueryServiceAndReaders()
    {
        var exported = typeof(QueryService).Assembly.GetExportedTypes().Select(t => t.FullName).ToHashSet();
        foreach (var name in new[]
        {
            "Wfpu.Query.IQueryService", "Wfpu.Query.QueryService", "Wfpu.Query.QueryResult`1", "Wfpu.Query.WfpuJson",
            "Wfpu.Query.JsonEnvelope", "Wfpu.Query.ExitCodes", "Wfpu.Readers.WfpSnapshot", "Wfpu.Readers.FirewallReader",
            "Wfpu.Readers.WlanReader", "Wfpu.Readers.HyperVReader", "Wfpu.Readers.InterfaceReader", "Wfpu.Ownership",
            "Wfpu.Config.ConfigParser", "Wfpu.Config.ConfigValidator", "Wfpu.Config.ConfigOps", "Wfpu.Compile.Compiler",
            "Wfpu.Plan.Planner", "Wfpu.Plan.IConfigService", "Wfpu.Plan.ConfigService",
        })
            Assert.Contains(name, exported);
    }

    [Fact]
    public void CoreHasNoThirdPartyDependencies()
    {
        var refs = typeof(QueryService).Assembly.GetReferencedAssemblies().Select(a => a.Name!).ToList();
        Assert.DoesNotContain(refs, n => n.StartsWith("System.CommandLine", StringComparison.Ordinal));
        Assert.All(refs, n => Assert.True(n.StartsWith("System", StringComparison.Ordinal) || n.StartsWith("Microsoft", StringComparison.Ordinal) || n == "netstandard", n));
    }

    [Fact]
    public void EnvelopeRoundTrips()
    {
        var r = new QueryResult<NamesSummary>("names", new NamesSummary(4, 1), [], [], ExitCodes.Ok);
        string json = WfpuJson.Serialize(WfpuJson.Envelope("query names", r));
        var back = WfpuJson.Deserialize(json)!;
        Assert.Equal("query names", back.Command);
        Assert.Equal(WfpuJson.SchemaVersion, back.SchemaVersion);
        Assert.True(back.Ok);
        Assert.Equal(4, ((JsonElement)back.Data!).GetProperty("pins").GetInt32());
    }
}

public class CandidateOwnerTests
{
    private static WfpSession S(uint pid, string proc, string user, string name, bool dynamic = true, bool kernel = false) =>
        new(Guid.NewGuid(), name, null, pid, proc, user, null, dynamic, kernel);

    [Fact]
    public void ExcludesServiceSessionsAndDuplicatesPids()
    {
        // Typical dynamic sessions on a locked-down machine, plus noise.
        var sessions = new[]
        {
            S(5620, "svchost.exe", @"NT AUTHORITY\LOCAL SERVICE", "Windows Defender Firewall Dynamic Session"),
            S(5620, "svchost.exe", @"NT AUTHORITY\LOCAL SERVICE", "Modern Network Isolation Diagnostics Bfe Session"),
            S(6368, "svchost.exe", @"NT AUTHORITY\SYSTEM", "Teredo Callback Session"),
            S(4242, "powershell.exe", @"HOST\user", ""),
            S(4242, "powershell.exe", @"HOST\user", "second handle"),
            S(4, "System", "", "kernel", kernel: true),
            S(999, "x.exe", "u", "not dynamic", dynamic: false),
        };
        var owners = QueryService.CandidateOwners(sessions);
        Assert.Equal([4242u], owners.Select(o => o.ProcessId));
    }
}
