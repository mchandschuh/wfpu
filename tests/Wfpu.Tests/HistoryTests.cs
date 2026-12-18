using System.Text.Json.Nodes;
using Wfpu.Apply;
using Wfpu.Cli;
using Wfpu.Plan;
using Wfpu.Query;

namespace Wfpu.Tests;

/// <summary>wfpu history: what each operation logs, and what is rebuilt from snapshots made before there was a log.</summary>
public sealed class HistoryTests : IDisposable
{
    private static string Home => Fx.Example("home-lockdown.json");
    private readonly string _root = Path.Combine(Path.GetTempPath(), "wfpu-tests-" + Guid.NewGuid().ToString("N"));
    private readonly FakeMachine _m = new();
    private readonly FakeMachine.Deadman _deadman = new();
    private DateTimeOffset _now = new(new DateTime(2026, 12, 15, 12, 0, 0, 900, DateTimeKind.Local));
    private bool _elevated = true;

    public void Dispose()
    {
        if (Directory.Exists(_root)) Directory.Delete(_root, recursive: true);
    }

    private string State => Path.Combine(_root, "state");
    private string Log => Path.Combine(State, "history.jsonl");

    private ApplyService Svc()
    {
        _now = _now.AddMinutes(1); // every operation at its own time
        return new(new ConfigService(new FakeEnv(), new FakeMachine.Live(_m)), new FakeMachine.Live(_m), new FakeMachine.Writer(_m),
            _deadman, new StateStore(State, secure: false), () => _elevated, () => _now, () => _m.Wfp, binarySource: null,
            [new FirewallApplier(_m.Firewall)], new FakeMachine.Deadman(), (_, _) => ["192.0.2.7"]);
    }

    private string Write(string name, string json)
    {
        Directory.CreateDirectory(_root);
        string path = Path.Combine(_root, name);
        File.WriteAllText(path, json);
        return path;
    }

    private string Lab() => Write("lab.json", """
        { "schemaVersion": 1,
          "addressSets": { "lab": ["192.168.50.10"] },
          "rules": [ { "id": "lab-https", "action": "allow", "direction": "outbound", "interface": "wifi",
                       "protocol": "tcp", "remote": "@lab", "remotePort": 443 } ] }
        """);

    private ApplyView Apply(PlanMode mode, string path, int? timeout = null)
    {
        var r = Svc().Apply(new ApplyRequest(path, mode, ["wfp", "link"], ConfirmTimeoutSeconds: timeout));
        Assert.Equal(ExitCodes.Ok, r.ExitCode);
        return r.Data!;
    }

    private IReadOnlyList<HistoryEntry> History() => Svc().History().Data!.Entries;

    private static string Row(HistoryEntry e) => $"{e.Operation} {e.Mode ?? "-"} {e.Outcome} {e.Later ?? "-"} {Path.GetFileName(e.File) ?? "-"}";

    [Fact]
    public void LogsTheFileModeTimeAndChangesOfEachApply()
    {
        string lab = Lab();
        Apply(PlanMode.Replace, Home);
        Apply(PlanMode.Merge, lab);
        var merged = _now;
        Apply(PlanMode.Remove, lab);

        var h = History();
        Assert.Equal(["apply remove applied - lab.json", "apply merge applied - lab.json", "apply replace applied - home-lockdown.json"], h.Select(Row));
        Assert.Equal(lab, h[1].File);
        Assert.Equal(merged, h[1].At);
        Assert.Equal(["+addressSets.lab", "+rules.lab-https"], h[1].Changes.Order(StringComparer.Ordinal));
        Assert.Equal(["-addressSets.lab", "-rules.lab-https"], h[0].Changes.Order(StringComparer.Ordinal));
        Assert.Equal(h[2].Sha256, h[0].Sha256);
        Assert.All(h, e => Assert.True(e.Recorded && e.Trigger == "user"));
    }

    [Fact]
    public void ConfirmAndRevertNameTheFileTheyActedOn()
    {
        string lab = Lab();
        Apply(PlanMode.Replace, Home, timeout: 120);
        Assert.Equal(Home, Svc().Confirm().Data!.File);                 // the result says it too, for the output
        Apply(PlanMode.Merge, lab, timeout: 120);
        var undone = Svc().Revert();
        Assert.Equal(lab, undone.Data!.File);
        var text = new StringWriter();
        Wfpu.Cli.Text.PlanRenderers.Apply(undone.Data, text);
        Assert.Contains($"undid:     {lab}", text.ToString());

        var h = History();
        Assert.Equal(
        [
            "revert - reverted - lab.json", "apply merge awaiting-confirm reverted lab.json",
            "confirm - confirmed - home-lockdown.json", "apply replace awaiting-confirm confirmed home-lockdown.json",
        ], h.Select(Row));
        Assert.Contains("-rules.lab-https", h[0].Changes);
        Assert.Equal("user", h[0].Trigger);
        Assert.Empty(h[2].Changes);
    }

    [Fact]
    public void TheDeadmanRevertIsMarkedAutomatic()
    {
        Apply(PlanMode.Replace, Home, timeout: 60);
        Svc().Revert(deadman: true);                                    // at the deadline
        Assert.Equal("confirm-timeout", History()[0].Trigger);
        Assert.Equal("reverted", History()[0].Outcome);
        Assert.Null(History()[0].Sha256);                               // nothing applied any more
    }

    [Fact]
    public void RemoveAllKeepsTheHistory()
    {
        Apply(PlanMode.Replace, Home);
        Svc().RemoveAll();
        Assert.Equal(["remove-all - removed - -", "apply replace applied - home-lockdown.json"], History().Select(Row));
        Assert.Contains("-rules.claude-https", History()[0].Changes);
    }

    [Fact]
    public void FailuresAreLoggedButNoOpsAndRefusalsAreNot()
    {
        Apply(PlanMode.Replace, Home);
        Assert.Equal("unchanged", Svc().Apply(new ApplyRequest(Home, PlanMode.Replace, ["wfp", "link"])).Data!.Outcome);
        Svc().Apply(new ApplyRequest(Lab(), PlanMode.Merge, ["wfp", "link"], DryRun: true));
        Svc().Apply(new ApplyRequest(Lab(), PlanMode.Merge, ["wfp", "link"]), _ => false);
        Svc().Confirm();
        Svc().Revert(ifPending: true);
        _elevated = false;
        Svc().Revert();
        Assert.Single(History());                                       // and reading needs no elevation
        _elevated = true;

        _m.FailWith = 5;
        Assert.Equal(ExitCodes.RolledBack, Svc().Apply(new ApplyRequest(Lab(), PlanMode.Merge, ["wfp", "link"])).ExitCode);
        var failed = History()[0];
        Assert.Equal("apply merge failed - lab.json", Row(failed));
        Assert.Empty(failed.Changes);
        Assert.NotNull(failed.Message);
    }

    [Fact]
    public void TemporaryAllowsShowTheDomainNotWfpusOwnFile()
    {
        Apply(PlanMode.Replace, Home);
        Assert.Equal(ExitCodes.Ok, Svc().Allow(new AllowRequest("example.com", TimeSpan.FromMinutes(5))).ExitCode);
        Svc().Expire("example.com");

        var h = History();
        // The name was looked up first, through a rule of its own.
        Assert.Equal(["expire", "allow", "expire", "allow", "apply"], h.Select(e => e.Operation));
        Assert.StartsWith("example.com until ", h[1].Detail);
        Assert.StartsWith("DNS lookup of example.com", h[3].Detail);
        Assert.Equal("example.com", h[0].Detail);
        Assert.All(h.Take(4), e => Assert.Null(e.File));
    }

    [Fact]
    public void OlderOperationsAreRebuiltFromSnapshotsWithoutAFileName()
    {
        string lab = Lab();
        Apply(PlanMode.Replace, Home);                                  // then reverted to "nothing applied"
        Svc().Revert();
        Apply(PlanMode.Replace, Home);
        Apply(PlanMode.Merge, lab);
        Svc().Revert();
        Apply(PlanMode.Merge, lab);
        Svc().RemoveAll();
        var logged = History();
        File.Delete(Log);

        var rebuilt = History();
        Assert.Equal(logged.Select(e => (e.Operation, e.At.ToUnixTimeSeconds())), rebuilt.Select(e => (e.Operation, e.At.ToUnixTimeSeconds())));
        Assert.All(rebuilt, e => Assert.True(!e.Recorded && e.File is null));
        Assert.Equal(
        [
            "remove-all - removed - -", "apply merge applied - -", "revert - reverted - -", "apply - applied reverted -",
            "apply replace applied - -", "revert - reverted - -", "apply replace applied reverted -",
        ], rebuilt.Select(Row));
        Assert.Contains("+rules.lab-https", rebuilt[1].Changes);
    }

    [Fact]
    public void ANewLogContinuesTheRebuiltEntriesWithoutRepeatingThem()
    {
        string lab = Lab();
        Apply(PlanMode.Replace, Home);
        Apply(PlanMode.Merge, lab);
        File.Delete(Log);                                               // wfpu is updated here
        Apply(PlanMode.Remove, lab);
        Svc().Revert();

        var h = History();
        Assert.Equal(["revert", "apply", "apply", "apply"], h.Select(e => e.Operation));
        Assert.Equal([true, true, false, false], h.Select(e => e.Recorded));
        Assert.Equal("lab.json", Path.GetFileName(h[0].File));
    }

    [Fact]
    public void ALoggedRevertToNothingIsNotRebuiltASecondTime()
    {
        Apply(PlanMode.Replace, Home);
        Svc().Revert();
        // The archived ledger's time is in its name, in whole seconds: make it differ from the logged one.
        string archive = Directory.GetFiles(State, "ledger.removed-*.json").Single();
        File.Move(archive, Path.Combine(State, $"ledger.removed-{_now.AddSeconds(-2):yyyyMMdd-HHmmss}.json"));
        Assert.Equal(["revert", "apply"], History().Select(e => e.Operation));
    }

    [Fact]
    public void AnApplyThatRolledItselfBackIsOneEntry()
    {
        Apply(PlanMode.Replace, Home);
        _m.DropFilters = 1;                                             // the write does not verify
        Svc().Apply(new ApplyRequest(Lab(), PlanMode.Merge, ["wfp", "link"]));
        _m.DropFilters = 0;
        var h = History();
        Assert.Equal(2, h.Count);
        Assert.Equal("lab.json", Path.GetFileName(h[0].File));
        Assert.StartsWith("roll", h[0].Outcome);
        Assert.Empty(h[0].Changes);
    }

    [Fact]
    public void ADamagedLineIsSkippedWithAWarningAndDoesNotSwallowTheNext()
    {
        Apply(PlanMode.Replace, Home);
        File.AppendAllText(Log, "{\"at\":\"2026-12-");                  // cut short by a crash
        Apply(PlanMode.Merge, Lab());
        var r = Svc().History();
        Assert.Equal(2, r.Data!.Total);
        Assert.Contains("line 2", Assert.Single(r.Warnings));
    }

    [Fact]
    public void AnUnwritableHistoryIsAWarningNotAFailedApply()
    {
        Directory.CreateDirectory(Log);                                 // a folder where the file should be
        var r = Svc().Apply(new ApplyRequest(Home, PlanMode.Replace, ["wfp", "link"]));
        Assert.Equal("applied", r.Data!.Outcome);
        Assert.Contains(r.Warnings, w => w.Contains("history.jsonl"));
    }

    [Fact]
    public void TheCommandPrintsATableDetailsAndJson()
    {
        string lab = Lab();
        Apply(PlanMode.Replace, Home);
        Apply(PlanMode.Merge, lab, timeout: 120);
        Svc().Revert();

        string Run(params string[] args)
        {
            var o = new StringWriter();
            Assert.Equal(0, Program.Run(["history", .. args], new FakeQueryService(), new FakeConfigService(), Svc(), o, TextWriter.Null));
            return o.ToString();
        }
        string text = Run();
        Assert.Contains("applied, reverted", text);
        Assert.Contains("undid " + lab, text);
        Assert.Contains("+1 rules", text);
        Assert.DoesNotContain("not recorded", text);
        Assert.Contains("+rules.lab-https", Run("--details"));
        Assert.Contains("Showing 1 of 3", Run("--limit", "1"));
        var data = JsonNode.Parse(Run("--json"))!["data"]!;
        Assert.Equal(3, (int)data["total"]!);
        Assert.Equal(lab, (string)data["entries"]![1]!["file"]!);
        Assert.Equal(ExitCodes.Usage, Program.Run(["history", "-n", "0"], new FakeQueryService(), new FakeConfigService(), Svc(), TextWriter.Null, TextWriter.Null));
    }
}
