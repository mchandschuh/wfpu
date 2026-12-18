using System.Text;
using Wfpu.Apply;
using Wfpu.Compile;
using Wfpu.Config;
using Wfpu.Native;
using Wfpu.Plan;
using Wfpu.Query;
using Wfpu.Readers;

namespace Wfpu.Tests;

/// <summary>
/// A fake machine for apply: the writer edits an in-memory WFP snapshot the way BFE would, and the
/// live source reads it back. Nothing here calls fwpuclnt.dll.
/// </summary>
internal sealed class FakeMachine
{
    public WfpSnapshot Wfp { get; set; } = new() { Providers = [], Sublayers = [], Filters = [], Sessions = [] };
    public FakeFirewall Firewall { get; } = new();
    public FakeHyperV HyperV { get; } = new();
    /// <summary>A scratch hosts file, when a test applies the hosts scope.</summary>
    public string? HostsPath { get; set; }
    public List<WfpWritePlan> Executed { get; } = [];
    /// <summary>Drop this many added filters (simulates a write that does not verify).</summary>
    public int DropFilters { get; set; }
    /// <summary>Throw on Execute (simulates a failed, aborted transaction).</summary>
    public uint FailWith { get; set; }
    private ulong _id = 70000;

    public sealed class Writer(FakeMachine m) : IWfpWriter
    {
        public WfpWriteResult Execute(WfpWritePlan p)
        {
            if (m.FailWith != 0) throw new WfpWriteException("add filter \"x\"", m.FailWith);
            m.Executed.Add(p);
            var w = m.Wfp;
            var filters = w.Filters.Where(f => !p.DeleteFilters.Contains(f.Key)).ToList();
            var boot = w.BootTimeFilters.Where(f => !p.DeleteFilters.Contains(f.Key)).ToList();
            var sublayers = w.Sublayers.Where(s => !p.DeleteSublayers.Contains(s.Key)).ToList();
            var providers = w.Providers.Where(x => !(p.DeleteProvider && x.Key == Ownership.ProviderKey)).ToList();
            if (filters.Concat(boot).Any(f => f.ProviderKey == Ownership.ProviderKey) && p.DeleteProvider)
                throw new WfpWriteException("delete provider wfpu", 0x80320014); // FWP_E_IN_USE
            if (p.Provider is { } ps)
                providers.Add(new WfpProvider(Ownership.ProviderKey, "wfpu", ps.Persistent, null, Encoding.UTF8.GetString(ps.Data), ps.Data.Length));
            sublayers.AddRange(p.Sublayers.Select(s => new WfpSublayer(s.Key, s.Name, s.RequestedWeight, s.Persistent, Ownership.ProviderKey, "wfpu", true)));
            filters.AddRange(p.Filters.Skip(m.DropFilters).Select(s => Fx.LiveFilter(s, m._id++, managed: true)));
            m.Wfp = w with { Providers = providers, Sublayers = sublayers, Filters = filters, BootTimeFilters = boot };
            return new WfpWriteResult(p.DeleteFilters.Count, p.DeleteSublayers.Count, p.DeleteProvider, p.Provider is not null, p.Sublayers.Count, p.Filters.Count);
        }
    }

    public sealed class Live(FakeMachine m) : ILiveSource
    {
        public LiveSnapshot Read(WfpuConfig effective, IReadOnlyList<DesiredObject> desired, IReadOnlySet<string> scopes) =>
            new()
            {
                Wfp = m.Wfp, Firewall = m.Firewall.Read(), HyperV = m.HyperV.Read(HyperVReader.WslCreatorId),
                Hosts = m.HostsPath is { } h ? HostsFile.Read(h) : null,
            };
        public Ledger? Ledger() => Plan.Ledger.FromProvider(m.Wfp.Providers);
    }

    public sealed class Deadman : IDeadmanScheduler
    {
        public (string Exe, DateTimeOffset At)? Scheduled { get; private set; }
        public bool Fail { get; set; }
        public void Schedule(string exe, DateTimeOffset at, string workDir)
        {
            if (Fail) throw new InvalidOperationException("schtasks /Create failed (1): access denied");
            Scheduled = (exe, at);
        }
        public void Cancel() => Scheduled = null;
    }
}

public sealed class ApplyTests : IDisposable
{
    private static string Home => Fx.Example("home-lockdown.json");
    private readonly string _root = Path.Combine(Path.GetTempPath(), "wfpu-tests-" + Guid.NewGuid().ToString("N"));
    private readonly FakeMachine _m = new();
    private readonly FakeMachine.Deadman _deadman = new();
    private DateTimeOffset _now = new(2026, 12, 15, 12, 0, 0, TimeSpan.Zero);
    private bool _elevated = true;

    public void Dispose()
    {
        if (Directory.Exists(_root)) Directory.Delete(_root, recursive: true);
    }

    private StateStore Store => new(_root, secure: false);

    private ApplyService Svc() => new(new ConfigService(new FakeEnv(), new FakeMachine.Live(_m)), new FakeMachine.Live(_m), new FakeMachine.Writer(_m),
        _deadman, Store, () => _elevated, () => _now, () => _m.Wfp, binarySource: null, [new FirewallApplier(_m.Firewall)]);

    private static ApplyRequest Req(int? timeout = null, string? path = null) => new(path ?? Home, PlanMode.Replace, ["wfp", "link"], ConfirmTimeoutSeconds: timeout);

    // ------------------------------------------------------------------ marshalling

    [Fact]
    public unsafe void EveryCompiledFilterRoundTripsThroughTheNativeStruct()
    {
        var cfg = ConfigOps.Merge(Fx.Load("home-lockdown.json"), Fx.Load("merge-pin-gateway-mac.json"));
        var specs = Fx.Filters(Fx.Compile(cfg)).ToList();
        Assert.Contains(specs, s => s.Persistence == "boottime");
        Assert.Contains(specs, s => s.Conditions.Any(c => c.Value is WfpLuid));
        Assert.Contains(specs, s => s.Conditions.Any(c => c.Value is WfpMac));
        using var a = new NativeArena();
        var pk = a.Alloc<Guid>();
        *pk = Ownership.ProviderKey;
        var providers = new Dictionary<Guid, WfpProvider> { [Ownership.ProviderKey] = new(Ownership.ProviderKey, "wfpu", true, null) };
        var sublayers = new Dictionary<Guid, WfpSublayer>();
        foreach (var s in specs)
        {
            var native = WfpWriter.Build(a, s, pk);
            var back = WfpReader.Decode(native, providers, sublayers);
            Assert.Equal(s.Key, back.Key);
            Assert.Equal(s.Layer, back.Layer);
            Assert.Equal(s.Action, back.Action);
            Assert.Equal(s.Weight.ToString(System.Globalization.CultureInfo.InvariantCulture), back.Weight);
            Assert.Equal(s.Persistence, back.Persistence);
            Assert.Equal(Ownership.ProviderKey, back.ProviderKey);
            Assert.Equal(s.Conditions.Select(c => c.Display).Order(StringComparer.Ordinal),
                back.Conditions.Select(c => $"{c.Field}{c.Match}{c.Value}").Order(StringComparer.Ordinal));
        }
    }

    [Fact]
    public void UnsupportedMatchIsRejectedBeforeAnyWfpCall()
    {
        using var a = new NativeArena();
        var c = new WfpConditionSpec(Guid.NewGuid(), "IP_REMOTE_PORT", "!=", new WfpUInt16(1));
        Assert.Throws<InvalidOperationException>(() => WfpWriter.Condition(a, c));
    }

    // ------------------------------------------------------------------ record

    [Fact]
    public void AppliedRecordReadsBackWithAMatchingHash()
    {
        string canonical = AppliedRecord.Canonical(File.ReadAllText(Home));
        var (bytes, sha) = AppliedRecord.Build(canonical, "replace", "wfpu test", _now);
        var ledger = Ledger.Parse(Encoding.UTF8.GetString(bytes), "wfp-provider test");
        Assert.Equal(sha, ledger.Sha256);
        Assert.Equal(sha, ledger.ComputedSha256);
        Assert.Equal("replace", ledger.Mode);
        Assert.NotNull(ledger.AppliedConfig);
        Assert.True(bytes.Length < AppliedRecord.MaxBytes);
    }

    // ------------------------------------------------------------------ write plan

    [Fact]
    public void WritePlanDeletesOnlyWhatCarriesTheWfpuProvider()
    {
        var c = Fx.Load("home-lockdown.json");
        var hand = Fx.HandBuilt(c).Wfp!;
        var applied = Fx.AppliedWfp(c);
        var live = applied with { Filters = [.. applied.Filters, .. hand.Filters], Sublayers = [.. applied.Sublayers, .. hand.Sublayers] };
        var plan = WfpWritePlan.Replace(live, null, [], []);
        Assert.Equal(applied.Filters.Count + applied.BootTimeFilters.Count, plan.DeleteFilters.Count);
        Assert.DoesNotContain(plan.DeleteFilters, k => hand.Filters.Any(f => f.Key == k));
        Assert.DoesNotContain(plan.DeleteSublayers, k => hand.Sublayers.Any(s => s.Key == k));
        Assert.True(plan.DeleteProvider);
    }

    [Fact]
    public void ForeignFilterInsideAWfpuSublayerBlocksTheWrite()
    {
        var applied = Fx.AppliedWfp(Fx.Load("home-lockdown.json"));
        var stray = applied.Filters[0] with { Key = Guid.NewGuid(), ProviderKey = null, Provider = null, Name = "someone else's" };
        var ex = Assert.Throws<InvalidOperationException>(() => WfpWritePlan.Replace(applied with { Filters = [.. applied.Filters, stray] }, null, [], []));
        Assert.Contains("does not own", ex.Message);
    }

    // ------------------------------------------------------------------ flows

    [Fact]
    public void ApplyWritesEverythingInOneTransactionAndVerifies()
    {
        var r = Svc().Apply(Req());
        Assert.Equal(ExitCodes.Ok, r.ExitCode);
        Assert.Equal("applied", r.Data!.Outcome);
        Assert.Empty(r.Data.VerifyProblems);
        var p = Assert.Single(_m.Executed);
        Assert.True(p.Provider!.Persistent);
        Assert.Equal(p.Filters.Select(f => f.SublayerKey).Distinct().Order(), p.Sublayers.Select(s => s.Key).Order());
        Assert.Equal(4, p.Filters.Count(f => f.Persistence == "boottime"));
        Assert.True(File.Exists(Path.Combine(_root, "ledger.json")));
        Assert.Equal("replace", Ledger.FromProvider(_m.Wfp.Providers)!.Mode);

        // Applying the same file again is a no-op: no second transaction.
        var again = Svc().Apply(Req());
        Assert.Equal("unchanged", again.Data!.Outcome);
        Assert.Single(_m.Executed);
    }

    [Fact]
    public void DryRunAndCancelChangeNothing()
    {
        Assert.Equal("dry-run", Svc().Apply(Req() with { DryRun = true }).Data!.Outcome);
        var cancelled = Svc().Apply(Req(), _ => false);
        Assert.Equal("cancelled", cancelled.Data!.Outcome);
        Assert.Equal(ExitCodes.Blocked, cancelled.ExitCode);
        Assert.Empty(_m.Executed);
        Assert.False(Directory.Exists(Path.Combine(_root, "snapshots")));
    }

    [Fact]
    public void FailedTransactionChangesNothingAndSaysSo()
    {
        _m.FailWith = 0x80320009; // FWP_E_ALREADY_EXISTS
        var r = Svc().Apply(Req());
        Assert.Equal(ExitCodes.RolledBack, r.ExitCode);
        Assert.Contains("FWP_E_ALREADY_EXISTS", r.Data!.Message);
        Assert.Contains("nothing was changed", r.Data.Message);
        Assert.Empty(_m.Wfp.Filters);
    }

    [Fact]
    public void VerifyFailureRevertsToTheSnapshot()
    {
        _m.DropFilters = 1;
        var r = Svc().Apply(Req());
        Assert.Equal(ExitCodes.RolledBack, r.ExitCode);
        Assert.Equal("rolled-back", r.Data!.Outcome);
        Assert.NotEmpty(r.Data.VerifyProblems);
        // Nothing was applied before, so the revert removed every wfpu object.
        Assert.DoesNotContain(_m.Wfp.Providers, p => p.Key == Ownership.ProviderKey);
        Assert.DoesNotContain(_m.Wfp.Filters, f => f.Managed);
        Assert.Empty(_m.Wfp.Sublayers);
    }

    [Fact]
    public void ConfirmTimeoutSchedulesTheDeadmanAndConfirmCancelsIt()
    {
        var r = Svc().Apply(Req(timeout: 120));
        Assert.Equal("awaiting-confirm", r.Data!.Outcome);
        Assert.Equal(_now.AddSeconds(120), _deadman.Scheduled!.Value.At);
        Assert.NotNull(Store.Pending());

        // A second apply is refused while one is pending.
        Assert.Equal(ExitCodes.Blocked, Svc().Apply(Req()).ExitCode);

        var c = Svc().Confirm();
        Assert.Equal("confirmed", c.Data!.Outcome);
        Assert.Null(_deadman.Scheduled);
        Assert.Null(Store.Pending());
        Assert.Contains(_m.Wfp.Providers, p => p.Key == Ownership.ProviderKey); // applied state stays
    }

    // ------------------------------------------------------------------ apply requirements

    private string Marked(string apply)
    {
        string text = File.ReadAllText(Home);
        Directory.CreateDirectory(_root);
        string path = Path.Combine(_root, "marked.json");
        File.WriteAllText(path, text.Insert(text.IndexOf('{') + 1, $"\"apply\": {apply},"));
        return path;
    }

    [Fact]
    public void FileThatRequiresAConfirmTimeoutIsRefusedWithoutOne()
    {
        string path = Marked("""{ "requireConfirmTimeout": true }""");
        var r = Svc().Apply(Req(path: path));
        Assert.Equal("refused", r.Data!.Outcome);
        Assert.Equal(ExitCodes.Usage, r.ExitCode);
        Assert.Contains("--confirm-timeout", r.Data.Message);
        Assert.Empty(_m.Executed);

        Assert.Equal("dry-run", Svc().Apply(Req(path: path) with { DryRun = true }).Data!.Outcome);
        Assert.Equal("awaiting-confirm", Svc().Apply(Req(timeout: 60, path: path)).Data!.Outcome);
        Svc().Confirm();
        // Taking it out again closes things: no timeout is asked for.
        Assert.DoesNotContain("--confirm-timeout", Svc().Apply(Req(path: path) with { Mode = PlanMode.Remove }).Data!.Message ?? "");
    }

    [Fact]
    public void FileThatRequiresACaptureStartsItBeforeTheFirstWrite()
    {
        string path = Marked("""{ "requireConfirmTimeout": true, "monitor": true }""");
        Assert.Equal(ExitCodes.Blocked, Svc().Apply(Req(timeout: 60, path: path)).ExitCode);              // no capture service
        Assert.Equal(ExitCodes.Usage, Svc().Apply(Req(timeout: 3601, path: path) with { StartCapture = _ => null }).ExitCode);

        var busy = Svc().Apply(Req(timeout: 60, path: path) with { StartCapture = _ => "pktmon is busy" });
        Assert.Equal("refused", busy.Data!.Outcome);
        Assert.Contains("pktmon is busy", busy.Data.Message);
        Assert.Empty(_m.Executed);

        int asked = 0;
        var r = Svc().Apply(Req(timeout: 60, path: path) with { StartCapture = s => { asked = s; Assert.Empty(_m.Executed); return null; } });
        Assert.Equal("awaiting-confirm", r.Data!.Outcome);
        Assert.Equal(60, asked);
    }

    [Fact]
    public void ApplyRequirementsAreParsedAndNeverMerged()
    {
        Assert.Equal(new ApplyRequirements(true, true),
            ConfigParser.Parse("""{ "schemaVersion": 1, "apply": { "requireConfirmTimeout": true, "monitor": true } }""", false).Config!.Apply);
        Assert.False(ConfigParser.Parse("""{ "schemaVersion": 1, "apply": { "monitor": true } }""", false).Ok);
        Assert.False(ConfigParser.Parse("""{ "schemaVersion": 1, "apply": { "other": true } }""", false).Ok);
        Assert.True(ConfigParser.Parse("""{ "schemaVersion": 1, "apply": { "requireConfirmTimeout": true } }""", removeProfile: true).Ok);
        Assert.DoesNotContain("apply", ConfigJson.Merge("""{ "schemaVersion": 1 }""", """{ "schemaVersion": 1, "apply": { "requireConfirmTimeout": true } }"""));
    }

    [Fact]
    public void DeadmanRevertsOnlyAfterTheDeadline()
    {
        Svc().Apply(Req(timeout: 120));
        Assert.Equal("nothing-to-do", Svc().Revert(deadman: true).Data!.Outcome); // too early
        Assert.Contains(_m.Wfp.Providers, p => p.Key == Ownership.ProviderKey);

        _now = _now.AddSeconds(121);
        var r = Svc().Revert(deadman: true);
        Assert.Equal("reverted", r.Data!.Outcome);
        Assert.DoesNotContain(_m.Wfp.Providers, p => p.Key == Ownership.ProviderKey);
        Assert.Null(Store.Pending());

        // Once reverted (or confirmed), a late dead-man run does nothing.
        Assert.Equal("nothing-to-do", Svc().Revert(deadman: true).Data!.Outcome);
    }

    [Fact]
    public void RevertIfPendingActsOnlyWhileAnApplyIsUnconfirmed()
    {
        // An apply without --confirm-timeout is left alone.
        Svc().Apply(Req());
        var r = Svc().Revert(ifPending: true);
        Assert.Equal("nothing-to-do", r.Data!.Outcome);
        Assert.Equal(ExitCodes.Ok, r.ExitCode);
        Assert.Contains(_m.Wfp.Providers, p => p.Key == Ownership.ProviderKey);

        // While one is pending it reverts, without waiting for the deadline.
        Svc().Revert();
        Svc().Apply(Req(timeout: 120));
        Assert.Equal("reverted", Svc().Revert(ifPending: true).Data!.Outcome);
        Assert.DoesNotContain(_m.Wfp.Providers, p => p.Key == Ownership.ProviderKey);
        Assert.Null(Store.Pending());
        Assert.Null(_deadman.Scheduled);

        // After the dead-man task, or after confirm, there is nothing left to do.
        Assert.Equal("nothing-to-do", Svc().Revert(ifPending: true).Data!.Outcome);
        Svc().Apply(Req(timeout: 120));
        Svc().Confirm();
        Assert.Equal("nothing-to-do", Svc().Revert(ifPending: true).Data!.Outcome);
        Assert.Contains(_m.Wfp.Providers, p => p.Key == Ownership.ProviderKey);
    }

    [Fact]
    public void RevertGoesBackToThePreviouslyAppliedConfig()
    {
        Svc().Apply(Req());
        var first = Ledger.FromProvider(_m.Wfp.Providers)!.Sha256;

        // A second, different config (claude rule removed) applied with a dead-man switch...
        string second = Path.Combine(_root, "second.json");
        Directory.CreateDirectory(_root);
        var node = System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllText(Home))!;
        var rules = node["rules"]!.AsArray();
        rules.RemoveAt(rules.Count - 1);
        File.WriteAllText(second, node.ToJsonString());
        Assert.Equal("awaiting-confirm", Svc().Apply(Req(timeout: 60, path: second)).Data!.Outcome);
        Assert.NotEqual(first, Ledger.FromProvider(_m.Wfp.Providers)!.Sha256);

        // ...is reverted to the first.
        var r = Svc().Revert();
        Assert.Equal("reverted", r.Data!.Outcome);
        var back = Ledger.FromProvider(_m.Wfp.Providers)!;
        Assert.Equal("revert", back.Mode);
        Assert.Equal(first, back.Sha256);
        Assert.Equal(ExitCodes.Ok, new ConfigService(new FakeEnv(), new FakeMachine.Live(_m)).Test(new PlanRequest(Home, PlanMode.Replace, ["wfp", "link"])).ExitCode);
    }

    [Fact]
    public void UnschedulableDeadmanUndoesTheApply()
    {
        _deadman.Fail = true;
        var r = Svc().Apply(Req(timeout: 60));
        Assert.Equal(ExitCodes.RolledBack, r.ExitCode);
        Assert.Contains("dead-man", r.Data!.Message);
        Assert.DoesNotContain(_m.Wfp.Providers, p => p.Key == Ownership.ProviderKey);
        Assert.Null(Store.Pending());
    }

    [Fact]
    public void RemoveAllDeletesEveryWfpuObjectAndKeepsForeignOnes()
    {
        var c = Fx.Load("home-lockdown.json");
        _m.Wfp = Fx.HandBuilt(c).Wfp!;
        int hand = _m.Wfp.Filters.Count;
        Svc().Apply(Req());
        var r = Svc().RemoveAll();
        Assert.Equal("removed", r.Data!.Outcome);
        Assert.Equal(hand, _m.Wfp.Filters.Count);
        Assert.DoesNotContain(_m.Wfp.Filters, f => f.Managed);
        Assert.False(File.Exists(Path.Combine(_root, "ledger.json")));
        Assert.Equal("nothing-to-do", Svc().RemoveAll().Data!.Outcome);
    }

    // ------------------------------------------------------------------ merge / remove

    private string Write(string name, string json)
    {
        Directory.CreateDirectory(_root);
        string path = Path.Combine(_root, name);
        File.WriteAllText(path, json);
        return path;
    }

    private static ApplyRequest Mode(PlanMode mode, string path) => new(path, mode, ["wfp", "link"]);

    private const string LabSet = """
        { "schemaVersion": 1,
          "addressSets": { "lab": ["192.168.50.10"] },
          "rules": [ { "id": "lab-https", "action": "allow", "direction": "outbound", "interface": "wifi",
                       "protocol": "tcp", "remote": "@lab", "remotePort": 443 } ] }
        """;

    [Fact]
    public void MergingARuleSetAndRemovingItWithTheSameFileRestoresTheOriginal()
    {
        Svc().Apply(Req());
        var original = Ledger.FromProvider(_m.Wfp.Providers)!.Sha256;
        int filters = _m.Wfp.Filters.Count;
        string set = Write("lab.json", LabSet);

        var merged = Svc().Apply(Mode(PlanMode.Merge, set));
        Assert.Equal("applied", merged.Data!.Outcome);
        Assert.Empty(merged.Data.VerifyProblems);
        Assert.Equal("merge", merged.Data.Plan!.Mode);
        Assert.True(_m.Wfp.Filters.Count > filters);
        Assert.Equal("merge", Ledger.FromProvider(_m.Wfp.Providers)!.Mode);
        Assert.Equal("unchanged", Svc().Apply(Mode(PlanMode.Merge, set)).Data!.Outcome);

        var removed = Svc().Apply(Mode(PlanMode.Remove, set));
        Assert.Equal("applied", removed.Data!.Outcome);
        Assert.Equal(filters, _m.Wfp.Filters.Count);
        Assert.Equal(original, Ledger.FromProvider(_m.Wfp.Providers)!.Sha256);
        Assert.Equal("unchanged", Svc().Apply(Mode(PlanMode.Remove, set)).Data!.Outcome);
    }

    [Fact]
    public void MergeAndRemoveNeedAnAppliedConfig()
    {
        string set = Write("lab.json", LabSet);
        foreach (var mode in new[] { PlanMode.Merge, PlanMode.Remove })
        {
            var r = Svc().Apply(Mode(mode, set));
            Assert.Equal("refused", r.Data!.Outcome);
            Assert.Contains("--mode replace first", r.Data.Message);
        }
        Assert.Empty(_m.Executed);
    }

    [Fact]
    public void RemoveRefusesToRelaxTheBaselineOrLeaveADanglingReference()
    {
        Svc().Apply(Req());
        foreach (var json in new[]
                 {
                     """{ "schemaVersion": 1, "defaults": { "wfp": null } }""",
                     """{ "schemaVersion": 1, "link": { "wifi": null } }""",
                     """{ "schemaVersion": 1, "addressSets": { "anthropic-api": null } }""",
                 })
            Assert.Equal("refused", Svc().Apply(Mode(PlanMode.Remove, Write("r.json", json))).Data!.Outcome);
        Assert.Single(_m.Executed);
    }

    [Fact]
    public void ApplyRefusesWhatThisBuildDoesNotSupport()
    {
        Assert.Throws<ArgumentException>(() => Svc().Apply(Req() with { Scopes = ["wfp"] }));
        Assert.Throws<ArgumentException>(() => Svc().Apply(Req() with { Scopes = ["wfp", "link", "wlan"] }));
        Assert.Throws<ArgumentException>(() => Svc().Apply(Req(timeout: 5)));
        _elevated = false;
        Assert.Equal(ExitCodes.NeedsElevation, Svc().Apply(Req()).ExitCode);
        Assert.Equal(ExitCodes.NeedsElevation, Svc().Revert().ExitCode);
        Assert.Equal(ExitCodes.NeedsElevation, Svc().RemoveAll().ExitCode);
        Assert.Empty(_m.Executed);
    }

    [Fact]
    public void DeadmanTaskRunsAsSystemAndSurvivesAMissedDeadline()
    {
        string xml = SchtasksDeadman.TaskXml(@"C:\ProgramData\wfpu\bin\wfpu.exe", _now);
        var doc = System.Xml.Linq.XDocument.Parse(xml);
        System.Xml.Linq.XNamespace ns = "http://schemas.microsoft.com/windows/2004/02/mit/task";
        Assert.Equal("S-1-5-18", doc.Descendants(ns + "UserId").Single().Value);
        Assert.Equal("true", doc.Descendants(ns + "StartWhenAvailable").Single().Value);
        Assert.Equal("revert --deadman", doc.Descendants(ns + "Arguments").Single().Value);
        Assert.Equal(@"C:\ProgramData\wfpu\bin\wfpu.exe", doc.Descendants(ns + "Command").Single().Value);
    }

    [Fact]
    public void SnapshotsAreReadOnlyFromTheSnapshotsFolder()
    {
        Store.Secure();
        Assert.Throws<UnauthorizedAccessException>(() => Store.ReadSnapshot(Path.GetTempPath()));
    }
}
