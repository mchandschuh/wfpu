using Wfpu.Apply;
using Wfpu.Monitor;
using Wfpu.Query;

namespace Wfpu.Tests;

public sealed class MonitorTests : IDisposable
{
    /// <summary>Stands in for pktmon.exe: records calls and writes the files the real one would.</summary>
    private sealed class FakePktmon : IPktmon
    {
        public List<string> Calls { get; } = [];
        public string Status { get; set; } = "Packet Monitor is not running.";
        public string FilterList { get; set; } = "Packet Filters:\n    None";
        public string? Fail { get; set; }

        private sealed class Ended : IPktmonStream
        {
            public Task<int> Exited { get; } = Task.FromResult(0);
            public void Dispose() { }
        }

        public IPktmonStream Stream(string[] args, Action<string> line, Action<string> error)
        {
            Calls.Add(string.Join(' ', args));
            line("packet 1");
            line("packet 2");
            return new Ended();
        }

        public (int ExitCode, string Output) Run(params string[] args)
        {
            string line = string.Join(' ', args);
            Calls.Add(line);
            if (Fail is not null && line.StartsWith(Fail, StringComparison.Ordinal)) return (1, "boom");
            if (args[0] == "status") return (0, Status);
            if (line == "filter list") return (0, FilterList);
            if (args[0] == "start")
            {
                File.WriteAllText(args[Array.IndexOf(args, "--file-name") + 1], "etl");
                if (Fail == "stop") Status = "Running.";
            }
            if (args[0] == "etl2pcap") File.WriteAllText(args[3], "pcapng");
            return (0, "");
        }
    }

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "wfpu-monitor-tests", Guid.NewGuid().ToString("N"));
    private readonly FakePktmon _pktmon = new();
    private readonly FakeMachine.Deadman _task = new();
    private bool _elevated = true;

    private MonitorService Svc() => new(_pktmon, _task, new StateStore(Path.Combine(_dir, "state"), secure: false), Path.Combine(_dir, "captures"),
        () => _elevated, () => new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero), (_, _) => { }, binarySource: null, (_, _) => false);

    private MonitorRequest Request() => new(TimeSpan.FromSeconds(30), Path.Combine(_dir, "out.pcapng"));

    public MonitorTests() => Directory.CreateDirectory(_dir);
    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private sealed class FakeLogs : IEventLogs
    {
        public bool DnsEnabled { get; set; }
        public List<bool> Changes { get; } = [];
        public bool IsEnabled(string log) => DnsEnabled;
        public void SetEnabled(string log, bool enabled) { DnsEnabled = enabled; Changes.Add(enabled); }
        public IReadOnlyDictionary<int, string> Processes() => new Dictionary<int, string> { [7] = "chrome.exe" };

        private static string Ev(int id, string time, params (string Name, string Value)[] data) =>
            $"<Event xmlns='urn:x'><System><EventID>{id}</EventID><TimeCreated SystemTime='{time}'/><Execution ProcessID='7'/></System><EventData>"
            + string.Concat(data.Select(d => $"<Data Name='{d.Name}'>{d.Value}</Data>")) + "</EventData></Event>";

        public string Query(string log, string xpath, int? max = null)
        {
            const string at = "2026-01-02T03:04:05Z";
            if (max == 1) return Ev(1, "2026-01-01T00:00:00Z");
            if (log == Activity.DnsLog)
                return Ev(3006, at, ("QueryName", "Example.com")) + Ev(3008, at, ("QueryName", "example.com"), ("QueryStatus", "0"), ("QueryResults", "::ffff:10.1.2.3;"));
            (string, string)[] c = [("Direction", "%%14593"), ("Application", "app.exe"), ("DestAddress", "10.1.2.3"), ("DestPort", "443"), ("Protocol", "6")];
            return Ev(5157, at, c) + Ev(5152, at, c);
        }
    }

    [Fact]
    public void ReportsNamesAndBlockedConnectionsAndRestoresTheDnsLog()
    {
        var logs = new FakeLogs();
        var svc = new MonitorService(_pktmon, _task, new StateStore(Path.Combine(_dir, "state"), secure: false), Path.Combine(_dir, "captures"),
            () => true, () => new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero), (_, _) => { }, binarySource: null, (_, _) => false, logs);
        var r = svc.Capture(Request());

        Assert.True(r.ExitCode == ExitCodes.Ok, r.Data!.Message);
        Assert.Equal([true, false], logs.Changes);
        var report = System.Text.Json.JsonSerializer.Deserialize<ActivityReport>(File.ReadAllText(r.Data!.Activity!),
            new System.Text.Json.JsonSerializerOptions { PropertyNameCaseInsensitive = true })!;
        var name = Assert.Single(report.Names);
        Assert.Equal("example.com", name.Name);
        Assert.Equal(["chrome.exe"], name.Programs);
        Assert.Equal(["10.1.2.3"], name.Addresses);
        var connection = Assert.Single(report.Connections);
        Assert.Equal((0, 1), (connection.Allowed, connection.Blocked));
        Assert.Equal(["example.com"], connection.Names);
    }

    [Fact]
    public void CapturesConvertsAndDeletesTheEtl()
    {
        var r = Svc().Capture(Request());
        Assert.True(r.ExitCode == ExitCodes.Ok, r.Data!.Message);
        Assert.True(File.Exists(r.Data!.Output));
        Assert.EndsWith("out.drops.pcapng", r.Data.Drops);
        Assert.Null(r.Data.Etl);
        Assert.False(File.Exists(Path.Combine(_dir, "out.etl")));
        Assert.Contains(_pktmon.Calls, c => c.StartsWith("start --capture --comp nics --pkt-size 128"));
        Assert.DoesNotContain(_pktmon.Calls, c => c.StartsWith("filter add") || c == "filter remove");
        Assert.Equal("nothing-to-do", Svc().Stop().Data!.Outcome);
    }

    [Fact]
    public void FiltersAreAlternativesAndRemovedAfterwards()
    {
        Svc().Capture(Request() with { Addresses = ["10.0.0.1", "10.1.0.0/16"], Ports = [443], Protocol = "tcp", KeepEtl = true });
        Assert.Contains("filter add wfpu-1 -i 10.0.0.1 -p 443 -t TCP", _pktmon.Calls);
        Assert.Contains("filter add wfpu-2 -i 10.1.0.0/16 -p 443 -t TCP", _pktmon.Calls);
        Assert.Contains("filter remove", _pktmon.Calls);
        Assert.True(File.Exists(Path.Combine(_dir, "out.etl")));
    }

    [Theory]
    [InlineData("Collected data: Packet counters, packet capture. Log file: C:\\other.etl", "Packet Filters:\n    None")]
    [InlineData("something unrecognised", "Packet Filters:\n    None")]
    [InlineData("Packet Monitor is not running.", "Packet Filters:\n    1 MyPing 10.0.0.1")]
    public void NeverTouchesAnExistingCaptureOrFilter(string status, string filters)
    {
        (_pktmon.Status, _pktmon.FilterList) = (status, filters);
        Assert.Equal(ExitCodes.Blocked, Svc().Capture(Request()).ExitCode);
        Assert.All(_pktmon.Calls, c => Assert.True(c is "status" or "filter list", c));
    }

    [Fact]
    public void AFailedStartLeavesNothingBehind()
    {
        _pktmon.Fail = "start";
        Assert.Throws<InvalidOperationException>(() => Svc().Capture(Request() with { Ports = [53] }));
        Assert.Contains("filter remove", _pktmon.Calls);
        Assert.False(File.Exists(Path.Combine(_dir, "state", "monitor.json")));
    }

    [Fact]
    public void StopFinishesAnInterruptedCaptureButNotSomeoneElses()
    {
        _pktmon.Fail = "stop";
        Assert.Equal(ExitCodes.InternalError, Svc().Capture(Request()).ExitCode);
        Assert.Equal(ExitCodes.Blocked, Svc().Capture(Request()).ExitCode);   // unfinished session

        _pktmon.Fail = null;
        _pktmon.Status = "Running. Log file: C:\\someone-else.etl";
        _pktmon.Calls.Clear();
        Assert.Equal("captured", Svc().Stop().Data!.Outcome);
        Assert.DoesNotContain("stop", _pktmon.Calls);
    }

    [Fact]
    public void StreamPassesPacketsThroughThenStops()
    {
        var lines = new List<string>();
        var request = new MonitorRequest(TimeSpan.FromSeconds(30), Ports: [443]);
        var r = Svc().Stream(request, lines.Add, _ => { });
        Assert.True(r.ExitCode == ExitCodes.Ok, r.Data!.Message);
        Assert.Equal(["packet 1", "packet 2"], lines);
        Assert.Contains("start --capture --comp nics --pkt-size 128 --log-mode real-time", _pktmon.Calls);
        Assert.Contains("filter remove", _pktmon.Calls);
        Assert.False(File.Exists(Path.Combine(_dir, "state", "monitor.json")));
        Assert.Throws<ArgumentException>(() => Svc().Stream(Request(), lines.Add, _ => { }));   // --output
    }

    [Fact]
    public void RefusalsRecommendTheResetAndResetClearsEverything()
    {
        _pktmon.Status = "Running.";
        Assert.Contains("--reset-pktmon", Svc().Capture(Request()).Data!.Message);

        _pktmon.Status = "Packet Monitor is not running.";
        _pktmon.Calls.Clear();
        Assert.Equal("reset", Svc().Reset().Data!.Outcome);
        Assert.Equal(["stop", "filter remove", "status"], _pktmon.Calls);
    }

    [Fact]
    public void WatcherCleansUpWhenTheOwnerDisappears()
    {
        _pktmon.Fail = "stop";                       // leaves a session behind, as a killed process would
        Svc().Capture(Request() with { Ports = [443] });
        _pktmon.Fail = null;
        _pktmon.Calls.Clear();
        Assert.Equal("captured", Svc().Watch().Data!.Outcome);
        Assert.Contains("stop", _pktmon.Calls);
        Assert.Contains("filter remove", _pktmon.Calls);
        Assert.Equal("nothing-to-do", Svc().Watch().Data!.Outcome);
    }

    // ------------------------------------------------------------------ apply.monitor

    /// <summary>An apply service on a fake machine, a capture that runs until it is stopped, and a clock the poll advances.</summary>
    private sealed class Monitored
    {
        public FakeMachine Machine { get; } = new();
        public StateStore Store { get; }
        public ApplyService Applier { get; }
        public MonitoredApply Run { get; }
        public string File { get; }
        public DateTimeOffset Now { get; set; } = new(2026, 12, 15, 12, 0, 0, TimeSpan.Zero);
        public Action? OnPoll { get; set; }

        public Monitored(MonitorTests t)
        {
            Store = new StateStore(Path.Combine(t._dir, "apply"), secure: false);
            Applier = new ApplyService(new Wfpu.Plan.ConfigService(new FakeEnv(), new FakeMachine.Live(Machine)), new FakeMachine.Live(Machine),
                new FakeMachine.Writer(Machine), new FakeMachine.Deadman(), Store, () => true, () => Now, () => Machine.Wfp, binarySource: null,
                [new FirewallApplier(Machine.Firewall)]);
            var capture = new MonitorService(t._pktmon, t._task, new StateStore(Path.Combine(t._dir, "state"), secure: false), Path.Combine(t._dir, "captures"),
                () => true, () => new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero), (_, stop) => stop.WaitHandle.WaitOne(), binarySource: null, (_, _) => true);
            Run = new MonitoredApply(Applier, capture, () => Now, (_, _) => { Now = Now.AddSeconds(10); OnPoll?.Invoke(); });
            string text = System.IO.File.ReadAllText(Fx.Example("home-lockdown.json"));
            File = Path.Combine(t._dir, "marked.json");
            System.IO.File.WriteAllText(File, text.Insert(text.IndexOf('{') + 1, "\"apply\": { \"requireConfirmTimeout\": true, \"monitor\": true },"));
        }

        public QueryResult<ApplyView> Apply(CancellationToken cancel = default, Action<ApplyView>? opened = null) =>
            Run.Run(new ApplyRequest(File, Wfpu.Plan.PlanMode.Replace, ["wfp", "link"], ConfirmTimeoutSeconds: 60), null, cancel, opened);

        public bool Open => Machine.Wfp.Providers.Any(p => p.Key == Ownership.ProviderKey);
    }

    [Fact]
    public void MonitoredApplyCapturesUntilTheDeadlineThenRevertsAndReportsBoth()
    {
        var m = new Monitored(this);
        bool opened = false;
        var r = m.Apply(opened: v =>
        {
            opened = true;
            Assert.Equal("awaiting-confirm", v.Outcome);
            Assert.True(m.Run.Capturing);
            Assert.True(m.Open);
            Assert.DoesNotContain("stop", _pktmon.Calls);
        });

        Assert.True(opened);
        Assert.True(r.ExitCode == ExitCodes.Ok, r.Data!.Message);
        Assert.Equal("reverted", r.Data!.Outcome);
        Assert.Equal("reverted", r.Data.Revert!.Outcome);
        Assert.Equal("captured", r.Data.Monitor!.Outcome);
        Assert.True(File.Exists(r.Data.Monitor.Output));
        Assert.False(m.Open);
        Assert.Null(m.Store.Pending());
        Assert.False(m.Run.Capturing);
        Assert.True(m.Now >= new DateTimeOffset(2026, 12, 15, 12, 1, 0, TimeSpan.Zero) + MonitoredApply.Grace);    // the dead-man task had its chance
    }

    [Fact]
    public void MonitoredApplyEndedEarlyRevertsAndFinishesTheCapture()
    {
        var m = new Monitored(this);
        using var cancel = new CancellationTokenSource();
        m.OnPoll = cancel.Cancel;                    // Ctrl+C during the first wait
        var r = m.Apply(cancel.Token);
        Assert.Equal("reverted", r.Data!.Outcome);
        Assert.Equal("captured", r.Data.Monitor!.Outcome);
        Assert.False(m.Open);
        Assert.Equal(new DateTimeOffset(2026, 12, 15, 12, 0, 10, TimeSpan.Zero), m.Now);
        Assert.Equal("nothing-to-do", Svc().Stop().Data!.Outcome);
    }

    [Fact]
    public void MonitoredApplyEndsWhenItIsRevertedOrConfirmedElsewhere()
    {
        var m = new Monitored(this);
        m.OnPoll = () => m.Applier.Revert(ifPending: true);
        var r = m.Apply();
        Assert.Equal(ExitCodes.Ok, r.ExitCode);
        Assert.Equal("ended", r.Data!.Outcome);
        Assert.Equal("captured", r.Data.Monitor!.Outcome);
        Assert.False(m.Open);

        var kept = new Monitored(this);
        File.Delete(r.Data.Monitor.Output!);         // the fake clock gives both captures the same name
        File.Delete(r.Data.Monitor.Drops!);
        File.Delete(r.Data.Monitor.Report!);
        kept.OnPoll = () => kept.Applier.Confirm();
        Assert.Equal("ended", kept.Apply().Data!.Outcome);
        Assert.True(kept.Open);
    }

    [Fact]
    public void MonitoredApplyChangesNothingWhenTheCaptureCannotStart()
    {
        var m = new Monitored(this);
        _pktmon.Status = "Collected data: Packet counters. Log file: C:\\other.etl";
        var r = m.Apply();
        Assert.Equal("refused", r.Data!.Outcome);
        Assert.Equal(ExitCodes.Blocked, r.ExitCode);
        Assert.Contains("did not start", r.Data.Message);
        Assert.Null(r.Data.Monitor);
        Assert.Empty(m.Machine.Executed);
        Assert.False(m.Run.Capturing);
    }

    [Fact]
    public void RefusesBadInputAndNeedsElevation()
    {
        Assert.Throws<ArgumentException>(() => Svc().Capture(Request() with { Addresses = ["nope"] }));
        Assert.Throws<ArgumentException>(() => Svc().Capture(Request() with { Output = "x.etl" }));
        Assert.Throws<ArgumentException>(() => Svc().Capture(Request() with { Duration = TimeSpan.FromSeconds(1) }));
        _elevated = false;
        Assert.Equal(ExitCodes.NeedsElevation, Svc().Capture(Request()).ExitCode);
        Assert.Empty(_pktmon.Calls);
    }
}
