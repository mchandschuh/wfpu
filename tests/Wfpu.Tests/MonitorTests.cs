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

    [Fact]
    public void CapturesConvertsAndDeletesTheEtl()
    {
        var r = Svc().Capture(Request());
        Assert.Equal(ExitCodes.Ok, r.ExitCode);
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
        Assert.Equal(ExitCodes.Ok, r.ExitCode);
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
