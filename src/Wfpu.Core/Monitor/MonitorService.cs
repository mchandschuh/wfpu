using System.Net;
using System.Net.Sockets;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using System.Text.RegularExpressions;
using Wfpu.Apply;
using Wfpu.Query;

namespace Wfpu.Monitor;

/// <summary>What to capture. Addresses and ports are alternatives (any of them); the protocol applies to all.</summary>
public sealed record MonitorRequest(
    TimeSpan Duration,
    string? Output = null,
    IReadOnlyList<string>? Addresses = null,
    IReadOnlyList<int>? Ports = null,
    string? Protocol = null,
    bool Full = false,
    bool AllComponents = false,
    bool KeepEtl = false)
{
    /// <summary>Where the traffic report goes: a .json file, or a folder. Null = beside the capture.</summary>
    public string? Report { get; init; }

    /// <summary>Bytes kept of each packet when not <see cref="Full"/>. Null = 128.</summary>
    public int? PacketBytes { get; init; }
}

/// <summary>Files a capture produced. <see cref="Etl"/> is null when it was deleted after conversion.</summary>
public sealed record MonitorView(string Outcome, string? Message, string? Output, string? Drops, string? Etl, int Filters)
{
    /// <summary>The <see cref="ActivityReport"/> JSON written beside the capture.</summary>
    public string? Activity { get; init; }

    /// <summary>The <see cref="CaptureReport"/> JSON: the traffic by destination, origin and category.</summary>
    public string? Report { get; init; }
}

/// <summary>
/// Timed packet capture with pktmon (.docs/research/packet-monitoring.md, phase 1).
/// pktmon's session and filters are machine-wide, so a capture is only started when nothing is
/// running and no filter exists, and it fails closed when pktmon's answer is not recognised.
/// A SYSTEM task watches this process and stops the capture if it dies, however it dies.
/// </summary>
public sealed partial class MonitorService(IPktmon pktmon, IDeadmanScheduler stopper, StateStore store, string captureDir,
    Func<bool> elevated, Func<DateTimeOffset> now, Action<TimeSpan, CancellationToken> wait, string? binarySource,
    Func<int, DateTimeOffset, bool>? ownerAlive = null, IEventLogs? events = null,
    Func<Wfpu.Config.WfpuConfig?>? applied = null, Func<IReadOnlyList<ReportInterface>>? interfaces = null)
{
    public const string ResetHint =
        "To clear it, run 'wfpu monitor --reset-pktmon' (this stops any pktmon capture and removes all pktmon filters).";

    public const int MaxFilters = 32;
    public static readonly TimeSpan MinDuration = TimeSpan.FromSeconds(5), MaxDuration = TimeSpan.FromHours(1);

    /// <summary>What is running. A stream has no <c>Etl</c> or <c>Output</c>.</summary>
    private sealed record Session(string Etl, string Output, int Filters, bool KeepEtl)
    {
        public int OwnerPid { get; init; }
        public DateTimeOffset OwnerStarted { get; init; }
        public DateTimeOffset Deadline { get; init; }
        public DateTimeOffset Started { get; init; }
        public bool DnsLogEnabledByUs { get; init; }
        public Dictionary<int, string>? Programs { get; init; }
        public string? Report { get; init; }
    }

    private static bool ProcessAlive(int pid, DateTimeOffset started)
    {
        try
        {
            using var p = System.Diagnostics.Process.GetProcessById(pid);
            return !p.HasExited && Math.Abs((p.StartTime - started.LocalDateTime).TotalSeconds) < 2;    // not a reused pid
        }
        catch (Exception e) when (e is ArgumentException or InvalidOperationException) { return false; }
    }

    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true };
    private string SessionPath => Path.Combine(store.Root, "monitor.json");

    // Fail closed: anything but these answers counts as "in use".
    [GeneratedRegex(@"not running", RegexOptions.IgnoreCase)] private static partial Regex NotRunning();
    [GeneratedRegex(@"^\s*(none|no (packet )?filters.*)\s*$", RegexOptions.IgnoreCase | RegexOptions.Multiline)] private static partial Regex NoFilters();

    public MonitorService() : this(new SystemPktmon(), SchtasksDeadman.ForMonitor(),
        new StateStore(ProgramData("wfpu-monitor")), ProgramData("wfpu-captures"),
        WfpuEnvironment.IsElevated, () => DateTimeOffset.Now, (d, ct) => ct.WaitHandle.WaitOne(d), AppContext.BaseDirectory,
        events: new SystemEventLogs(), applied: AppliedConfig, interfaces: CaptureReports.LocalInterfaces)
    { }

    private static string ProgramData(string name) =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), name);

    /// <summary>Captures for <see cref="MonitorRequest.Duration"/> (or until cancelled), then converts to pcapng.</summary>
    public QueryResult<MonitorView> Capture(MonitorRequest r, CancellationToken cancel = default, Action<string>? progress = null)
    {
        if (r.Duration < MinDuration || r.Duration > MaxDuration) throw new ArgumentException("--for must be between 5s and 1h");
        var filters = Filters(r);
        if (r.Output is not null && !r.Output.EndsWith(".pcapng", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("--output must end in .pcapng");
        if (Refusal() is { } refused) return refused;

        string output = r.Output is null ? Path.Combine(captureDir, $"capture-{now():yyyyMMdd-HHmmss}.pcapng") : Path.GetFullPath(r.Output);
        if (r.Output is null) SecureCaptureDir();
        var session = new Session(Path.ChangeExtension(output, ".etl"), output, filters.Count, r.KeepEtl) { Report = ReportPath(output, r.Report) };
        foreach (var path in new[] { session.Output, session.Etl, DropsPath(output), ActivityPath(output), session.Report })
            if (File.Exists(path)) throw new ArgumentException($"{path} already exists");
        Directory.CreateDirectory(Path.GetDirectoryName(output)!);

        session = Begin(session, r.Duration, filters,
            () => Require([.. StartArgs(r), "--file-name", session.Etl, "--file-size", "512"]));

        progress?.Invoke($"Capturing for {r.Duration}. Press Ctrl+C to stop early.");
        try { wait(r.Duration, cancel); }
        catch (OperationCanceledException) { }
        return Finish(session, stopFirst: true);
    }

    /// <summary>
    /// Passes pktmon's real-time packet text to <paramref name="line"/> until the duration ends or it is
    /// cancelled. Writes no files. pktmon's own errors and wfpu's messages go to <paramref name="notice"/>.
    /// </summary>
    public QueryResult<MonitorView> Stream(MonitorRequest r, Action<string> line, Action<string> notice, CancellationToken cancel = default)
    {
        if (r.Duration < MinDuration || r.Duration > MaxDuration) throw new ArgumentException("--for must be between 5s and 1h");
        if (r.Output is not null || r.KeepEtl) throw new ArgumentException("--stream writes no files: drop --output and --keep-etl");
        var filters = Filters(r);
        if (Refusal() is { } refused) return refused;

        var session = new Session("", "", filters.Count, false);
        using var ended = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        IPktmonStream? running = null;
        // The reader of stdout may go away (a closed pipe): that ends the stream, it must not crash it.
        void Deliver(string text)
        {
            try { line(text); }
            catch (IOException) { try { ended.Cancel(); } catch (ObjectDisposedException) { } }
        }
        session = Begin(session, r.Duration, filters,
            () => running = pktmon.Stream([.. StartArgs(r), "--log-mode", "real-time"], Deliver, notice));

        using var stream = running!;
        notice($"Streaming packets for up to {r.Duration}. Press Ctrl+C to stop.");
        _ = stream.Exited.ContinueWith(_ => { try { ended.Cancel(); } catch (ObjectDisposedException) { } }, TaskScheduler.Default);
        try { wait(r.Duration, ended.Token); }
        catch (OperationCanceledException) { }

        int? failed = stream.Exited.IsCompleted && stream.Exited.Result != 0 ? stream.Exited.Result : null;
        var stopped = Finish(session, stopFirst: true);
        if (failed is { } code) return Result("failed", ExitCodes.InternalError, $"pktmon ended with exit code {code}");
        return stopped.ExitCode == ExitCodes.Ok ? Result("streamed", ExitCodes.Ok, null, filters: filters.Count) : stopped;
    }

    /// <summary>Why a capture must not start now, or null.</summary>
    private QueryResult<MonitorView>? Refusal()
    {
        if (!elevated()) return Result("refused", ExitCodes.NeedsElevation, "monitor needs an elevated prompt");

        store.Secure();
        if (File.Exists(SessionPath))
            return Result("refused", ExitCodes.Blocked, $"an earlier wfpu capture was not finished; run 'wfpu monitor stop' first. {ResetHint}");

        var status = pktmon.Run("status");
        if (status.ExitCode != 0 || !NotRunning().IsMatch(status.Output))
            return Result("refused", ExitCodes.Blocked, $"pktmon may already be capturing; wfpu will not replace it. {ResetHint} 'pktmon status' said: {status.Output}");
        var listed = pktmon.Run("filter", "list");
        if (listed.ExitCode != 0 || !NoFilters().IsMatch(listed.Output))
            return Result("refused", ExitCodes.Blocked,
                $"pktmon filters already exist, and wfpu could only remove all of them. {ResetHint} 'pktmon filter list' said: {listed.Output}");
        return null;
    }

    private static string[] StartArgs(MonitorRequest r) =>
        ["start", "--capture", "--comp", r.AllComponents ? "all" : "nics", "--pkt-size", r.Full ? "0" : $"{r.PacketBytes ?? 128}"];

    /// <summary>Records the session and arranges the stop before anything starts.</summary>
    private Session Begin(Session session, TimeSpan duration, List<string[]> filters, Action start)
    {
        using (var me = System.Diagnostics.Process.GetCurrentProcess())
            session = session with { OwnerPid = me.Id, OwnerStarted = me.StartTime, Deadline = now() + duration + TimeSpan.FromMinutes(1) };
        bool enableDnsLog = false;
        // Only a capture that writes files gets a report. Failing to prepare it never blocks the capture.
        if (events is not null && session.Output.Length > 0)
        {
            try { enableDnsLog = !events.IsEnabled(Activity.DnsLog); }
            catch (InvalidOperationException) { }    // the report says the log could not be read
            session = session with { Started = now(), DnsLogEnabledByUs = enableDnsLog, Programs = new(events.Processes()) };
        }
        // Recorded before the log is enabled, so that every way of ending restores it.
        store.WriteFile(Path.GetFileName(SessionPath), JsonSerializer.Serialize(session, Json));
        try
        {
            if (enableDnsLog)
                try { events!.SetEnabled(Activity.DnsLog, true); }
                catch (InvalidOperationException) { }
            string exe = binarySource is null ? "wfpu.exe" : store.InstallBinaries(binarySource);
            stopper.Schedule(exe, session.Deadline, store.Root);
            stopper.RunNow();
            foreach (var f in filters) Require(["filter", "add", .. f]);
            start();
        }
        catch
        {
            if (filters.Count > 0) pktmon.Run("filter", "remove");
            Forget();
            throw;
        }
        return session;
    }

    /// <summary>Stops and converts a capture that <see cref="Capture"/> started but did not finish.</summary>
    public QueryResult<MonitorView> Stop()
    {
        if (!elevated()) return Result("refused", ExitCodes.NeedsElevation, "monitor stop needs an elevated prompt");
        store.Secure();
        if (!File.Exists(SessionPath)) return Result("nothing-to-do", ExitCodes.Ok, "wfpu has no capture running");
        var session = JsonSerializer.Deserialize<Session>(File.ReadAllText(SessionPath))!;

        var status = pktmon.Run("status");
        bool running = !NotRunning().IsMatch(status.Output);
        // A different log file in the status means someone else's capture: leave it alone.
        bool other = running && status.Output.Contains(".etl", StringComparison.OrdinalIgnoreCase)
                     && session.Etl.Length > 0 && !status.Output.Contains(Path.GetFileName(session.Etl), StringComparison.OrdinalIgnoreCase);
        return Finish(session with { Filters = other ? 0 : session.Filters }, stopFirst: running && !other);
    }

    /// <summary>What the watcher task runs: waits for the owning process to go, then cleans up after it.</summary>
    public QueryResult<MonitorView> Watch()
    {
        if (!elevated()) return Result("refused", ExitCodes.NeedsElevation, "monitor watch needs an elevated prompt");
        var alive = ownerAlive ?? ProcessAlive;
        while (File.Exists(SessionPath))
        {
            Session? s;
            try { s = JsonSerializer.Deserialize<Session>(File.ReadAllText(SessionPath)); }
            catch (Exception e) when (e is IOException or JsonException) { s = null; }    // being written or removed
            if (s is not null && (now() >= s.Deadline || !alive(s.OwnerPid, s.OwnerStarted))) return Stop();
            wait(TimeSpan.FromSeconds(1), CancellationToken.None);
        }
        return Result("nothing-to-do", ExitCodes.Ok, "the capture ended normally");
    }

    /// <summary>Stops whatever pktmon is doing and removes all its filters, whoever set them up.</summary>
    public QueryResult<MonitorView> Reset()
    {
        if (!elevated()) return Result("refused", ExitCodes.NeedsElevation, "monitor --reset-pktmon needs an elevated prompt");
        store.Secure();
        var stop = pktmon.Run("stop");       // fails harmlessly when nothing is running
        var removed = pktmon.Run("filter", "remove");
        var status = pktmon.Run("status");
        if (removed.ExitCode != 0 || !NotRunning().IsMatch(status.Output))
            return Result("failed", ExitCodes.InternalError,
                $"pktmon was not fully reset. stop: {stop.Output} / filter remove: {removed.Output} / status: {status.Output}");
        Forget();
        return Result("reset", ExitCodes.Ok, "pktmon is stopped and has no filters");
    }

    private QueryResult<MonitorView> Finish(Session s, bool stopFirst)
    {
        if (stopFirst)
        {
            var stop = pktmon.Run("stop");
            if (stop.ExitCode != 0 && !NotRunning().IsMatch(pktmon.Run("status").Output))
                return Result("failed", ExitCodes.InternalError, $"'pktmon stop' failed: {stop.Output}. Run 'wfpu monitor stop' to retry. {ResetHint}", etl: s.Etl);
        }
        if (s.Filters > 0) pktmon.Run("filter", "remove");
        // Read before Forget, which turns the DNS log back off.
        string? activity = null, activityError = null;
        ActivityReport? report = null;
        if (events is not null && s.Output.Length > 0)
        {
            try
            {
                report = Activity.Build(events, s.Started, now(), s.Programs ?? []);
                File.WriteAllText(ActivityPath(s.Output), JsonSerializer.Serialize(report, ReportJson));
                activity = ActivityPath(s.Output);
                if (report.Warnings.Count > 0) activityError = string.Join("; ", report.Warnings);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { activityError = $"activity report not written: {e.Message}"; }
        }
        Forget();
        if (s.Etl.Length == 0) return Result("stopped", ExitCodes.Ok, null, filters: s.Filters);    // a stream
        if (!File.Exists(s.Etl)) return Result("failed", ExitCodes.InternalError, $"pktmon wrote no log at {s.Etl}");

        var all = pktmon.Run("etl2pcap", s.Etl, "--out", s.Output);
        if (all.ExitCode != 0) return Result("failed", ExitCodes.InternalError, $"conversion failed: {all.Output}", etl: s.Etl);
        string drops = DropsPath(s.Output);
        var dropped = pktmon.Run("etl2pcap", s.Etl, "--out", drops, "--drop-only");

        // Keep the ETL unless both conversions worked: it is the only complete record.
        bool keep = s.KeepEtl || dropped.ExitCode != 0;
        if (!keep) File.Delete(s.Etl);
        var captured = Result("captured", dropped.ExitCode == 0 && activityError is null ? ExitCodes.Ok : ExitCodes.Partial,
            dropped.ExitCode == 0 ? activityError : $"dropped packets could not be converted: {dropped.Output}",
            s.Output, dropped.ExitCode == 0 ? drops : null, keep ? s.Etl : null, s.Filters);
        var (written, problem) = WriteReport(s.Output, dropped.ExitCode == 0 ? drops : null, report, s.Report ?? ReportPath(s.Output, null));
        var view = captured.Data! with { Activity = activity, Report = written };
        if (problem is null) return captured with { Data = view };
        return captured with { Data = view with { Message = view.Message is null ? problem : $"{view.Message}; {problem}" }, ExitCode = captured.ExitCode == ExitCodes.Ok ? ExitCodes.Partial : captured.ExitCode };
    }

    /// <summary>The applied config, from the ledger file: it needs no elevation and no WFP session.</summary>
    private static Wfpu.Config.WfpuConfig? AppliedConfig()
    {
        try { return Wfpu.Plan.Ledger.TryLoad()?.AppliedConfig; }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or JsonException) { return null; }
    }

    /// <summary>A .json path is the file; anything else is a folder that gets <c>&lt;capture&gt;.report.json</c>.</summary>
    internal static string ReportPath(string capture, string? wanted)
    {
        string name = Path.GetFileNameWithoutExtension(capture) + ".report.json";
        if (wanted is null) return Path.Combine(Path.GetDirectoryName(capture)!, name);
        wanted = Path.GetFullPath(Environment.ExpandEnvironmentVariables(wanted));
        return wanted.EndsWith(".json", StringComparison.OrdinalIgnoreCase) ? wanted : Path.Combine(wanted, name);
    }

    /// <summary>Builds the traffic report of a capture. Never throws: a capture is worth keeping without one.</summary>
    private (string? Path, string? Problem) WriteReport(string capture, string? drops, ActivityReport? activity, string path)
    {
        try
        {
            Wfpu.Config.WfpuConfig? config = null;
            try { config = applied?.Invoke(); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or JsonException) { }
            var report = CaptureReports.Build(capture, drops, activity, config, interfaces?.Invoke() ?? [], now(), $"wfpu {WfpuJson.Version}");
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllText(path, JsonSerializer.Serialize(report, ReportJson));
            return (path, null);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or ArgumentException or System.Net.NetworkInformation.NetworkInformationException)
        {
            return (null, $"traffic report not written: {e.Message}");
        }
    }

    /// <summary>
    /// Builds the traffic report of a capture made earlier, from its pcapng and the files beside it
    /// (<c>.drops.pcapng</c>, <c>.activity.json</c>). Reads files only: no elevation, and pktmon is not touched.
    /// </summary>
    public QueryResult<MonitorView> Report(string capture, string? output = null)
    {
        capture = Path.GetFullPath(capture);
        if (!File.Exists(capture)) throw new ArgumentException($"{capture} does not exist");
        if (!capture.EndsWith(".pcapng", StringComparison.OrdinalIgnoreCase)) throw new ArgumentException("the capture must be a .pcapng file");
        string drops = DropsPath(capture), activityPath = ActivityPath(capture);
        ActivityReport? activity = null;
        try
        {
            if (File.Exists(activityPath))
                activity = JsonSerializer.Deserialize<ActivityReport>(File.ReadAllText(activityPath), new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException) { }
        var (written, problem) = WriteReport(capture, File.Exists(drops) ? drops : null, activity, ReportPath(capture, output));
        return new("monitor report", new MonitorView(written is null ? "failed" : "reported", problem, capture, File.Exists(drops) ? drops : null, null, 0)
            { Activity = activity is null ? null : activityPath, Report = written }, [], [], written is null ? ExitCodes.InternalError : ExitCodes.Ok);
    }

    private static readonly JsonSerializerOptions ReportJson = new() { WriteIndented = true, PropertyNamingPolicy = JsonNamingPolicy.CamelCase };
    private static string ActivityPath(string output) => Path.ChangeExtension(output, ".activity.json");

    /// <summary>One pktmon filter per (address, port) pair; pktmon reports a packet that matches any of them.</summary>
    private static List<string[]> Filters(MonitorRequest r)
    {
        string? protocol = r.Protocol?.ToUpperInvariant() switch
        {
            null => null,
            "TCP" or "UDP" or "ICMP" => r.Protocol.ToUpperInvariant(),
            _ => throw new ArgumentException("--proto must be tcp, udp or icmp"),
        };
        var addresses = r.Addresses is { Count: > 0 } a ? a.Select(x => (string?)Address(x)).ToList() : [null];
        var ports = r.Ports is { Count: > 0 } p ? p.Select(x => (int?)x).ToList() : [null];
        if (ports.Any(x => x is < 1 or > 65535)) throw new ArgumentException("--port must be 1-65535");
        if (protocol == "ICMP" && ports[0] is not null) throw new ArgumentException("--port cannot be used with --proto icmp");

        var list = new List<string[]>();
        foreach (var ip in addresses)
            foreach (var port in ports)
            {
                var f = new List<string>();
                if (ip is not null) f.AddRange(["-i", ip]);
                if (port is not null) f.AddRange(["-p", $"{port}"]);
                if (protocol is not null) f.AddRange(["-t", protocol]);
                if (f.Count > 0) list.Add([$"wfpu-{list.Count + 1}", .. f]);
            }
        if (list.Count > MaxFilters) throw new ArgumentException($"that needs {list.Count} pktmon filters; the limit is {MaxFilters}");
        return list;
    }

    private static string Address(string text)
    {
        var parts = text.Split('/');
        if (parts.Length <= 2 && IPAddress.TryParse(parts[0], out var ip)
            && (parts.Length == 1 || int.TryParse(parts[1], out int bits) && bits >= 0 && bits <= (ip.AddressFamily == AddressFamily.InterNetwork ? 32 : 128)))
            return text;
        throw new ArgumentException($"--ip '{text}' is not an address or CIDR block");
    }

    private void Require(string[] args)
    {
        var (code, output) = pktmon.Run(args);
        if (code != 0) throw new InvalidOperationException($"'pktmon {string.Join(' ', args)}' failed ({code}): {output}");
    }

    /// <summary>Captures hold addresses and maybe payloads: administrators and the user who ran the capture only.</summary>
    private void SecureCaptureDir()
    {
        var di = Directory.CreateDirectory(captureDir);
        using var me = WindowsIdentity.GetCurrent();
        var sec = new DirectorySecurity();
        sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        const InheritanceFlags inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        foreach (var sid in new[] { new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                     new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), me.User! })
            sec.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        di.SetAccessControl(sec);
    }

    private void Forget()
    {
        if (events is not null && File.Exists(SessionPath))
        {
            try
            {
                if (JsonSerializer.Deserialize<Session>(File.ReadAllText(SessionPath))!.DnsLogEnabledByUs)
                    events.SetEnabled(Activity.DnsLog, false);
            }
            catch (Exception e) when (e is InvalidOperationException or JsonException or IOException) { }
        }
        File.Delete(SessionPath);
        try { stopper.Cancel(); }
        catch (InvalidOperationException) { }    // a leftover task finds no session and does nothing
    }

    private static string DropsPath(string output) => Path.ChangeExtension(output, ".drops.pcapng");

    private static QueryResult<MonitorView> Result(string outcome, int exit, string? message,
        string? output = null, string? drops = null, string? etl = null, int filters = 0) =>
        new("monitor", new MonitorView(outcome, message, output, drops, etl, filters), [], [], exit);
}
