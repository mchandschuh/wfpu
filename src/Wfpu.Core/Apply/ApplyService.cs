using System.Security.Principal;
using Wfpu.Compile;
using Wfpu.Config;
using Wfpu.Plan;
using Wfpu.Query;
using Wfpu.Readers;

namespace Wfpu.Apply;

public sealed record ApplyRequest(
    string Path,
    PlanMode Mode,
    IReadOnlyList<string>? Scopes = null,
    bool AllowMissingInterfaces = false,
    bool DryRun = false,
    int? ConfirmTimeoutSeconds = null)
{
    /// <summary>Set when wfpu wrote the file itself (allow, expire): what the history shows instead of its path.</summary>
    internal HistoryEntry? About { get; init; }

    /// <summary>
    /// Starts the packet capture a file with <c>apply.monitor</c> requires, for an opening of the given
    /// number of seconds. Called once, just before the first write. Returns null when the capture is
    /// running, or why it is not: then nothing is changed. Without it such a file is refused.
    /// </summary>
    public Func<int, string?>? StartCapture { get; init; }
}

/// <summary>
/// Data of apply, confirm, revert and remove-all. <c>Outcome</c>: dry-run, cancelled, refused, unchanged,
/// applied, awaiting-confirm, rolled-back, rollback-failed, confirmed, reverted, removed, nothing-to-do.
/// </summary>
public sealed record ApplyView(
    string Operation,
    string Outcome,
    string? Message,
    PlanView? Plan,
    WfpWriteResult? Write,
    IReadOnlyList<string> VerifyProblems,
    string? Snapshot,
    DateTimeOffset? ConfirmBy,
    string? DeadmanTask)
{
    /// <summary>The capture that ran while a file with <c>apply.monitor</c> was applied.</summary>
    public Wfpu.Monitor.MonitorView? Monitor { get; init; }

    /// <summary>How a monitored apply was closed again. Then <c>Outcome</c> is reverted, ended (it was already
    /// reverted or confirmed elsewhere) or rollback-failed.</summary>
    public ApplyView? Revert { get; init; }

    /// <summary>For confirm and revert: full path of the file whose apply they kept or undid, when the history has it.</summary>
    public string? File { get; init; }
}

/// <summary>
/// apply / confirm / revert / remove-all (.docs/cli/03-apply.md).
/// <para>Pipeline: plan → confirm → snapshot → tighten the other scopes → one WFP transaction (delete
/// everything wfpu owns, add the compiled objects and the applied-state record, commit) → converge the
/// other scopes' rules → verify by re-reading → record → optional dead-man task. Any failure restores
/// what was captured in the snapshot.</para>
/// <para>merge and remove compose the file with the config recorded on the machine (<see cref="ConfigJson"/>)
/// and then replace with the result, so all three modes share one write path. The wfp and link scopes
/// are always applied, plus each scope that has an <see cref="IScopeApplier"/>; the record holds the
/// whole effective config.</para>
/// </summary>
public sealed partial class ApplyService
{
    /// <summary>The scopes one WFP transaction covers; every apply includes them.</summary>
    private static readonly IReadOnlyList<string> WfpScopes = ["link", "wfp"];

    private readonly IReadOnlyList<IScopeApplier> _appliers;

    /// <summary>Every scope this instance can apply.</summary>
    public IReadOnlyList<string> SupportedScopes => [.. WfpScopes, .. _appliers.Select(a => a.Scope)];

    private readonly ConfigService _cfg;
    private readonly ILiveSource _live;
    private readonly IWfpWriter _writer;
    private readonly IDeadmanScheduler _deadman;
    private readonly IDeadmanScheduler? _expiry;
    private readonly Func<string, string, IReadOnlyList<string>> _resolve;
    private readonly StateStore _store;
    private readonly Func<bool> _elevated;
    private readonly Func<DateTimeOffset> _now;
    private readonly Func<WfpSnapshot> _readWfp;
    private readonly string? _binarySource;

    public ApplyService()
        : this(new ConfigService(), new MachineLiveSource(), new WfpWriter(), new SchtasksDeadman(), new StateStore(StateStore.DefaultRoot),
            IsElevated, () => DateTimeOffset.Now, WfpSnapshot.Read, AppContext.BaseDirectory, MachineAppliers(), SchtasksDeadman.ForExpiry()) { }

    private static IReadOnlyList<IScopeApplier> MachineAppliers() =>
        [new FirewallApplier(new ComFirewallStore()), new HostsApplier(HostsFile.DefaultPath), new HyperVApplier(new CmdletHyperVStore())];

    internal ApplyService(ConfigService cfg, ILiveSource live, IWfpWriter writer, IDeadmanScheduler deadman, StateStore store,
        Func<bool> elevated, Func<DateTimeOffset> now, Func<WfpSnapshot> readWfp, string? binarySource,
        IReadOnlyList<IScopeApplier>? appliers = null, IDeadmanScheduler? expiry = null,
        Func<string, string, IReadOnlyList<string>>? resolve = null)
    {
        _expiry = expiry;
        _resolve = resolve ?? NsLookup;
        _appliers = appliers ?? [];
        _cfg = cfg;
        _live = live;
        _writer = writer;
        _deadman = deadman;
        _store = store;
        _elevated = elevated;
        _now = now;
        _readWfp = readWfp;
        _binarySource = binarySource;
    }

    public static bool IsElevated()
    {
        using var id = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
    }

    private static QueryResult<ApplyView> Result(string op, string outcome, int exit, string? message = null, PlanView? plan = null,
        WfpWriteResult? write = null, IReadOnlyList<string>? problems = null, string? snapshot = null, DateTimeOffset? confirmBy = null,
        IReadOnlyList<string>? unavailable = null, IReadOnlyList<string>? warnings = null) =>
        new(op, new ApplyView(op, outcome, message, plan, write, problems ?? [], snapshot, confirmBy, confirmBy is null ? null : SchtasksDeadman.TaskName),
            unavailable ?? [], warnings ?? [], exit);

    private IReadOnlyList<string> CheckScopes(IReadOnlyList<string>? scopes)
    {
        if (scopes is null || scopes.Count == 0) return SupportedScopes;
        var set = scopes.ToHashSet(StringComparer.Ordinal);
        if (!set.IsSupersetOf(WfpScopes) || !set.IsSubsetOf(SupportedScopes))
            throw new ArgumentException(
                $"--scope must include wfp,link and can add only {string.Join(",", _appliers.Select(a => a.Scope))}; got '{string.Join(",", scopes)}'");
        return SupportedScopes.Where(set.Contains).ToList();
    }

    // ------------------------------------------------------------------ apply

    /// <param name="r">What to apply.</param>
    /// <param name="confirm">Asked once with the plan when there are changes; false cancels. Null = yes.</param>
    public QueryResult<ApplyView> Apply(ApplyRequest r, Func<PlanView, bool>? confirm = null) =>
        Logged((r.About ?? new HistoryEntry(default, "apply", "") { File = Path.GetFullPath(r.Path), Trigger = "user" })
            with { Mode = r.Mode.ToString().ToLowerInvariant() }, () => ApplyCore(r, confirm));

    private QueryResult<ApplyView> ApplyCore(ApplyRequest r, Func<PlanView, bool>? confirm)
    {
        const string op = "apply";
        var scopes = CheckScopes(r.Scopes);
        if (r.ConfirmTimeoutSeconds is < 30 or > 86400)
            throw new ArgumentException("--confirm-timeout must be between 30s and 24h");
        if (!_elevated()) return Result(op, "refused", ExitCodes.NeedsElevation, "apply needs an elevated prompt");

        if (_store.Pending() is { } pend)
            return Result(op, "refused", ExitCodes.Blocked,
                $"the previous apply is awaiting confirmation (dead-man revert at {pend.Deadline:yyyy-MM-dd HH:mm:ss}). Run 'wfpu confirm' or 'wfpu revert' first.");

        // What the file asks of its own apply. A remove closes things, and a dry run changes nothing.
        var needs = r.Mode == PlanMode.Remove || r.DryRun || r.About is not null ? null : ConfigParser.Load(r.Path, removeProfile: false).Config?.Apply;
        if (needs is { RequireConfirmTimeout: true } && r.ConfirmTimeoutSeconds is null)
            return Result(op, "refused", ExitCodes.Usage,
                "this file must be applied with --confirm-timeout (it sets apply.requireConfirmTimeout); nothing was changed");
        if (needs is { Monitor: true })
        {
            if (r.ConfirmTimeoutSeconds > ApplyRequirements.MaxMonitoredSeconds)
                return Result(op, "refused", ExitCodes.Usage,
                    $"this file is captured while it is applied (apply.monitor), so --confirm-timeout can be at most 1h; nothing was changed");
            if (r.StartCapture is null)
                return Result(op, "refused", ExitCodes.Blocked,
                    "this file must be captured while it is applied (apply.monitor), and this host has no capture service; nothing was changed");
        }

        string? text = null; // merge/remove: the composed config; replace: the file itself
        var notes = new List<string>();
        if (r.Mode != PlanMode.Replace)
        {
            var (composed, refusal) = Compose(r, notes);
            if (refusal is not null) return refusal;
            text = composed;
        }

        var run = _cfg.PlanDetailed(new PlanRequest(r.Path, PlanMode.Replace, scopes, null, r.AllowMissingInterfaces) { ConfigText = text });
        var plan = run.Result.Data;
        string mode = r.Mode.ToString().ToLowerInvariant();
        if (r.Mode != PlanMode.Replace && plan is not null) plan = plan with { Mode = mode, Base = "applied state" };
        IReadOnlyList<string> warnings = [.. notes, .. run.Result.Warnings];
        if (run.Result.ExitCode != ExitCodes.Ok || run.Compiled is null || run.Live?.Wfp is null || run.Effective is null)
        {
            int exit = run.Result.ExitCode != ExitCodes.Ok ? run.Result.ExitCode : ExitCodes.Partial;
            return Result(op, "refused", exit, "the plan is not complete (invalid config, or WFP could not be read); nothing was changed",
                plan, unavailable: run.Result.Unavailable, warnings: warnings);
        }

        string canonical = AppliedRecord.Canonical(text ?? File.ReadAllText(r.Path));
        var now = _now();
        var (record, sha) = AppliedRecord.Build(canonical, mode, $"wfpu {WfpuJson.Version}", now);
        if (record.Length > AppliedRecord.MaxBytes)
            return Result(op, "refused", ExitCodes.Usage, $"the applied-state record is {record.Length} bytes; the limit is {AppliedRecord.MaxBytes}", plan);

        var context = new ScopeContext(run.Effective, plan!.Actions, run.Compiled.Objects, run.Live);
        var appliers = _appliers.Where(x => scopes.Contains(x.Scope)).ToList();
        var touched = appliers.Where(x => plan.Actions.Any(p => p.Scope == x.Scope
            && p.Action is PlanActions.Create or PlanActions.Update or PlanActions.Delete)).ToList();
        var refusals = touched.SelectMany(x => x.Refusals(context)).ToList();
        if (refusals.Count > 0)
            return Result(op, "refused", ExitCodes.Blocked, $"{string.Join("; ", refusals)}; nothing was changed", plan, problems: refusals);

        bool sameRecord = run.Ledger is { } led && led.Source.StartsWith("wfp-provider", StringComparison.Ordinal) && led.Sha256 == sha
                          && led.ComputedSha256 == sha;
        if (plan!.Counts!.Changes == 0 && sameRecord)
            return Result(op, "unchanged", ExitCodes.Ok, "the machine already matches this config; nothing to do", plan, warnings: warnings);

        if (r.DryRun)
            return Result(op, "dry-run", ExitCodes.Ok, "dry run: nothing was changed", plan, warnings: warnings);

        if (confirm is not null && !confirm(plan))
            return Result(op, "cancelled", ExitCodes.Blocked, "cancelled; nothing was changed", plan);

        // Before the first write, so that the capture covers the whole opening.
        if (needs is { Monitor: true } && r.StartCapture!(r.ConfirmTimeoutSeconds!.Value) is { } notCapturing)
            return Result(op, "refused", ExitCodes.Blocked, $"the capture this file requires did not start ({notCapturing}); nothing was changed", plan);

        var writePlan = BuildWritePlan(run.Live.Wfp, run.Effective, run.Compiled, record);

        _store.Secure();
        var prev = run.Ledger is { } l && l.Source.StartsWith("wfp-provider", StringComparison.Ordinal) ? l : null;
        string snapshot = _store.SaveSnapshot(now, prev?.ConfigJson, prev?.Mode, prev?.AppliedAt);
        var captured = touched.ToDictionary(x => x.Scope, x => x.Capture());
        _store.SaveScopes(snapshot, captured);
        _store.AddToBaseline(captured);

        WfpWriteResult write;
        try
        {
            foreach (var x in touched) x.Tighten(context);
            write = _writer.Execute(writePlan);
            foreach (var x in touched) x.Converge(context);
        }
        catch (Exception e) when (e is not OutOfMemoryException)
        {
            if (touched.Count == 0 && e is WfpWriteException or WfpException)
                return Result(op, "refused", ExitCodes.RolledBack, e.Message, plan, snapshot: snapshot);
            var (ok, msg) = RevertTo(snapshot, "a write failed");
            return Result(op, ok ? "rolled-back" : "rollback-failed", ok ? ExitCodes.RolledBack : ExitCodes.RollbackFailed,
                $"{e.Message}; {msg}", plan, snapshot: snapshot);
        }

        var problems = Verify(r.Path, sha, r.AllowMissingInterfaces, scopes, text);
        if (problems.Count > 0)
        {
            var (ok, msg) = RevertTo(snapshot, "verify failed after apply");
            return Result(op, ok ? "rolled-back" : "rollback-failed", ok ? ExitCodes.RolledBack : ExitCodes.RollbackFailed,
                $"the applied state did not verify; {msg}", plan, write, problems, snapshot);
        }
        _store.WriteLedger(record);

        if (r.ConfirmTimeoutSeconds is not { } secs)
            return Result(op, "applied", ExitCodes.Ok, null, plan, write, problems, snapshot, warnings: warnings);

        var deadline = now.AddSeconds(secs);
        try
        {
            string exe = _binarySource is null ? "wfpu.exe" : _store.InstallBinaries(_binarySource);
            _store.WritePending(new PendingConfirm(snapshot, deadline, sha, exe));
            _deadman.Schedule(exe, deadline, _store.Root);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            // A dead-man switch was asked for and cannot be guaranteed: do not leave the change in place.
            var (ok, msg) = RevertTo(snapshot, "dead-man task could not be scheduled");
            _store.ClearPending();
            return Result(op, ok ? "rolled-back" : "rollback-failed", ok ? ExitCodes.RolledBack : ExitCodes.RollbackFailed,
                $"could not schedule the dead-man task ({e.Message}); {msg}", plan, write, problems, snapshot);
        }
        return Result(op, "awaiting-confirm", ExitCodes.Ok,
            $"applied. Run 'wfpu confirm' before {deadline:HH:mm:ss} or it is reverted automatically (also after a reboot).",
            plan, write, problems, snapshot, deadline, warnings: warnings);
    }

    /// <summary>
    /// The effective config for merge/remove: the record on the machine plus or minus the file. Refuses
    /// without a trustworthy record, on an invalid file or result, and on a remove that drops the baseline.
    /// </summary>
    private (string? Text, QueryResult<ApplyView>? Refusal) Compose(ApplyRequest r, List<string> notes)
    {
        const string op = "apply";
        (string?, QueryResult<ApplyView>?) Refuse(string why, int exit = ExitCodes.Usage, PlanView? plan = null) =>
            (null, Result(op, "refused", exit, why + "; nothing was changed", plan));

        Ledger? applied;
        try { applied = _live.Ledger(); }
        catch (Exception e) when (e is InvalidDataException or System.Text.Json.JsonException)
        {
            return Refuse($"the applied-state record does not parse ({e.Message})");
        }
        if (applied?.ConfigJson is not { } baseJson || !applied.Source.StartsWith("wfp-provider", StringComparison.Ordinal))
            return Refuse("merge and remove need an applied config on the machine: apply a complete one with --mode replace first");
        if (applied.Sha256 != applied.ComputedSha256)
            return Refuse("the applied-state record does not match its hash; apply a complete config with --mode replace");

        // The ordinary merge/remove plan validates the file and the result against the same record.
        var check = _cfg.PlanDetailed(new PlanRequest(r.Path, r.Mode, CheckScopes(r.Scopes), null, r.AllowMissingInterfaces));
        if (check.Result.Data is not { Valid: true } view)
            return Refuse("the file, or the config it would produce, is not valid", check.Result.ExitCode, check.Result.Data);
        notes.AddRange(view.Diagnostics.Where(d => d.Code == "not-present").Select(d => $"{d.Path}: {d.Message}"));
        notes.Add($"only the {string.Join(", ", SupportedScopes)} scopes are applied; items in other scopes are recorded but not changed on the machine");

        string file = File.ReadAllText(r.Path);
        if (r.Mode == PlanMode.Merge) return (ConfigJson.Merge(baseJson, file), null);

        var spec = ConfigParser.Parse(file, removeProfile: true).Remove!;
        var baseline = spec.Singletons.Concat(spec.Link.Select(l => $"link.{l}")).ToList();
        if (baseline.Count > 0)
            return Refuse($"remove would relax the baseline ({string.Join(", ", baseline)}); use --mode replace with a reviewed, complete config", ExitCodes.Blocked);
        return (ConfigJson.Remove(baseJson, spec), null);
    }

    /// <summary>Everything wfpu owns in WFP is replaced by the compiled wfp and link objects plus the record.</summary>
    internal static WfpWritePlan BuildWritePlan(WfpSnapshot live, WfpuConfig effective, CompiledState compiled, byte[] record)
    {
        var desired = compiled.Objects.Where(o => WfpScopes.Contains(o.Scope)).ToList();
        var sublayers = desired.Select(o => o.Spec).OfType<WfpSublayerSpec>().ToList();
        var filters = desired.Select(o => o.Spec).OfType<WfpFilterSpec>().ToList();
        bool persistent = effective.Persistence?.Mode != PersistenceMode.Dynamic;
        return WfpWritePlan.Replace(live, new WfpProviderSpec(persistent, record), sublayers, filters);
    }

    /// <summary>Re-reads the machine: every wfp/link object must be unchanged, and the provider must hold this record.</summary>
    private List<string> Verify(string path, string sha, bool allowMissing, IReadOnlyList<string> scopes, string? text = null)
    {
        var problems = new List<string>();
        var t = _cfg.Test(new PlanRequest(path, PlanMode.Replace, scopes, null, allowMissing) { ConfigText = text });
        if (t.Data?.Actions is null) problems.Add($"verify could not run: {string.Join("; ", t.Unavailable)}");
        else
            foreach (var a in t.Data.Actions.Where(a => a.Action != PlanActions.Unchanged && (a.Verifiable || a.Action != PlanActions.Unknown)))
                problems.Add($"{a.Action} {a.Kind} {a.Label}{(a.Detail is null ? "" : $" ({a.Detail})")}");
        try
        {
            var ledger = _live.Ledger();
            if (ledger is null || !ledger.Source.StartsWith("wfp-provider", StringComparison.Ordinal))
                problems.Add("the wfpu provider's applied-state record was not found");
            else if (ledger.Sha256 != sha || ledger.ComputedSha256 != sha)
                problems.Add($"the wfpu provider holds a different record (sha256 {ledger.Sha256})");
        }
        catch (Exception e) when (e is InvalidDataException or System.Text.Json.JsonException)
        {
            problems.Add($"the wfpu provider's record does not parse: {e.Message}");
        }
        return problems;
    }

    // ------------------------------------------------------------------ revert / confirm / remove-all

    /// <summary>
    /// Goes back to <paramref name="snapshotDir"/>: re-applies the previous config, or removes everything
    /// wfpu owns when nothing was applied before. Returns success and a message; never throws for
    /// expected failures (the dead-man task has nobody to report to).
    /// </summary>
    private (bool Ok, string Message) RevertTo(string snapshotDir, string why)
    {
        List<string> failed;
        try { failed = RestoreScopes(_store.ReadScopes(snapshotDir)); }
        catch (Exception e) when (e is not OutOfMemoryException) { failed = [$"scope states unreadable: {e.Message}"]; }
        var (ok, message) = RevertWfp(snapshotDir, why);
        return failed.Count == 0 ? (ok, message) : (false, $"{message}; NOT restored: {string.Join("; ", failed)}. Snapshot: {snapshotDir}");
    }

    private (bool Ok, string Message) RevertWfp(string snapshotDir, string why)
    {
        try
        {
            var snap = _store.ReadSnapshot(snapshotDir);
            if (snap.ConfigJson is null)
            {
                var plan = WfpWritePlan.Replace(_readWfp(), null, [], []);
                _writer.Execute(plan);
                _store.ArchiveLedger(_now());
                var left = _readWfp();
                bool clean = !left.Providers.Any(p => p.Key == Ownership.ProviderKey)
                             && !left.Filters.Concat(left.BootTimeFilters).Any(f => f.ProviderKey == Ownership.ProviderKey);
                return clean
                    ? (true, $"reverted ({why}): nothing was applied before, so every wfpu WFP object was removed")
                    : (false, $"revert ({why}) removed wfpu's objects but some are still present");
            }

            string cfgPath = Path.Combine(snapshotDir, "previous-config.json");
            var run = _cfg.PlanDetailed(new PlanRequest(cfgPath, PlanMode.Replace, WfpScopes, null, AllowMissingInterfaces: true));
            if (run.Compiled is null || run.Live?.Wfp is null || run.Effective is null)
                return (false, $"revert ({why}) failed: the previous config no longer compiles or WFP could not be read; the current state was left in place. Snapshot: {snapshotDir}");
            var (record, sha) = AppliedRecord.Build(AppliedRecord.Canonical(snap.ConfigJson), "revert", $"wfpu {WfpuJson.Version}", _now());
            _writer.Execute(BuildWritePlan(run.Live.Wfp, run.Effective, run.Compiled, record));
            var problems = Verify(cfgPath, sha, allowMissing: true, WfpScopes);
            if (problems.Count > 0) return (false, $"reverted ({why}) to the previous config, but it did not verify: {string.Join("; ", problems.Take(5))}");
            _store.WriteLedger(record);
            return (true, $"reverted ({why}) to the config applied at {snap.AppliedAt ?? "?"}");
        }
        catch (Exception e) when (e is not OutOfMemoryException)
        {
            return (false, $"revert ({why}) failed: {e.Message}. Snapshot: {snapshotDir}");
        }
    }

    /// <summary>
    /// Restores every scope it can and returns what failed. One scope failing must not stop the others,
    /// or the WFP revert after it: that is what brings the network back.
    /// </summary>
    private List<string> RestoreScopes(IReadOnlyDictionary<string, string> states)
    {
        var failed = new List<string>();
        foreach (var (scope, state) in states)
        {
            var applier = _appliers.FirstOrDefault(x => x.Scope == scope);
            if (applier is null) { failed.Add($"{scope}: this build cannot restore it"); continue; }
            try { applier.Restore(state); }
            catch (Exception e) when (e is not OutOfMemoryException) { failed.Add($"{scope}: {e.Message}"); }
        }
        return failed;
    }

    /// <summary>True while an apply made with --confirm-timeout is neither confirmed nor reverted.</summary>
    public bool AwaitingConfirm()
    {
        try { return _store.Pending() is not null; }
        catch (Exception e) when (e is IOException or System.Text.Json.JsonException) { return true; }    // being written or removed
    }

    /// <summary>Keeps the last apply: cancels the dead-man task.</summary>
    public QueryResult<ApplyView> Confirm() => Logged(new HistoryEntry(default, "confirm", "") { Trigger = "user" }, ConfirmCore);

    private QueryResult<ApplyView> ConfirmCore()
    {
        const string op = "confirm";
        if (!_elevated()) return Result(op, "refused", ExitCodes.NeedsElevation, "confirm needs an elevated prompt (it deletes a SYSTEM task)");
        var pending = _store.Pending();
        if (pending is null) return Result(op, "nothing-to-do", ExitCodes.Ok, "no apply is awaiting confirmation");
        _deadman.Cancel();
        _store.ClearPending();
        return Named(Result(op, "confirmed", ExitCodes.Ok, "confirmed; the dead-man task was removed and the applied state stays", snapshot: pending.Snapshot));
    }

    /// <summary>
    /// Reverts the pending apply (or the most recent snapshot). With <paramref name="deadman"/> (the
    /// scheduled task) it only acts when an apply is still pending and its deadline has passed. With
    /// <paramref name="ifPending"/> it only acts when an apply is still pending, so a revert that arrives
    /// after the timer fired (or after confirm) never falls back to the most recent snapshot.
    /// </summary>
    public QueryResult<ApplyView> Revert(bool deadman = false, bool ifPending = false) =>
        Logged(new HistoryEntry(default, "revert", "") { Trigger = deadman ? "confirm-timeout" : "user" }, () => RevertCore(deadman, ifPending));

    private QueryResult<ApplyView> RevertCore(bool deadman, bool ifPending)
    {
        const string op = "revert";
        if (!_elevated()) return Result(op, "refused", ExitCodes.NeedsElevation, "revert needs an elevated prompt");
        _store.Secure();
        var pending = _store.Pending();
        if (ifPending && pending is null)
            return Result(op, "nothing-to-do", ExitCodes.Ok, "no apply is awaiting confirmation; nothing was reverted");
        if (deadman)
        {
            if (pending is null) return Result(op, "nothing-to-do", ExitCodes.Ok, "nothing pending (already confirmed)");
            if (_now() < pending.Deadline) return Result(op, "nothing-to-do", ExitCodes.Ok, $"deadline {pending.Deadline:o} not reached");
        }
        string? snapshot = pending?.Snapshot ?? _store.LatestSnapshot();
        if (snapshot is null) return Result(op, "refused", ExitCodes.Usage, "no snapshot to revert to");

        var (ok, msg) = RevertTo(snapshot, deadman ? "dead-man deadline passed without confirm" : "wfpu revert");
        if (ok)
        {
            _store.ClearPending();
            TryCancelDeadman();
        }
        SyncExpiry();
        return Named(Result(op, ok ? "reverted" : "rollback-failed", ok ? ExitCodes.Ok : ExitCodes.RollbackFailed, msg, snapshot: snapshot));
    }

    /// <summary>Break-glass: removes every WFP object wfpu owns (provider, sublayers, filters) and cancels a pending confirm.</summary>
    public QueryResult<ApplyView> RemoveAll(IReadOnlyList<string>? scopes = null) =>
        Logged(new HistoryEntry(default, "remove-all", "") { Trigger = "user" }, () => RemoveAllCore(scopes));

    private QueryResult<ApplyView> RemoveAllCore(IReadOnlyList<string>? scopes)
    {
        const string op = "remove-all";
        CheckScopes(scopes);
        if (!_elevated()) return Result(op, "refused", ExitCodes.NeedsElevation, "remove-all needs an elevated prompt");
        _store.Secure();
        var live = _readWfp();
        var prev = _live.Ledger() is { } l && l.Source.StartsWith("wfp-provider", StringComparison.Ordinal) ? l : null;
        string snapshot = _store.SaveSnapshot(_now(), prev?.ConfigJson, prev?.Mode, prev?.AppliedAt);
        var baseline = _store.Baseline();
        _store.SaveScopes(snapshot, _appliers.Where(x => baseline.ContainsKey(x.Scope)).ToDictionary(x => x.Scope, x => x.Capture()));
        var failed = RestoreScopes(baseline);
        if (failed.Count == 0) _store.ClearBaseline();
        var plan = WfpWritePlan.Replace(live, null, [], []);
        if (baseline.Count == 0 && plan.DeleteFilters.Count == 0 && plan.DeleteSublayers.Count == 0 && !plan.DeleteProvider)
        {
            _store.ClearPending();
            TryCancelDeadman();
            return Result(op, "nothing-to-do", ExitCodes.Ok, "wfpu owns no WFP objects", snapshot: snapshot);
        }
        WfpWriteResult write;
        try { write = _writer.Execute(plan); }
        catch (Exception e) when (e is WfpWriteException or WfpException)
        {
            return Result(op, "refused", ExitCodes.RolledBack, e.Message, snapshot: snapshot);
        }
        _store.ArchiveLedger(_now());
        _store.ClearPending();
        TryCancelDeadman();
        _expiry?.Cancel();
        if (failed.Count > 0)
            return Result(op, "rollback-failed", ExitCodes.RollbackFailed,
                $"wfpu's WFP objects were removed, but the earlier state was NOT restored for {string.Join("; ", failed)}", snapshot: snapshot);
        return Result(op, "removed", ExitCodes.Ok,
            $"removed {write.FiltersDeleted} filter(s), {write.SublayersDeleted} sublayer(s) and the wfpu provider. 'wfpu revert' re-applies the previous config.",
            write: write, snapshot: snapshot);
    }

    private void TryCancelDeadman()
    {
        try { _deadman.Cancel(); }
        catch (Exception e) when (e is InvalidOperationException or System.ComponentModel.Win32Exception) { }
    }
}
