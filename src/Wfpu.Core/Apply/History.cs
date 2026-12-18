using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Wfpu.Config;
using Wfpu.Plan;
using Wfpu.Query;

namespace Wfpu.Apply;

/// <summary>
/// One operation that changed what is applied, or tried to. Written as one line of <c>history.jsonl</c>.
/// </summary>
/// <param name="At">When it took effect: the applied-state record's own time when it wrote one.</param>
/// <param name="Operation">apply, allow, expire, confirm, revert, remove-all, or unknown (rebuilt entries only).</param>
/// <param name="Outcome">applied, awaiting-confirm, confirmed, reverted, removed, rolled-back, rollback-failed or failed.</param>
public sealed record HistoryEntry(DateTimeOffset At, string Operation, string Outcome)
{
    /// <summary>merge, remove or replace, for an apply.</summary>
    public string? Mode { get; init; }
    /// <summary>Full path of the applied file. In a view, confirm and revert carry the file of the apply they kept or undid.</summary>
    public string? File { get; init; }
    /// <summary>What the operation was about when there is no file: the domain of an allow.</summary>
    public string? Detail { get; init; }
    /// <summary>user, confirm-timeout (the dead-man task) or expiry (the wfpu-expire task). Null when not known.</summary>
    public string? Trigger { get; init; }
    /// <summary>The snapshot an apply saved, or the one a confirm kept or a revert went back to.</summary>
    public string? Snapshot { get; init; }
    /// <summary>Deadline of an apply made with --confirm-timeout.</summary>
    public DateTimeOffset? ConfirmBy { get; init; }
    /// <summary>SHA-256 of the config in effect afterwards; null when nothing is applied.</summary>
    public string? Sha256 { get; init; }
    public string? Tool { get; init; }
    public string? Message { get; init; }
    /// <summary>Config items that differ from before, as +rules.x, -hosts.y, ~addressSets.z.</summary>
    public IReadOnlyList<string> Changes { get; init; } = [];
    /// <summary>False when the entry was rebuilt from a snapshot because wfpu kept no history then.</summary>
    public bool Recorded { get; init; } = true;
    /// <summary>In a view, what became of an apply afterwards: confirmed or reverted.</summary>
    public string? Later { get; init; }
}

/// <summary>Data of <c>wfpu history</c>, newest first. <c>Total</c> counts entries before the limit.</summary>
public sealed record HistoryView(string Source, int Total, IReadOnlyList<HistoryEntry> Entries);

/// <summary>
/// Builds the history: the log wfpu writes, plus what the snapshots show about operations before it.
/// <para>Each snapshot holds the config, mode and time in effect <em>before</em> its operation, so the next
/// snapshot (or the ledger, for the last one) tells how that operation ended. File names were never in
/// the snapshots and cannot be recovered; confirms leave no trace either.</para>
/// </summary>
internal static class HistoryBuilder
{
    private sealed record State(string? ConfigJson, string? Mode, DateTimeOffset? At);
    private sealed record Step(string Path, DateTimeOffset At, State Before);

    public static QueryResult<HistoryView> Build(StateStore store, int? limit)
    {
        var warnings = new List<string>();
        var log = store.ReadHistory(warnings);
        var all = log.Concat(Rebuild(store, log, warnings)).OrderBy(e => e.At).ToList();

        var view = all.Select((e, i) =>
        {
            if (e.Snapshot is null) return e;
            bool Same(HistoryEntry x) => string.Equals(x.Snapshot, e.Snapshot, StringComparison.OrdinalIgnoreCase);
            return e.Operation is "confirm" or "revert"
                ? e with { File = all.Take(i).LastOrDefault(x => Same(x) && x.Operation is not ("confirm" or "revert"))?.File }
                : e with { Later = all.Skip(i + 1).LastOrDefault(x => Same(x) && x.Outcome is "confirmed" or "reverted")?.Outcome };
        }).Reverse().ToList();

        return new("history", new HistoryView(store.HistoryPath, view.Count, limit is { } n ? view.Take(n).ToList() : view),
            [], warnings, ExitCodes.Ok);
    }

    private static List<HistoryEntry> Rebuild(StateStore store, List<HistoryEntry> log, List<string> warnings)
    {
        var steps = new List<Step>();
        foreach (var dir in store.Snapshots())
        {
            try
            {
                var s = store.ReadSnapshot(dir);
                if (s.SavedAt is not { } at) throw new InvalidDataException("no savedAt");
                steps.Add(new Step(dir, at, new State(s.ConfigJson, s.Mode, Time(s.AppliedAt))));
            }
            catch (Exception e) when (Unreadable(e)) { warnings.Add($"snapshot {dir} skipped: {e.Message}"); }
        }
        if (steps.Count == 0) return [];

        State Load(string path)
        {
            try
            {
                return Ledger.TryLoad(path) is { } l ? new State(l.ConfigJson, l.Mode, Time(l.AppliedAt)) : new State(null, null, null);
            }
            catch (Exception e) when (Unreadable(e))
            {
                warnings.Add($"{path} skipped: {e.Message}");
                return new State(null, null, null);
            }
        }
        var current = Load(store.LedgerPath);
        var archives = store.ArchivedLedgers().Select(a => (a.At, State: Load(a.Path))).ToList();
        string? pending = store.Pending()?.Snapshot;

        var found = new List<HistoryEntry>();
        for (int i = 0; i < steps.Count; i++)
        {
            var (path, at, before) = steps[i];
            var after = i + 1 < steps.Count ? steps[i + 1].Before : current;
            var until = i + 1 < steps.Count ? steps[i + 1].At : DateTimeOffset.MaxValue;
            // The ledger is archived when wfpu's objects are removed: by remove-all, or by a revert to "nothing applied".
            var removed = archives.Where(a => a.At >= Seconds(at) && a.At <= until).ToList();
            bool logged = log.Any(e => string.Equals(e.Snapshot, path, StringComparison.OrdinalIgnoreCase)
                                       && e.Operation is not ("confirm" or "revert"));

            HistoryEntry Op(string operation, string outcome, State? result, string? mode = null) => new(at, operation, outcome)
            {
                Mode = mode, Snapshot = path, Recorded = false, Sha256 = result?.ConfigJson is { } c ? Ledger.Hash(c) : null,
                Changes = result is null ? [] : ConfigChanges.Between(before.ConfigJson, result.ConfigJson),
            };
            HistoryEntry Back(DateTimeOffset when) => new(when, "revert", "reverted")
            {
                Snapshot = path, Recorded = false, Sha256 = before.ConfigJson is { } c ? Ledger.Hash(c) : null,
            };

            HistoryEntry op;
            HistoryEntry? revert = null;
            if (after.ConfigJson is not null && after.At == at)
                op = Op("apply", string.Equals(path, pending, StringComparison.OrdinalIgnoreCase) ? "awaiting-confirm" : "applied", after, after.Mode);
            else if (after.ConfigJson is not null && after.Mode == "revert" && after.At > at)
            {
                op = removed.Count > 0 ? Op("remove-all", "removed", new State(null, null, null)) : Op("apply", "applied", null);
                revert = Back(after.At.Value);
            }
            else if (after.ConfigJson is null && before.ConfigJson is not null)
                op = Op("remove-all", "removed", after);
            else if (after.ConfigJson is null && removed.FirstOrDefault(a => a.State.At == at) is { State: { } applied } archive)
            {
                op = Op("apply", "applied", applied, applied.Mode);
                revert = Back(archive.At);
            }
            else
                op = Op("unknown", "failed", null) with { Message = "the config was the same afterwards: it failed, or had nothing to do" };

            if (!logged) found.Add(op);
            // A logged revert, or a logged apply that rolled itself back, already tells this.
            if (revert is not null && !log.Any(e => string.Equals(e.Snapshot, path, StringComparison.OrdinalIgnoreCase)
                                                    && e.Outcome is "reverted" or "rolled-back" or "rollback-failed")) found.Add(revert);
        }
        return found;
    }

    private static DateTimeOffset Seconds(DateTimeOffset t) => DateTimeOffset.FromUnixTimeSeconds(t.ToUnixTimeSeconds());

    internal static DateTimeOffset? Time(string? s) =>
        DateTimeOffset.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out var t) ? t : null;

    internal static bool Unreadable(Exception e) =>
        e is IOException or UnauthorizedAccessException or InvalidDataException or JsonException or FormatException;
}

/// <summary>Item-level difference between two applied configs.</summary>
internal static class ConfigChanges
{
    private static readonly string[] Ignored = ["$schema", "schemaVersion", "name", "description"];
    private static readonly string[] Maps = ["interfaces", "addressSets", "macSets", "programs", "link"];

    public static IReadOnlyList<string> Between(string? before, string? after)
    {
        var a = Items(before);
        var b = Items(after);
        return
        [
            .. b.Keys.Where(k => !a.ContainsKey(k)).Select(k => "+" + k),
            .. a.Keys.Where(k => !b.ContainsKey(k)).Select(k => "-" + k),
            .. b.Keys.Where(k => a.TryGetValue(k, out var old) && !JsonNode.DeepEquals(old, b[k])).Select(k => "~" + k),
        ];
    }

    private static Dictionary<string, JsonNode?> Items(string? json)
    {
        var items = new Dictionary<string, JsonNode?>(StringComparer.Ordinal);
        if (json is null || JsonNode.Parse(json) is not JsonObject root) return items;
        foreach (var (section, value) in root)
        {
            if (Ignored.Contains(section)) continue;
            if (section == "rules" && value is JsonArray rules)
                foreach (var r in rules) items[$"rules.{r?["id"]}"] = r;
            else if (section == "hosts" && value is JsonArray hosts)
                foreach (var h in hosts)
                    foreach (var name in h?["names"] as JsonArray ?? []) items[$"hosts.{name}"] = h!["address"];
            else if (Maps.Contains(section) && value is JsonObject map)
                foreach (var (key, v) in map) items[$"{section}.{key}"] = v;
            else items[section] = value;
        }
        return items;
    }
}

public sealed partial class ApplyService
{
    /// <summary>What was applied, confirmed, reverted and removed, newest first. Read-only; needs no elevation.</summary>
    public QueryResult<HistoryView> History(int? limit = null)
    {
        if (limit is < 1) throw new ArgumentException("--limit must be at least 1");
        return HistoryBuilder.Build(_store, limit);
    }

    /// <summary>Adds the file whose apply saved the result's snapshot, from the history. Never fails the operation.</summary>
    private QueryResult<ApplyView> Named(QueryResult<ApplyView> result)
    {
        if (result.Data?.Snapshot is not { } snapshot) return result;
        try
        {
            string? file = _store.ReadHistory([]).LastOrDefault(e => e.Operation is not ("confirm" or "revert")
                && string.Equals(e.Snapshot, snapshot, StringComparison.OrdinalIgnoreCase))?.File;
            return file is null ? result : result with { Data = result.Data with { File = file } };
        }
        catch (Exception e) when (HistoryBuilder.Unreadable(e)) { return result; }
    }

    private Ledger? RecordedState()
    {
        try { return Ledger.TryLoad(_store.LedgerPath); }
        catch (Exception e) when (HistoryBuilder.Unreadable(e)) { return null; }
    }

    /// <summary>
    /// Runs one operation and adds it to the history when it changed the machine or tried to. What was
    /// refused, cancelled or had nothing to do is not logged. The history never decides the result: the
    /// change is already made, so failing to log it is only a warning.
    /// </summary>
    private QueryResult<ApplyView> Logged(HistoryEntry about, Func<QueryResult<ApplyView>> run)
    {
        var before = RecordedState();
        var result = run();
        string? outcome = result.Data?.Outcome switch
        {
            "applied" or "awaiting-confirm" or "confirmed" or "reverted" or "removed" or "rolled-back" or "rollback-failed" => result.Data.Outcome,
            "refused" when result.ExitCode == ExitCodes.RolledBack => "failed", // the write was tried and aborted
            _ => null,
        };
        if (outcome is null) return result;
        try
        {
            var after = RecordedState();
            var at = after?.AppliedAt != before?.AppliedAt ? HistoryBuilder.Time(after?.AppliedAt) : null;
            _store.AppendHistory(about with
            {
                At = at ?? _now(), Outcome = outcome, Snapshot = result.Data!.Snapshot, ConfirmBy = result.Data.ConfirmBy,
                Sha256 = after?.Sha256, Tool = $"wfpu {WfpuJson.Version}", Message = result.Data.Message,
                Changes = ConfigChanges.Between(before?.ConfigJson, after?.ConfigJson),
            });
            return result;
        }
        catch (Exception e) when (HistoryBuilder.Unreadable(e))
        {
            return result with { Warnings = [.. result.Warnings, $"could not write {_store.HistoryPath}: {e.Message}"] };
        }
    }
}
