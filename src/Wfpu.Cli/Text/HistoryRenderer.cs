using System.Globalization;
using Wfpu.Apply;

namespace Wfpu.Cli.Text;

/// <summary>Text of <c>wfpu history</c>.</summary>
internal static class HistoryRenderer
{
    public static Action<HistoryView, TextWriter> For(bool details) => (v, w) => Render(v, w, details);

    private static string When(DateTimeOffset t) => t.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);

    private static void Render(HistoryView v, TextWriter w, bool details)
    {
        if (v.Entries.Count == 0)
        {
            w.WriteLine("No history: nothing has been applied on this machine.");
            return;
        }
        if (details)
        {
            foreach (var e in v.Entries)
            {
                w.WriteLine($"{When(e.At)}  {Action(e)}  {Result(e)}  {Subject(e)}");
                if (e.ConfirmBy is { } by && e.Later is null) w.WriteLine($"    confirm by {When(by)}");
                if (e.Message is not null) w.WriteLine($"    {e.Message}");
                foreach (var c in e.Changes) w.WriteLine($"    {c}");
                if (e.Snapshot is not null) w.WriteLine($"    snapshot: {e.Snapshot}");
                w.WriteLine();
            }
        }
        else
        {
            var t = new Table("WHEN", "ACTION", "RESULT", "CHANGES", "FILE");
            foreach (var e in v.Entries) t.Add(When(e.At), Action(e), Result(e), Summary(e.Changes), Subject(e));
            t.Write(w);
            w.WriteLine();
        }
        if (v.Entries.Any(e => !e.Recorded))
            w.WriteLine("(not recorded): from before wfpu kept a history, rebuilt from its snapshots. They hold no file names or confirms.");
        if (v.Entries.Count < v.Total) w.WriteLine($"Showing {v.Entries.Count} of {v.Total}; use --all or --limit.");
    }

    private static string Action(HistoryEntry e) => e.Operation switch
    {
        "apply" => $"apply {e.Mode ?? "?"}",
        "revert" when e.Trigger == "confirm-timeout" => "auto-revert",
        _ => e.Operation,
    };

    private static string Result(HistoryEntry e) => e.Later is null ? e.Outcome
        : e.Later == "reverted" ? $"{(e.Outcome == "awaiting-confirm" ? "applied" : e.Outcome)}, reverted" : e.Later;

    private static string Subject(HistoryEntry e)
    {
        string what = e.Detail ?? e.File ?? (e.Operation == "remove-all" ? "" : "(not recorded)");
        return e.Operation switch { "revert" => $"undid {what}", "confirm" => $"kept {what}", _ => what };
    }

    /// <summary>"+2 hosts, -1 rules": counts per section, rules and hosts first, at most three so a row stays short.</summary>
    private static string Summary(IReadOnlyList<string> changes)
    {
        if (changes.Count == 0) return "-";
        var parts = changes.GroupBy(c => (Sign: c[0], Section: c[1..].Split('.')[0]))
            .OrderBy(g => g.Key.Section switch { "rules" => 0, "hosts" => 1, _ => 2 })
            .Select(g => $"{g.Key.Sign}{g.Count()} {g.Key.Section}").ToList();
        return string.Join(", ", parts.Take(3)) + (parts.Count > 3 ? ", ..." : "");
    }
}
