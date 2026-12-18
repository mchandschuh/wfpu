using Wfpu.Apply;
using Wfpu.Config;
using Wfpu.Plan;

namespace Wfpu.Cli.Text;

/// <summary>Text rendering for validate, plan and test.</summary>
internal static class PlanRenderers
{
    public static void Diagnostics(IReadOnlyList<ConfigDiagnostic> diags, TextWriter w)
    {
        foreach (var d in diags.OrderBy(d => d.Severity))
            w.WriteLine($"  {(d.Severity == DiagnosticSeverity.Error ? "error  " : "warning")} [{d.Code}] {d.Path}: {d.Message}");
    }

    private static void Interfaces(IReadOnlyList<ResolvedInterface> ifs, TextWriter w)
    {
        foreach (var i in ifs)
            w.WriteLine(i.IfIndex is null
                ? $"  {i.Name,-12} → (not found on this machine)"
                : $"  {i.Name,-12} → {i.Alias} (ifIndex {i.IfIndex}, {i.Status}, {i.Guid})");
    }

    public static void Validate(ValidateView v, TextWriter w)
    {
        w.WriteLine($"config     {v.File}");
        w.WriteLine($"mode       {v.Mode}   base: {v.Base}");
        w.WriteLine($"result     {(v.Valid ? "valid" : "INVALID")}: {v.Errors} error(s), {v.Warnings} warning(s)");
        if (v.Interfaces.Count > 0)
        {
            w.WriteLine("interfaces");
            Interfaces(v.Interfaces, w);
        }
        if (v.Compiled is { Count: > 0 } c)
            w.WriteLine("compiles   " + string.Join(", ", c.Select(kv => $"{kv.Value} {kv.Key}")));
        if (v.Diagnostics.Count > 0)
        {
            w.WriteLine();
            Diagnostics(v.Diagnostics, w);
        }
    }

    public static Action<PlanView, TextWriter> Plan(bool all) => (v, w) => Render(v, w, all);

    private static void Render(PlanView v, TextWriter w, bool all)
    {
        w.WriteLine($"config     {v.File}{(v.Name is null ? "" : $" ({v.Name})")}");
        w.WriteLine($"mode       {v.Mode}   scopes: {string.Join(",", v.Scopes)}   base: {v.Base}");
        if (v.Interfaces.Count > 0)
        {
            w.WriteLine("interfaces");
            Interfaces(v.Interfaces, w);
        }
        if (v.Diagnostics.Count > 0)
        {
            w.WriteLine();
            Diagnostics(v.Diagnostics, w);
        }
        if (!v.Valid || v.Counts is null)
        {
            w.WriteLine();
            w.WriteLine("Not planned: fix the errors above.");
            return;
        }

        w.WriteLine();
        var t = new Table("SCOPE", "ACTION", "ITEM", "OBJECT", "DETAIL");
        foreach (var a in v.Actions.Where(a => all || a.Action != PlanActions.Unchanged))
        {
            string detail = a.Detail ?? "";
            if (a.Replaces is not null) detail = (detail.Length > 0 ? detail + "; " : "") + $"replaces foreign {a.Replaces}";
            if (!a.Verifiable) detail = (detail.Length > 0 ? detail + "; " : "") + "not verifiable after boot";
            t.Add(a.Scope, a.Action, a.Item, a.Label, detail);
        }
        if (t.Count > 0) t.Write(w);
        else w.WriteLine("No changes.");
        var c = v.Counts;
        w.WriteLine();
        w.WriteLine($"{c.Create} create · {c.Update} update · {c.Delete} delete · {c.Unchanged} unchanged" +
                    (c.Unknown > 0 ? $" · {c.Unknown} unknown (could not read; run elevated)" : "") +
                    (!all && c.Unchanged > 0 ? "   (use --all to list unchanged objects)" : ""));
        if (v.Drift is { } drift) w.WriteLine(drift ? "DRIFT: the live state does not match the config." : "In sync: the live state matches the config.");

        if (v.Foreign.Count > 0)
        {
            w.WriteLine();
            w.WriteLine("Foreign objects on the same traffic (wfpu never changes these; retire them after apply):");
            var f = new Table("SCOPE", "KIND", "OBJECT", "EQUIVALENT TO", "NOTE");
            foreach (var x in v.Foreign) f.Add(x.Scope, x.Kind, x.Label, x.EquivalentTo ?? "-", x.Note ?? "");
            f.Write(w, "  ");
        }
        w.WriteLine();
        w.WriteLine(v.Drift is null ? "Plan only: nothing was changed." : "Read-only check: nothing was changed.");
    }

    /// <summary>apply / confirm / revert / remove-all.</summary>
    public static void Apply(ApplyView v, TextWriter w)
    {
        // The plan was already shown before the confirmation prompt; show it again only when it was not.
        if (v.Plan is not null && v.Outcome is "dry-run" or "refused" or "unchanged") Render(v.Plan, w, all: false);
        if (v.Write is { } r)
        {
            w.WriteLine();
            w.WriteLine($"WFP transaction committed: deleted {r.FiltersDeleted} filter(s), {r.SublayersDeleted} sublayer(s){(r.ProviderDeleted ? ", the provider" : "")}; " +
                        $"added {(r.ProviderAdded ? "the provider, " : "")}{r.SublayersAdded} sublayer(s), {r.FiltersAdded} filter(s).");
        }
        if (v.VerifyProblems.Count > 0)
        {
            w.WriteLine();
            w.WriteLine("Verify found:");
            foreach (var p in v.VerifyProblems) w.WriteLine($"  - {p}");
        }
        w.WriteLine();
        w.WriteLine($"{v.Operation}: {v.Outcome.ToUpperInvariant()}{(v.Message is null ? "" : $". {v.Message}")}");
        if (v.File is not null) w.WriteLine($"{(v.Operation == "confirm" ? "kept" : "undid")}:     {v.File}");
        if (v.Snapshot is not null) w.WriteLine($"snapshot: {v.Snapshot}");
        if (v.ConfirmBy is { } by) w.WriteLine($"dead-man task {v.DeadmanTask} reverts at {by:yyyy-MM-dd HH:mm:ss} unless 'wfpu confirm' runs first.");
    }
}
