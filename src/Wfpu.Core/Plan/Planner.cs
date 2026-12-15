using Wfpu.Compile;

namespace Wfpu.Plan;

/// <summary>Apply modes (.docs/cli/03-apply.md). There is deliberately no default.</summary>
public enum PlanMode { Merge, Remove, Replace }

/// <summary>Plan actions (stable tokens).</summary>
public static class PlanActions
{
    public const string Create = "create";
    public const string Update = "update";
    public const string Delete = "delete";
    public const string Unchanged = "unchanged";
    /// <summary>The live object could not be read (e.g. not elevated), so the action is not known.</summary>
    public const string Unknown = "unknown";
}

/// <summary>
/// One line of a plan. <c>Detail</c> explains an update (<c>key: live → desired</c>). <c>Replaces</c>
/// names an equivalent foreign object, which apply leaves alone (03, "Foreign objects are never
/// deleted"), so a migration can retire it afterwards. <c>Verifiable</c> is false for objects that
/// cannot be observed after creation (boot-time filters), which <c>test</c> skips.
/// </summary>
public sealed record PlanAction(
    string Scope,
    string Action,
    string Kind,
    string Id,
    string Item,
    string Label,
    string? Detail,
    string? Replaces,
    bool Verifiable);

/// <summary>A live object wfpu does not own but that affects the same traffic.</summary>
public sealed record ForeignObject(string Scope, string Kind, string Id, string Label, string? EquivalentTo, string? Note);

public sealed record PlanCounts(int Create, int Update, int Delete, int Unchanged, int Unknown)
{
    public int Changes => Create + Update + Delete;
}

public sealed record PlanResult(IReadOnlyList<PlanAction> Actions, IReadOnlyList<ForeignObject> Foreign, PlanCounts Counts);

/// <summary>
/// Diffs desired objects against live objects. Pure. The mode has already been applied to the config
/// (merge/remove produce an effective config), so the diff is always "make live equal desired" over
/// the selected scopes, deleting only managed objects (marked, or ledger-owned).
/// </summary>
public static class Planner
{
    /// <param name="desired">Compiled objects.</param>
    /// <param name="live">Live objects.</param>
    /// <param name="scopes">Scopes to plan; null or empty = all.</param>
    /// <param name="ledgerOwned">Kind/Id pairs the ledger says wfpu created, for kinds without on-object markers.</param>
    public static PlanResult Diff(IReadOnlyList<DesiredObject> desired, LiveState live, IReadOnlySet<string>? scopes = null,
        IReadOnlySet<(string Kind, string Id)>? ledgerOwned = null)
    {
        bool InScope(string scope) => scopes is null || scopes.Count == 0 || scopes.Contains(scope);
        ledgerOwned ??= new HashSet<(string, string)>();

        var actions = new List<PlanAction>();
        var matchedForeign = new Dictionary<LiveObject, DesiredObject>(ReferenceEqualityComparer.Instance);
        var liveByKey = live.Objects.GroupBy(o => (o.Kind, o.Id)).ToDictionary(g => g.Key, g => g.ToList());
        var desiredKeys = desired.Select(d => (d.Kind, d.Id)).ToHashSet();
        // Managed objects not at their deterministic key, claimed by a desired object with the same function.
        var adopted = new HashSet<LiveObject>(ReferenceEqualityComparer.Instance);

        foreach (var d in desired.Where(d => InScope(d.Scope)))
        {
            if (live.Unavailable.TryGetValue(d.Kind, out var why) || live.Unavailable.TryGetValue($"{d.Kind}/{d.Id}", out why)
                || d.Props.TryGetValue("persistence", out var pers) && live.Unavailable.TryGetValue($"{d.Kind}@{pers}", out why))
            {
                actions.Add(new PlanAction(d.Scope, PlanActions.Unknown, d.Kind, d.Id, d.Item, d.Label, why, null, d.Verifiable));
                continue;
            }
            bool marked = Kinds.Marked.Contains(d.Kind);
            liveByKey.TryGetValue((d.Kind, d.Id), out var candidates);
            // Marked kinds: only a managed object with the same id counts. State kinds: whatever is there.
            var current = candidates?.FirstOrDefault(o => !marked || o.Managed);

            if (current is null && marked && d.Signature is not null)
            {
                // Functional match: a wfpu-managed object that does the same thing under another key
                // (an older key scheme, or one built by hand with the wfpu provider) is kept, not churned.
                var same = live.Objects.FirstOrDefault(o => o.Managed && o.Kind == d.Kind && !desiredKeys.Contains((o.Kind, o.Id))
                    && !adopted.Contains(o) && o.Signature == d.Signature && PropsEqual(d.Props, o.Props));
                if (same is not null)
                {
                    adopted.Add(same);
                    actions.Add(new PlanAction(d.Scope, PlanActions.Unchanged, d.Kind, d.Id, d.Item, d.Label,
                        $"matched by function: live {same.Label}", null, d.Verifiable));
                    continue;
                }
            }

            if (current is null)
            {
                string? replaces = null;
                if (d.Signature is not null)
                {
                    var eq = live.Objects.FirstOrDefault(o => !o.Managed && o.Kind == d.Kind && o.Signature == d.Signature && !matchedForeign.ContainsKey(o));
                    if (eq is not null)
                    {
                        matchedForeign[eq] = d;
                        replaces = eq.Label;
                    }
                }
                // Rules are found by name, so a foreign rule called NA-<id> blocks creation.
                string? detail = candidates?.FirstOrDefault() is { } clash && d.Kind is Kinds.FirewallRule or Kinds.HyperVRule
                    ? $"a foreign rule with this name exists ({clash.Label}); apply refuses to take it over" : null;
                actions.Add(new PlanAction(d.Scope, PlanActions.Create, d.Kind, d.Id, d.Item, d.Label, detail, replaces, d.Verifiable));
                continue;
            }

            var diffs = d.Props
                .Where(kv => !string.Equals(current.Props.GetValueOrDefault(kv.Key, ""), kv.Value, StringComparison.Ordinal))
                .Select(kv => $"{kv.Key}: {Show(current.Props.GetValueOrDefault(kv.Key))} → {Show(kv.Value)}")
                .ToList();
            string? note = current.Note is null ? null : $" [{current.Note}]";
            actions.Add(diffs.Count == 0
                ? new PlanAction(d.Scope, PlanActions.Unchanged, d.Kind, d.Id, d.Item, d.Label, null, null, d.Verifiable)
                : new PlanAction(d.Scope, PlanActions.Update, d.Kind, d.Id, d.Item, d.Label, string.Join("; ", diffs) + note, null, d.Verifiable));
        }

        // Deletes: managed live objects (or ledger-owned state) that are no longer desired.
        foreach (var o in live.Objects.Where(o => InScope(o.Scope) && !desiredKeys.Contains((o.Kind, o.Id)) && !adopted.Contains(o)))
        {
            bool owned = Kinds.Marked.Contains(o.Kind) ? o.Managed : ledgerOwned.Contains((o.Kind, o.Id));
            if (owned) actions.Add(new PlanAction(o.Scope, PlanActions.Delete, o.Kind, o.Id, o.Item ?? "?", o.Label, null, null, true));
        }

        // Foreign objects that touch the same traffic (marked kinds only; state kinds are shown as updates).
        var foreign = live.Objects
            .Where(o => !o.Managed && Kinds.Marked.Contains(o.Kind) && InScope(o.Scope))
            .Select(o => new ForeignObject(o.Scope, o.Kind, o.Id, o.Label,
                matchedForeign.TryGetValue(o, out var d) ? $"{d.Item} {d.Component}" : null, o.Note))
            .ToList();

        var counts = new PlanCounts(
            actions.Count(a => a.Action == PlanActions.Create),
            actions.Count(a => a.Action == PlanActions.Update),
            actions.Count(a => a.Action == PlanActions.Delete),
            actions.Count(a => a.Action == PlanActions.Unchanged),
            actions.Count(a => a.Action == PlanActions.Unknown));
        return new PlanResult(actions, foreign, counts);
    }

    private static bool PropsEqual(IReadOnlyDictionary<string, string> d, IReadOnlyDictionary<string, string> l) =>
        d.All(kv => string.Equals(l.GetValueOrDefault(kv.Key, ""), kv.Value, StringComparison.Ordinal));

    private static string Show(string? v) => string.IsNullOrEmpty(v) ? "(none)" : v;
}
