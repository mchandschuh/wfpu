using Wfpu.Compile;
using Wfpu.Config;
using Wfpu.Plan;
using Wfpu.Readers;

namespace Wfpu.Apply;

/// <summary>What one apply run knows when it asks a scope to act.</summary>
public sealed record ScopeContext(
    WfpuConfig Config,
    IReadOnlyList<PlanAction> Actions,
    IReadOnlyList<DesiredObject> Desired,
    LiveSnapshot Live)
{
    public IEnumerable<PlanAction> Changes(string kind) =>
        Actions.Where(a => a.Kind == kind && a.Action is PlanActions.Create or PlanActions.Update or PlanActions.Delete);

    public DesiredObject Wanted(PlanAction a) => Desired.First(d => d.Kind == a.Kind && d.Id == a.Id);
}

/// <summary>
/// Applies one non-WFP scope. These stores have no transactions, so safety comes from ordering
/// (<see cref="Tighten"/> before the WFP transaction, <see cref="Converge"/> after) and from
/// <see cref="Capture"/>/<see cref="Restore"/>, which revert and the dead-man switch use.
/// </summary>
public interface IScopeApplier
{
    string Scope { get; }

    /// <summary>Reasons to refuse the whole apply. Checked before anything changes.</summary>
    IReadOnlyList<string> Refusals(ScopeContext c);

    /// <summary>Everything this scope can change, as it is now.</summary>
    string Capture();

    /// <summary>Changes that only close things (defaults to block, foreign allow rules off).</summary>
    void Tighten(ScopeContext c);

    /// <summary>Delete what is no longer wanted, then create what is.</summary>
    void Converge(ScopeContext c);

    /// <summary>Puts back a <see cref="Capture"/>d state.</summary>
    void Restore(string captured);
}
