using Wfpu.Compile;
using Wfpu.Config;
using Wfpu.Query;
using Wfpu.Readers;

namespace Wfpu.Plan;

/// <summary>Scopes, as used by <c>--scope</c> (03, "Scope limiting").</summary>
public static class Scopes
{
    public static readonly IReadOnlyList<string> All = ["link", "wfp", "firewall", "hyperv", "wsl", "wlan", "hosts", "host", "audit", "capture"];
}

public sealed record ValidateRequest(string Path, PlanMode Mode = PlanMode.Replace, string? BasePath = null, bool AllowMissingInterfaces = false);

public sealed record PlanRequest(
    string Path,
    PlanMode Mode,
    IReadOnlyList<string>? Scopes = null,
    string? BasePath = null,
    bool AllowMissingInterfaces = false,
    bool ExitCodeOnChange = false)
{
    /// <summary>The config text to plan instead of reading <see cref="Path"/> (apply's composed merge/remove result).</summary>
    internal string? ConfigText { get; init; }
}

/// <summary>How a config interface name resolved on this machine.</summary>
public sealed record ResolvedInterface(string Name, string? Alias, int? IfIndex, string? Guid, string? Status);

/// <summary>Data of <c>wfpu validate</c>.</summary>
public sealed record ValidateView(
    string File,
    string Mode,
    string Base,
    bool Valid,
    int Errors,
    int Warnings,
    IReadOnlyList<ConfigDiagnostic> Diagnostics,
    IReadOnlyList<ResolvedInterface> Interfaces,
    IReadOnlyDictionary<string, int>? Compiled);

/// <summary>Data of <c>wfpu plan</c> and <c>wfpu test</c>.</summary>
public sealed record PlanView(
    string File,
    string Mode,
    IReadOnlyList<string> Scopes,
    string Base,
    string? Name,
    bool Valid,
    IReadOnlyList<ConfigDiagnostic> Diagnostics,
    IReadOnlyList<ResolvedInterface> Interfaces,
    PlanCounts? Counts,
    IReadOnlyList<PlanAction> Actions,
    IReadOnlyList<ForeignObject> Foreign,
    bool? Drift);

/// <summary>Validate, plan and drift-test configs. Read-only.</summary>
public interface IConfigService
{
    QueryResult<ValidateView> Validate(ValidateRequest request);
    QueryResult<PlanView> Plan(PlanRequest request);

    /// <summary>Drift check: replace semantics, exit 0 (match), 3 (drift) or 7 (could not read some layers).</summary>
    QueryResult<PlanView> Test(PlanRequest request);
}

/// <summary>Supplies the live snapshot for a plan. Tests use a canned snapshot.</summary>
public interface ILiveSource
{
    LiveSnapshot Read(WfpuConfig effective, IReadOnlyList<DesiredObject> desired, IReadOnlySet<string> scopes);
    Ledger? Ledger();
}

/// <summary>Reads the live state with the in-box readers (read-only).</summary>
public sealed class MachineLiveSource : ILiveSource
{
    /// <summary>
    /// The applied state: the wfpu provider's data first (BFE's store is the source of truth), then the
    /// ledger file. Provider enumeration needing elevation falls back to the file silently.
    /// </summary>
    public Ledger? Ledger()
    {
        try
        {
            using var r = WfpReader.Open();
            if (Plan.Ledger.FromProvider(r.Providers()) is { } fromProvider) return fromProvider;
        }
        catch (WfpException) { }
        return Plan.Ledger.TryLoad();
    }

    private bool AppliedHadHyperV()
    {
        try
        {
            return Ledger()?.AppliedConfig is { } a
                   && (a.WslHyperV is not null || a.Rules.Any(r => ConfigValidator.ProgramOf(r, a)?.IsVm == true));
        }
        catch (Exception e) when (e is InvalidDataException or System.Text.Json.JsonException or IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    public LiveSnapshot Read(WfpuConfig effective, IReadOnlyList<DesiredObject> desired, IReadOnlySet<string> scopes)
    {
        var unavailable = new Dictionary<string, string>(StringComparer.Ordinal);
        bool Need(string scope) => scopes.Contains(scope);
        T? Try<T>(Func<T> read, string[] kinds) where T : class
        {
            try { return read(); }
            catch (WfpException e) when (e.AccessDenied)
            {
                foreach (var k in kinds) unavailable.TryAdd(k, "needs elevation");
            }
            catch (Exception e) when (e is not OutOfMemoryException)
            {
                foreach (var k in kinds) unavailable.TryAdd(k, e.Message);
            }
            return null;
        }

        var snap = new LiveSnapshot();
        if (Need("wfp") || Need("link"))
            snap = snap with { Wfp = Try(WfpSnapshot.Read, [Kinds.WfpProvider, Kinds.WfpSublayer, Kinds.WfpFilter]) };
        if (Need("firewall"))
            snap = snap with { Firewall = Try(FirewallReader.Read, [Kinds.FirewallProfile, Kinds.FirewallRule, Kinds.FirewallForeignAllow]) };
        // The Hyper-V reader starts PowerShell (and leaves a transcript), so only read it when needed.
        // Also read when the applied config had Hyper-V items, so that removing the last one is planned.
        if (Need("hyperv") && (desired.Any(d => d.Scope == "hyperv") || AppliedHadHyperV()))
            snap = snap with { HyperV = Try(() => HyperVReader.Read(), [Kinds.HyperVSetting, Kinds.HyperVRule, Kinds.HyperVForeignAllow]) };
        if (Need("wsl") && effective.WslConfig is { } wc)
            snap = snap with
            {
                WslConfig = Try(() =>
                {
                    string p = ConfigText.ExpandEnv(wc.Path);
                    return (IReadOnlyDictionary<string, Dictionary<string, string>>)(File.Exists(p)
                        ? IniFile.Parse(File.ReadAllText(p))
                        : new Dictionary<string, Dictionary<string, string>>(StringComparer.OrdinalIgnoreCase));
                }, [Kinds.WslConfigKey]),
            };
        if (Need("wlan"))
            snap = snap with { Wlan = Try(WlanReader.Read, [Kinds.WlanFilter]) };
        if (Need("hosts"))
            snap = snap with { Hosts = Try(() => HostsFile.Read(), [Kinds.HostsPin]) };
        if (Need("host"))
            snap = snap with { Registry = LiveState.ReadRegistry(effective.Registry.Values) };
        if (Need("audit") || Need("capture"))
            snap = snap with { Audit = Try(AuditReader.Read, [Kinds.AuditSubcategory, Kinds.EventLogSize, Kinds.Task]) };
        return snap with { Unavailable = unavailable };
    }
}

/// <summary>Default <see cref="IConfigService"/>.</summary>
public sealed class ConfigService(IConfigEnvironment env, ILiveSource live) : IConfigService
{
    public ConfigService() : this(new MachineConfigEnvironment(), new MachineLiveSource()) { }

    private sealed record Prepared(
        WfpuConfig? Effective,
        string BaseSource,
        List<ConfigDiagnostic> Diagnostics,
        IReadOnlyList<ResolvedInterface> Interfaces,
        CompiledState? Compiled,
        Ledger? Ledger)
    {
        public bool Valid => Effective is not null && Diagnostics.All(d => d.Severity != DiagnosticSeverity.Error);
    }

    /// <summary>Parse → effective config (mode) → semantic validation → compile.</summary>
    private Prepared Prepare(string path, PlanMode mode, string? basePath, bool allowMissing, string? text = null)
    {
        var diags = new List<ConfigDiagnostic>();
        var parsed = text is null
            ? ConfigParser.Load(path, removeProfile: mode == PlanMode.Remove)
            : ConfigParser.Parse(text, removeProfile: mode == PlanMode.Remove);
        diags.AddRange(parsed.Diagnostics);
        if (!parsed.Ok) return new Prepared(null, "-", diags, [], null, null);

        Ledger? ledger = null;
        WfpuConfig baseConfig = WfpuConfig.EmptyConfig;
        string baseSource = "none (replace)";
        if (mode != PlanMode.Replace)
        {
            if (basePath is not null)
            {
                var b = ConfigParser.Load(basePath, removeProfile: false);
                diags.AddRange(b.Diagnostics.Select(d => d with { Path = $"{basePath}: {d.Path}" }));
                if (!b.Ok) return new Prepared(null, basePath, diags, [], null, null);
                baseConfig = b.Config!;
                baseSource = basePath;
            }
            else
            {
                try { ledger = live.Ledger(); }
                catch (Exception e) when (e is InvalidDataException or System.Text.Json.JsonException or IOException or UnauthorizedAccessException)
                {
                    diags.Add(new(DiagnosticSeverity.Error, "ledger", Wfpu.Plan.Ledger.DefaultPath, e.Message));
                    return new Prepared(null, "ledger", diags, [], null, null);
                }
                if (ledger?.AppliedConfig is { } applied)
                {
                    baseConfig = applied;
                    baseSource = $"applied state ({ledger.Source})";
                }
                else
                {
                    baseSource = "empty (nothing recorded as applied)";
                    diags.Add(new(DiagnosticSeverity.Warning, "no-base", "$",
                        "no applied state (wfpu provider data or ledger) and no --base: references resolve against this file only. Pass --base <applied config> to plan against what is applied."));
                }
            }
        }
        else
        {
            try { ledger = live.Ledger(); }
            catch (Exception e) when (e is InvalidDataException or System.Text.Json.JsonException or IOException or UnauthorizedAccessException)
            {
                diags.Add(new(DiagnosticSeverity.Warning, "ledger", Wfpu.Plan.Ledger.DefaultPath, e.Message));
            }
        }

        WfpuConfig effective = mode switch
        {
            PlanMode.Merge => ConfigOps.Merge(baseConfig, parsed.Config!),
            PlanMode.Remove => ConfigOps.Remove(baseConfig, parsed.Remove!),
            _ => parsed.Config!,
        };
        if (mode == PlanMode.Remove && basePath is not null || mode == PlanMode.Remove && ledger?.AppliedConfig is not null)
            diags.AddRange(ConfigOps.Unmatched(baseConfig, parsed.Remove!)
                .Select(k => new ConfigDiagnostic(DiagnosticSeverity.Warning, "not-present", k, "not in the base config; nothing to remove")));

        diags.AddRange(ConfigValidator.Validate(effective, env, new ValidateOptions(allowMissing), mode == PlanMode.Remove ? baseConfig : null));

        var ifs = effective.Interfaces.Select(kv =>
        {
            var info = InterfaceResolver.Resolve(kv.Value, env.Interfaces);
            return new ResolvedInterface(kv.Key, info?.Alias, info?.IfIndex, info?.Guid, info?.Status);
        }).ToList();

        if (diags.Any(d => d.Severity == DiagnosticSeverity.Error)) return new Prepared(effective, baseSource, diags, ifs, null, ledger);
        var compiled = Compiler.Compile(effective, env.Interfaces);
        diags.AddRange(compiled.Diagnostics.Where(d => !diags.Any(x => x.Code == d.Code && x.Path == d.Path)));
        return new Prepared(effective, baseSource, diags, ifs, compiled, ledger);
    }

    private static string ModeName(PlanMode m) => m.ToString().ToLowerInvariant();

    public QueryResult<ValidateView> Validate(ValidateRequest r)
    {
        var p = Prepare(r.Path, r.Mode, r.BasePath, r.AllowMissingInterfaces);
        var compiled = p.Compiled?.Objects.GroupBy(o => o.Kind).ToDictionary(g => g.Key, g => g.Count());
        int errors = p.Diagnostics.Count(d => d.Severity == DiagnosticSeverity.Error);
        var view = new ValidateView(r.Path, ModeName(r.Mode), p.BaseSource, p.Valid, errors,
            p.Diagnostics.Count - errors, p.Diagnostics, p.Interfaces, compiled);
        return new QueryResult<ValidateView>("validate", view, [], [], p.Valid ? ExitCodes.Ok : ExitCodes.Usage);
    }

    public QueryResult<PlanView> Plan(PlanRequest r) => Run(r, test: false).Result;

    public QueryResult<PlanView> Test(PlanRequest r) => Run(r with { Mode = PlanMode.Replace }, test: true).Result;

    /// <summary>A plan plus what apply needs to execute it: the effective config, compiled objects and the live snapshot read.</summary>
    internal sealed record PlanRun(QueryResult<PlanView> Result, WfpuConfig? Effective, CompiledState? Compiled, LiveSnapshot? Live, Ledger? Ledger);

    /// <summary><see cref="Plan"/>, keeping the intermediate results (for apply).</summary>
    internal PlanRun PlanDetailed(PlanRequest r) => Run(r, test: false);

    private PlanRun Run(PlanRequest r, bool test)
    {
        var scopes = (r.Scopes is { Count: > 0 } ? r.Scopes : Scopes.All).ToHashSet(StringComparer.Ordinal);
        foreach (var s in scopes.Where(s => !Scopes.All.Contains(s)))
            throw new ArgumentException($"unknown scope '{s}' (valid: {string.Join(", ", Scopes.All)})");

        var p = Prepare(r.Path, r.Mode, r.BasePath, r.AllowMissingInterfaces, r.ConfigText);
        string view = test ? "test" : "plan";
        var scopeList = Scopes.All.Where(scopes.Contains).ToList();
        if (!p.Valid || p.Compiled is null)
            return new PlanRun(new QueryResult<PlanView>(view, new PlanView(r.Path, ModeName(r.Mode), scopeList, p.BaseSource, p.Effective?.Name, false,
                p.Diagnostics, p.Interfaces, null, [], [], null), [], [], ExitCodes.Usage), p.Effective, null, null, p.Ledger);

        var snapshot = live.Read(p.Effective!, p.Compiled.Objects, scopes);
        var managedIfs = p.Interfaces.Where(i => i.Guid is not null).Select(i => i.Guid!);
        var state = LiveState.Build(snapshot, p.Effective!, new InterfaceMap(env.Interfaces), managedIfs);
        var result = Planner.Diff(p.Compiled.Objects, state, scopes, p.Ledger?.Owned);

        // Objects that may legitimately be unreadable (boot-time filters) do not make a run partial.
        var unavailable = result.Actions.Where(a => a.Action == PlanActions.Unknown && a.Verifiable)
            .Select(a => $"{a.Kind}: {a.Detail}").Distinct().ToList();
        bool drift = result.Actions.Any(a => a.Action is PlanActions.Create or PlanActions.Update or PlanActions.Delete);
        int exit = test
            ? drift ? ExitCodes.Drift : unavailable.Count > 0 ? ExitCodes.Partial : ExitCodes.Ok
            : unavailable.Count > 0 ? ExitCodes.Partial : r.ExitCodeOnChange && result.Counts.Changes > 0 ? ExitCodes.Drift : ExitCodes.Ok;
        var warnings = new List<string>();
        if (result.Actions.FirstOrDefault(a => !a.Verifiable && a.Action == PlanActions.Unknown) is { } bt)
            warnings.Add($"boot-time filters could not be read back ({bt.Detail}); they are not counted");
        return new PlanRun(new QueryResult<PlanView>(view, new PlanView(r.Path, ModeName(r.Mode), scopeList, p.BaseSource, p.Effective!.Name, true,
            p.Diagnostics, p.Interfaces, result.Counts, result.Actions, result.Foreign, test ? drift : null), unavailable, warnings, exit),
            p.Effective, p.Compiled, snapshot, p.Ledger);
    }
}
