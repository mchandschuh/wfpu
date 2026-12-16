using System.Diagnostics;
using Wfpu.Compile;
using Wfpu.Plan;
using Wfpu.Readers;

namespace Wfpu.Query;

/// <summary>
/// Read-only queries of the live network policy (.docs/cli/01-query.md). Implemented by
/// <see cref="QueryService"/>. Consumers can substitute their own implementation (for tests).
/// Nothing behind this interface changes machine state.
/// </summary>
public interface IQueryService
{
    QueryResult<SummaryView> Summary();
    QueryResult<InterfacesView> Interfaces();
    QueryResult<FiltersView> Filters(FilterQuery query);
    QueryResult<SublayersView> Sublayers();
    QueryResult<SessionsView> Sessions();
    QueryResult<FirewallView> Firewall(FirewallQuery query);
    QueryResult<WlanView> Wlan();
    QueryResult<NamesView> Names();
    QueryResult<WslView> Wsl(WslQuery query);
    QueryResult<AuditInfo> Audit();

    /// <summary>What wfpu last applied, read back from the machine (needs elevation for the WFP copy).</summary>
    QueryResult<AppliedView> Applied();
}

/// <summary>Live implementation of <see cref="IQueryService"/>. Stateless and safe to share.</summary>
public sealed class QueryService : IQueryService
{
    /// <summary>Layer kinds the lockdown uses: MAC frame, IP packet, transport, IP forward.</summary>
    public static readonly IReadOnlySet<string> CoreKinds = new HashSet<string> { "L2", "IP", "TP", "FWD" };

    private static readonly string[] KindOrder = ["L2", "IP", "TP", "FWD", "ALE", "OTHER"];

    public static int KindRank(string kind) => Array.IndexOf(KindOrder, kind);

    /// <summary>
    /// Dynamic user-mode sessions that could own hand-made dynamic filters: excludes Windows service
    /// accounts (NT AUTHORITY\*, e.g. the Defender Firewall and Teredo sessions in svchost), one entry per PID.
    /// </summary>
    public static IReadOnlyList<WfpSession> CandidateOwners(IEnumerable<WfpSession> sessions) =>
        sessions.Where(s => s.Dynamic && !s.KernelMode && s.ProcessId != 0
                            && !(s.User ?? "").StartsWith("NT AUTHORITY\\", StringComparison.OrdinalIgnoreCase))
            .GroupBy(s => s.ProcessId).Select(g => g.First()).OrderBy(s => s.ProcessId).ToList();

    // ------------------------------------------------------------------ helpers

    private sealed class Collector
    {
        public List<string> Unavailable { get; } = [];
        public List<string> Warnings { get; } = [];

        public T? Try<T>(Func<T> read, string what) where T : class
        {
            try { return read(); }
            catch (WfpException e) when (e.AccessDenied)
            {
                Unavailable.Add($"{what}: needs elevation (run from an elevated prompt)");
            }
            catch (Exception e) when (e is WfpException or InvalidOperationException or TimeoutException
                                          or System.ComponentModel.Win32Exception or System.Runtime.InteropServices.COMException
                                          or UnauthorizedAccessException or IOException)
            {
                Unavailable.Add($"{what}: {e.Message}");
            }
            return null;
        }

        public QueryResult<T> Result<T>(string view, T? data) where T : class
        {
            int code = data is null
                ? Unavailable.Any(u => u.Contains("elevation", StringComparison.Ordinal)) ? ExitCodes.NeedsElevation : ExitCodes.Partial
                : Unavailable.Count > 0 ? ExitCodes.Partial : ExitCodes.Ok;
            return new QueryResult<T>(view, data, Unavailable, Warnings, code);
        }
    }

    /// <summary>Adapter GUID (canonical) for an ifIndex, GUID or alias.</summary>
    private static string? ResolveInterface(string? spec, IReadOnlyList<InterfaceInfo> ifaces)
    {
        if (string.IsNullOrWhiteSpace(spec)) return null;
        var m = ifaces.FirstOrDefault(i => (int.TryParse(spec, out int idx) && i.IfIndex == idx)
                                           || Canon.IfGuid(i.Guid) == Canon.IfGuid(spec)
                                           || i.Alias.Equals(spec, StringComparison.OrdinalIgnoreCase));
        return m is not null ? Canon.IfGuid(m.Guid) : throw new ArgumentException($"unknown interface '{spec}'");
    }

    private static bool DenyAll(WlanSnapshot w) =>
        w.Filters.Any(f => f.List.EndsWith("deny", StringComparison.Ordinal) && f.Ssid.Length == 0);

    // ------------------------------------------------------------------ filters

    /// <exception cref="ArgumentException">Unknown <see cref="FilterQuery.Interface"/>.</exception>
    public QueryResult<FiltersView> Filters(FilterQuery q)
    {
        var c = new Collector();
        var adapters = InterfaceReader.Read();
        string? ifGuid = ResolveInterface(q.Interface, adapters);
        var snap = c.Try(WfpSnapshot.Read, "WFP filters");
        if (snap is null) return c.Result<FiltersView>("filters", null);

        IEnumerable<WfpFilter> f = snap.Filters;
        var allBoot = snap.AllBootTimeFilters;
        if (q.BootTime)
        {
            f = allBoot;
            if (snap.BootTimeError is { } be) c.Unavailable.Add($"boot-time filters: {be}");
        }
        if (!q.AllLayers && q.Layer is null) f = f.Where(x => CoreKinds.Contains(x.LayerKind));
        if (q.Layer is not null) f = f.Where(x => x.Layer.Contains(q.Layer, StringComparison.OrdinalIgnoreCase) || x.LayerKind.Equals(q.Layer, StringComparison.OrdinalIgnoreCase));
        if (q.Sublayer is not null) f = f.Where(x => x.Sublayer.Contains(q.Sublayer, StringComparison.OrdinalIgnoreCase) || x.SublayerKey.ToString().StartsWith(q.Sublayer, StringComparison.OrdinalIgnoreCase));
        if (ifGuid is not null)
        {
            // By adapter identity: matches INTERFACE_INDEX (ifIndex) and IP_LOCAL_INTERFACE (LUID) conditions.
            var map = new InterfaceMap(adapters);
            var one = new HashSet<string>(StringComparer.Ordinal) { ifGuid };
            f = f.Where(x => x.Conditions.Any(cd => cd.Match == "==" && map.Names(cd.Field, cd.Value, one)));
        }
        if (q.Persistence is not null) f = f.Where(x => x.Persistence.Equals(q.Persistence, StringComparison.OrdinalIgnoreCase));
        if (q.Action is not null) f = f.Where(x => x.Action.Equals(q.Action, StringComparison.OrdinalIgnoreCase));
        if (q.Managed) f = f.Where(x => x.Managed);
        if (q.Foreign) f = f.Where(x => !x.Managed);

        var list = f.OrderBy(x => KindRank(x.LayerKind)).ThenBy(x => x.Layer).ThenByDescending(x => x.SublayerWeight ?? 0)
            .ThenBy(x => x.Sublayer).ThenByDescending(x => x.EffectiveWeight ?? 0).ThenBy(x => x.Id).ToList();
        string scope = (q.AllLayers ? "all layers" : q.Layer ?? "L2, IP, TP, FWD layers") + (q.BootTime ? ", boot-time policy" : "");
        return c.Result("filters", new FiltersView(scope, list.Count, q.BootTime ? allBoot.Count : snap.Filters.Count, list));
    }

    // ------------------------------------------------------------------ applied

    public QueryResult<AppliedView> Applied()
    {
        var c = new Collector();
        var snap = c.Try(WfpSnapshot.Read, "WFP (provider data, managed objects)");
        Ledger? ledger = null;
        try
        {
            ledger = snap is not null ? Ledger.FromProvider(snap.Providers) : null;
            ledger ??= Ledger.TryLoad();
        }
        catch (Exception e) when (e is InvalidDataException or System.Text.Json.JsonException or IOException or UnauthorizedAccessException)
        {
            c.Unavailable.Add($"applied state: {e.Message}");
        }

        var counts = new SortedDictionary<string, int>(StringComparer.Ordinal);
        var provider = snap?.Providers.FirstOrDefault(p => p.Key == Ownership.ProviderKey);
        if (snap is not null)
        {
            foreach (var g in snap.Filters.Concat(snap.BootTimeFilters).Where(f => f.Managed).GroupBy(f => f.Persistence))
                counts[$"wfp-filter ({g.Key})"] = g.Count();
            counts["wfp-sublayer"] = snap.Sublayers.Count(s => s.Managed);
        }
        string group = ledger?.AppliedConfig?.RuleGroup ?? "wfpu";
        if (c.Try(FirewallReader.Read, "firewall") is { } fw)
            counts["firewall-rule"] = fw.Rules.Count(r => string.Equals(r.Group, group, StringComparison.Ordinal));
        if (c.Try(() => HostsFile.Read(), "hosts") is { } hosts)
            counts["hosts-pin"] = hosts.Where(h => h.Managed).Sum(h => h.Names.Length);

        if (ledger is null && counts.Values.Any(n => n > 0))
            c.Warnings.Add("wfpu-marked objects exist but no applied state was found (provider data and ledger file are both missing)");
        if (ledger is { Sha256: { } rec, ComputedSha256: { } comp } && rec != comp)
            c.Warnings.Add("the recorded sha256 does not match the stored config: the applied-state record was edited");

        System.Text.Json.JsonElement? cfg = ledger?.ConfigJson is { } j ? System.Text.Json.JsonDocument.Parse(j).RootElement.Clone() : null;
        var view = new AppliedView(ledger?.Source, ledger?.AppliedAt, ledger?.Mode, ledger?.Tool, ledger?.AppliedConfig?.Name,
            ledger?.Sha256, ledger is { Sha256: { } a, ComputedSha256: { } b2 } ? a == b2 : null, ledger?.Owned.Count ?? 0,
            snap is null ? null : provider is not null, provider?.Persistent, counts, cfg);
        return c.Result("applied", view);
    }

    // ------------------------------------------------------------------ sublayers

    public QueryResult<SublayersView> Sublayers()
    {
        var c = new Collector();
        var snap = c.Try(WfpSnapshot.Read, "WFP sublayers");
        if (snap is null) return c.Result<SublayersView>("sublayers", null);
        var counts = snap.Filters.GroupBy(f => f.SublayerKey).ToDictionary(g => g.Key, g => g.Count());
        var rows = snap.Sublayers.OrderByDescending(s => s.Weight)
            .Select(s => new SublayerInfo(s.Key, s.Name, s.Weight, s.Persistent, s.Provider, s.Managed, counts.GetValueOrDefault(s.Key)))
            .ToList();
        return c.Result("sublayers", new SublayersView(rows));
    }

    // ------------------------------------------------------------------ sessions

    public QueryResult<SessionsView> Sessions()
    {
        var c = new Collector();
        var snap = c.Try(WfpSnapshot.Read, "WFP sessions");
        if (snap is null) return c.Result<SessionsView>("sessions", null);

        var sessions = snap.Sessions.OrderByDescending(s => s.Dynamic && !s.KernelMode).ThenBy(s => s.ProcessId).ToList();
        var groups = ProviderlessVolatile(snap)
            .GroupBy(f => f.Sublayer)
            .Select(g => new ProviderlessFilterGroup(g.Key, g.Count(),
                g.Select(x => x.Layer).Distinct().OrderBy(x => x).ToList(),
                g.Select(x => x.Name).Distinct().Take(3).ToList()))
            .ToList();
        var dynamicUser = CandidateOwners(sessions);
        int total = groups.Sum(g => g.Count);
        if (total > 0 && dynamicUser.Count > 0)
            c.Warnings.Add($"{total} volatile provider-less filter(s) present; candidate owner session(s): "
                           + string.Join(", ", dynamicUser.Select(s => $"PID {s.ProcessId} {s.ProcessName}")) + ". Closing the owner removes its filters.");
        return c.Result("sessions", new SessionsView(sessions, groups));
    }

    private static IEnumerable<WfpFilter> ProviderlessVolatile(WfpSnapshot snap) =>
        snap.Filters.Where(f => f.Persistence == "volatile" && f.ProviderKey is null && CoreKinds.Contains(f.LayerKind));

    // ------------------------------------------------------------------ firewall

    public QueryResult<FirewallView> Firewall(FirewallQuery q)
    {
        var c = new Collector();
        var fw = c.Try(FirewallReader.Read, "Windows Firewall");
        if (fw is null) return c.Result<FirewallView>("firewall", null);

        IEnumerable<FirewallRule> rules = fw.Rules;
        if (!q.All) rules = rules.Where(x => x.Enabled && x.Action == "Allow");
        if (q.Direction is not null) rules = rules.Where(x => x.Direction.Equals(q.Direction, StringComparison.OrdinalIgnoreCase));
        if (q.Program is not null) rules = rules.Where(x => (x.Program ?? "").Contains(q.Program, StringComparison.OrdinalIgnoreCase)
                                                          || (x.Service ?? "").Equals(q.Program, StringComparison.OrdinalIgnoreCase));
        if (q.Managed) rules = rules.Where(x => x.Managed);
        if (q.Foreign) rules = rules.Where(x => !x.Managed);
        var list = rules.OrderBy(x => x.Direction).ThenBy(x => x.Name).ToList();

        var stats = new FirewallStats(
            fw.Rules.Count,
            fw.Rules.Count(x => x.Enabled),
            fw.Rules.Count(x => x.Enabled && x.Action == "Allow" && x.Direction == "in"),
            fw.Rules.Count(x => x.Enabled && x.Action == "Allow" && x.Direction == "out"),
            fw.Rules.Count(x => x.Enabled && x.Action == "Block"),
            fw.Rules.Count(x => !x.Enabled && x.Action == "Allow"),
            fw.Rules.Count(x => x.Managed));
        return c.Result("firewall", new FirewallView(fw.Profiles, stats, q.All, list));
    }

    // ------------------------------------------------------------------ interfaces

    public QueryResult<InterfacesView> Interfaces()
    {
        var c = new Collector();
        var ifaces = InterfaceReader.Read(WlanReader.Read());
        var snap = c.Try(WfpSnapshot.Read, "WFP coverage");
        var rows = ifaces.Select(i =>
        {
            int? l2 = null, iptp = null;
            if (snap is not null && i.IfIndex is int idx)
            {
                l2 = snap.Filters.Count(f => f.LayerKind == "L2" && f.InterfaceIndex == (uint)idx);
                iptp = snap.Filters.Count(f => f.LayerKind is "IP" or "TP" && f.InterfaceIndex == (uint)idx);
            }
            return new InterfaceCoverage(i, l2, iptp);
        }).ToList();
        if (snap is not null)
            foreach (var x in rows.Where(x => x.Interface.Physical && x.Interface.Status == "Up" && x.WfpL2Filters == 0))
                c.Warnings.Add($"{x.Interface.Alias} (idx {x.Interface.IfIndex}) is a physical adapter that is up, with no link-layer (L2) filters (F#5).");
        return c.Result("interfaces", new InterfacesView(rows));
    }

    // ------------------------------------------------------------------ wlan

    public QueryResult<WlanView> Wlan()
    {
        var c = new Collector();
        var s = WlanReader.Read();
        if (s.Error is not null) c.Unavailable.Add($"WLAN: {s.Error}");
        bool denyAll = DenyAll(s);
        var permitted = s.Filters.Where(f => f.List.EndsWith("permit", StringComparison.Ordinal)).Select(f => f.Ssid).ToHashSet();
        var profiles = s.Profiles.Select(p => new WlanProfileReach(p.Name, !denyAll || permitted.Contains(p.Name))).ToList();
        return c.Result("wlan", new WlanView(s.Interfaces, s.Filters, denyAll, profiles));
    }

    // ------------------------------------------------------------------ names

    public QueryResult<NamesView> Names()
    {
        var c = new Collector();
        var hosts = c.Try(() => HostsFile.Read(), "hosts file") ?? [];
        var dns = InterfaceReader.Read()
            .Where(i => i.Status == "Up" && i.DnsServers.Length > 0)
            .Select(i => new DnsServers(i.Alias, i.IfIndex, i.DnsServers)).ToList();
        return c.Result("names", new NamesView(HostsFile.DefaultPath, hosts, dns));
    }

    // ------------------------------------------------------------------ wsl

    public QueryResult<WslView> Wsl(WslQuery q)
    {
        var c = new Collector();
        var hv = c.Try(() => HyperVReader.Read(), "Hyper-V firewall");
        string cfgPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".wslconfig");
        var cfg = File.Exists(cfgPath) ? IniFile.Parse(File.ReadAllText(cfgPath)) : null;
        bool running = Process.GetProcessesByName("vmmemWSL").Length > 0 || Process.GetProcessesByName("vmmem").Length > 0;

        var setting = hv?.Settings.FirstOrDefault(s => s.Name.Equals(HyperVReader.WslCreatorId, StringComparison.OrdinalIgnoreCase));
        var rules = hv?.Rules
            .Where(x => q.AllRules || (x.Enabled == "True" && x.Action == "Allow"))
            .Where(x => x.VMCreatorId is "Any" or "" || x.VMCreatorId.Equals(HyperVReader.WslCreatorId, StringComparison.OrdinalIgnoreCase))
            .OrderBy(x => x.Direction).ThenBy(x => x.Name).ToList();
        if (setting?.AllowHostPolicyMerge == "True")
            c.Warnings.Add("AllowHostPolicyMerge is True: host Windows Firewall rules are merged into the WSL VM's policy (05-wsl.md).");
        return c.Result("wsl", new WslView(running, hv?.Creators, setting, rules, q.AllRules, new WslConfigFile(cfgPath, cfg is not null, cfg)));
    }

    // ------------------------------------------------------------------ audit

    public QueryResult<AuditInfo> Audit()
    {
        var c = new Collector();
        var a = AuditReader.Read();
        foreach (var s in a.Subcategories.Where(s => s.Error is not null)) c.Unavailable.Add($"audit policy '{s.Name}': {s.Error}");
        if (a.CaptureTask is null && a.CaptureTaskError is { } err && err.Contains("denied", StringComparison.Ordinal))
            c.Unavailable.Add($"capture task: {err}");
        foreach (var s in a.Subcategories.Where(s => s.Setting is not null && s.Setting != "success,failure"))
            c.Warnings.Add($"'{s.Name}' is '{s.Setting}'; the lockdown expects success,failure.");
        return c.Result("audit", a);
    }

    // ------------------------------------------------------------------ summary

    public QueryResult<SummaryView> Summary()
    {
        var c = new Collector();
        var wlan = WlanReader.Read();
        var ifaces = InterfaceReader.Read(wlan);
        var snap = c.Try(WfpSnapshot.Read, "WFP");
        var fw = c.Try(FirewallReader.Read, "Windows Firewall");
        var hosts = c.Try(() => HostsFile.Read(), "hosts file");
        var hv = c.Try(() => HyperVReader.Read(), "Hyper-V firewall");
        var audit = AuditReader.Read();
        foreach (var s in audit.Subcategories.Where(s => s.Error is not null)) c.Unavailable.Add($"audit policy '{s.Name}': {s.Error}");

        WfpSummary? wfp = null;
        if (snap is not null)
        {
            var core = snap.Filters.Where(f => CoreKinds.Contains(f.LayerKind)).ToList();
            var providerless = ProviderlessVolatile(snap).ToList();
            var dyn = CandidateOwners(snap.Sessions).Select(s => $"PID {s.ProcessId} {s.ProcessName}").ToList();
            wfp = new WfpSummary(
                core.Count,
                core.GroupBy(f => f.LayerKind).OrderBy(g => KindRank(g.Key)).ToDictionary(g => g.Key, g => g.Count()),
                core.GroupBy(f => f.Persistence).ToDictionary(g => g.Key, g => g.Count()),
                snap.Filters.Count(f => f.Managed),
                providerless.Count,
                dyn);
            if (providerless.Count > 0)
                c.Warnings.Add($"{providerless.Count} lockdown-style filter(s) are volatile (no provider, not persistent): they vanish on reboot, BFE restart, or when their session's process exits. Candidate owner sessions: {(dyn.Count == 0 ? "none" : string.Join(", ", dyn))} (F#1).");
        }

        var view = new SummaryView(
            new PolicySummary(snap?.Filters.Count(f => f.Managed), fw?.Rules.Count(r => r.Managed)),
            wfp,
            ifaces.Where(i => i.Status == "Up").ToList(),
            fw is null ? null : new FirewallSummary(fw.Profiles,
                fw.Rules.Count(r => r.Enabled && r.Action == "Allow" && r.Direction == "in"),
                fw.Rules.Count(r => r.Enabled && r.Action == "Allow" && r.Direction == "out")),
            new WlanSummary(wlan.Filters.Where(f => f.List.EndsWith("permit", StringComparison.Ordinal)).Select(f => f.Ssid).ToList(), DenyAll(wlan)),
            hosts is null ? null : new NamesSummary(hosts.Sum(h => h.Names.Length), hosts.Select(h => h.Address).Distinct().Count()),
            hv?.Settings.FirstOrDefault(s => s.Name.Equals(HyperVReader.WslCreatorId, StringComparison.OrdinalIgnoreCase)),
            audit.Subcategories);
        return c.Result("summary", view);
    }
}
