using Wfpu.Query;
using Wfpu.Readers;

namespace Wfpu.Cli.Text;

/// <summary>Human-readable rendering of the typed query views. JSON output does not use this.</summary>
internal static class Renderers
{
    private static string Conds(WfpFilter f) =>
        f.Conditions.Count == 0 ? "(none)" : string.Join(", ", f.Conditions.Select(c => $"{c.Field} {c.Match} {c.Value}"));

    private static string Short(Guid g) => g.ToString()[..8] + "…";

    public static void Filters(FiltersView v, TextWriter w)
    {
        var t = new Table("ID", "LAYER", "ACTION", "W", "SUBLAYER", "PERSIST", "PROVIDER", "NAME", "CONDITIONS");
        foreach (var x in v.Filters)
            t.Add(x.Id, x.Layer, x.Action, x.Weight, x.Sublayer, x.Persistence, x.Provider ?? "-", x.Name, Conds(x));
        t.Write(w);
        w.WriteLine();
        w.WriteLine($"{v.Count} filter(s) shown ({v.Scope}{(v.Scope.StartsWith("L2", StringComparison.Ordinal) ? "; use --all-layers for ALE etc." : "")}); {v.TotalOnSystem} on the system.");
        w.WriteLine("PERSIST: persistent = survives reboot; boottime = until BFE starts; volatile = lost on reboot or BFE restart (dynamic-session filters are also lost when their session closes).");
    }

    public static void Sublayers(SublayersView v, TextWriter w)
    {
        var t = new Table("KEY", "WEIGHT", "PERSISTENT", "FILTERS", "PROVIDER", "NAME");
        foreach (var s in v.Sublayers) t.Add(s.Key, $"0x{s.Weight:X4}", s.Persistent ? "yes" : "no", s.Filters, s.Provider ?? "-", s.Name);
        t.Write(w);
    }

    public static void Sessions(SessionsView v, TextWriter w)
    {
        var t = new Table("PID", "PROCESS", "DYNAMIC", "KERNEL", "USER", "SESSION", "NAME");
        foreach (var s in v.Sessions)
            t.Add(s.ProcessId, s.ProcessName ?? "-", s.Dynamic ? "yes" : "no", s.KernelMode ? "yes" : "no", s.User ?? s.Sid ?? "-", Short(s.Key), s.Name ?? "");
        t.Write(w);
        w.WriteLine();
        w.WriteLine("Volatile filters with no provider on L2/IP/TP/FWD layers (typical of hand-made dynamic sessions):");
        if (v.VolatileProviderlessFilters.Count == 0) w.WriteLine("  none");
        else
        {
            var t2 = new Table("COUNT", "SUBLAYER", "LAYERS", "SAMPLE NAMES");
            foreach (var o in v.VolatileProviderlessFilters) t2.Add(o.Count, o.Sublayer, string.Join(" ", o.Layers), string.Join(" | ", o.SampleNames));
            t2.Write(w, "  ");
        }
        w.WriteLine();
        w.WriteLine("Note: WFP does not record which session owns a filter. A dynamic session's filters disappear when its");
        w.WriteLine("process exits. Candidate owners are dynamic user-mode sessions not running as a Windows service account.");
    }

    public static void Firewall(FirewallView v, TextWriter w)
    {
        var p = new Table("PROFILE", "ACTIVE", "ENABLED", "INBOUND", "OUTBOUND");
        foreach (var x in v.Profiles) p.Add(x.Profile, x.Active ? "yes" : "", x.Enabled ? "on" : "OFF", x.DefaultInbound, x.DefaultOutbound);
        p.Write(w);
        var s = v.Stats;
        w.WriteLine();
        w.WriteLine($"Rules: {s.Total} total, {s.Enabled} enabled ({s.EnabledAllowIn} allow-in, {s.EnabledAllowOut} allow-out, {s.EnabledBlock} block), {s.DisabledAllow} disabled allow, {s.Managed} wfpu-managed.");
        w.WriteLine($"Showing: {(v.AllRules ? "all rules" : "enabled allow rules (use --all for everything)")}");
        w.WriteLine();
        var t = new Table("DIR", "ACTION", "EN", "PROTO", "LPORT", "RPORT", "REMOTE", "PROGRAM / SERVICE", "PROFILES", "IF", "NAME");
        foreach (var x in v.Rules)
        {
            string who = x.Program ?? "any";
            if (x.Service is { Length: > 0 } svc && svc != "*") who += $" [{svc}]";
            string ifs = x.Interfaces.Length > 0 ? $"{x.Interfaces.Length} if" : x.InterfaceTypes == "All" ? "*" : x.InterfaceTypes;
            t.Add(x.Direction, x.Action, x.Enabled ? "y" : "n", x.Protocol, x.LocalPorts, x.RemotePorts, x.RemoteAddresses, who, x.Profiles, ifs, x.Name);
        }
        t.Write(w);
    }

    public static void Interfaces(InterfacesView v, TextWriter w)
    {
        var t = new Table("IDX", "ALIAS", "STATUS", "TYPE", "IPV4", "GATEWAY (MAC)", "SSID / BSSID", "WFP L2", "WFP IP/TP", "GUID");
        foreach (var x in v.Interfaces)
        {
            var i = x.Interface;
            string gw = string.Join(" ", i.Gateways.Select((g, n) => n < i.GatewayMacs.Length ? $"{g} ({i.GatewayMacs[n]})" : g));
            t.Add(i.IfIndex?.ToString() ?? "-", i.Alias, i.Status, i.Type + (i.Physical ? "" : " (virtual)"),
                string.Join(" ", i.Ipv4), gw, i.Ssid is null ? "" : $"{i.Ssid} / {i.Bssid}",
                x.WfpL2Filters?.ToString() ?? "?", x.WfpIpTpFilters?.ToString() ?? "?", i.Guid);
        }
        t.Write(w);
        w.WriteLine();
        w.WriteLine("WFP L2 / IP/TP: filters whose INTERFACE_INDEX condition names this interface ('?' = needs elevation).");
    }

    public static void Wlan(WlanView v, TextWriter w)
    {
        foreach (var i in v.Interfaces)
            w.WriteLine($"Interface  {i.Description} ({i.Guid}): {i.State}" + (i.Ssid is null ? "" : $"  SSID \"{i.Ssid}\"  BSSID {i.Bssid}  signal {i.SignalQuality}%"));
        w.WriteLine();
        var t = new Table("LIST", "SSID", "BSS TYPE");
        foreach (var f in v.Filters) t.Add(f.List, f.Ssid.Length == 0 ? "(all networks: deny-all)" : f.Ssid, f.BssType);
        if (t.Count == 0) w.WriteLine("No WLAN filters."); else t.Write(w);
        w.WriteLine();
        var p = new Table("SAVED PROFILE", "REACHABLE");
        foreach (var x in v.Profiles) p.Add(x.Name, x.Reachable ? "yes" : "no (deny-all)");
        p.Write(w);
    }

    public static void Names(NamesView v, TextWriter w)
    {
        w.WriteLine($"hosts file: {v.HostsPath}");
        var t = new Table("LINE", "ADDRESS", "NAMES", "MANAGED");
        foreach (var h in v.Hosts) t.Add(h.Line, h.Address, string.Join(" ", h.Names), h.Managed ? "wfpu" : "foreign");
        if (t.Count == 0) w.WriteLine("  (no entries)"); else t.Write(w, "  ");
        w.WriteLine();
        w.WriteLine("Configured DNS servers (whether DNS traffic is permitted is a question for 'query access', not yet implemented):");
        var d = new Table("IDX", "INTERFACE", "SERVERS");
        foreach (var x in v.Dns) d.Add(x.IfIndex, x.InterfaceAlias, string.Join(" ", x.Servers));
        if (d.Count == 0) w.WriteLine("  none"); else d.Write(w, "  ");
    }

    public static void Wsl(WslView v, TextWriter w)
    {
        w.WriteLine($"WSL VM running   {(v.Running ? "yes" : "no")}");
        if (v.VmCreators is not null)
            w.WriteLine($"VM creators      {string.Join(", ", v.VmCreators.Select(c => $"{c.FriendlyName} {c.VMCreatorId}"))}");
        if (v.Setting is { } s)
            w.WriteLine($"WSL VM setting   enabled={s.Enabled} in={s.DefaultInboundAction} out={s.DefaultOutboundAction} loopback={s.LoopbackEnabled} allowHostPolicyMerge={s.AllowHostPolicyMerge}");
        else if (v.VmCreators is not null)
            w.WriteLine("WSL VM setting   (none found)");
        w.WriteLine($".wslconfig       {(v.WslConfig.Exists ? v.WslConfig.Path : "not present (" + v.WslConfig.Path + ")")}");
        if (v.WslConfig.Sections is { } secs)
            foreach (var (sec, kv) in secs)
                foreach (var (k, val) in kv) w.WriteLine($"                 [{sec}] {k} = {val}");
        if (v.Rules is null) return;
        w.WriteLine();
        w.WriteLine(v.AllRules ? "Hyper-V firewall rules for WSL (all):" : "Enabled allow rules in the Hyper-V firewall for WSL (use --all-rules for everything):");
        var t = new Table("DIR", "ACTION", "EN", "PROTO", "LPORT", "RPORT", "REMOTE", "VM", "NAME");
        foreach (var x in v.Rules)
            t.Add(x.Direction, x.Action, x.Enabled == "True" ? "y" : "n", x.Protocol, string.Join(",", x.LocalPorts), string.Join(",", x.RemotePorts),
                string.Join(",", x.RemoteAddresses), x.VMCreatorId == "Any" ? "any" : "WSL", x.Name);
        if (t.Count == 0) w.WriteLine("  none"); else t.Write(w, "  ");
    }

    public static void Applied(AppliedView v, TextWriter w)
    {
        if (v.Source is null)
            w.WriteLine("Nothing recorded as applied (no wfpu provider data, no ledger file).");
        else
        {
            w.WriteLine($"Source           {v.Source}");
            w.WriteLine($"Applied          {v.AppliedAt ?? "?"} ({v.Mode ?? "?"}) by {v.Tool ?? "?"}");
            w.WriteLine($"Config           {v.ConfigName ?? "(unnamed)"}, sha256 {v.Sha256 ?? "?"}{(v.Sha256Matches == false ? " (MISMATCH: record edited)" : "")}");
            w.WriteLine($"Owned state      {v.OwnedStateObjects} object(s) without on-object markers");
        }
        w.WriteLine($"Provider         {v.ProviderPresent switch { null => "unknown (WFP not readable; needs elevation)", false => "absent", true => v.ProviderPersistent == true ? "present, persistent" : "present, NOT persistent" }}");
        w.WriteLine();
        var t = new Table("MANAGED OBJECTS ON THE MACHINE", "COUNT");
        foreach (var (k, n) in v.ManagedObjects) t.Add(k, n);
        t.Write(w);
        if (v.Config is not null) { w.WriteLine(); w.WriteLine("Use --json for the full applied config (data.config)."); }
    }

    public static void Audit(AuditInfo a, TextWriter w)
    {
        var t = new Table("SUBCATEGORY", "SETTING");
        foreach (var s in a.Subcategories) t.Add(s.Name, s.Setting ?? $"unknown ({s.Error})");
        t.Write(w);
        w.WriteLine();
        w.WriteLine($"Security log     max {a.SecurityLogMaxSizeMB ?? "?"} MB, retention: {a.SecurityLogRetention ?? "?"}");
        w.WriteLine(a.CaptureTask is { } task
            ? $"Capture task     {task.Path}: {(task.Enabled ? "enabled" : "DISABLED")}, state {task.State}, last run {task.LastRun?.ToString("yyyy-MM-dd HH:mm") ?? "never"}, result {task.LastResult}"
            : $"Capture task     unknown ({a.CaptureTaskError})");
    }

    public static void Summary(SummaryView v, TextWriter w)
    {
        int? mw = v.Policy.ManagedWfpFilters, mf = v.Policy.ManagedFirewallRules;
        string managed = mw == 0 && mf == 0
            ? "none: wfpu has not applied a configuration on this machine"
            : $"{mw?.ToString() ?? "unknown"} WFP filters, {mf?.ToString() ?? "unknown"} firewall rules";
        w.WriteLine($"Policy           wfpu-managed objects: {managed}");

        if (v.Wfp is not { } x) w.WriteLine("WFP              unknown (needs elevation)");
        else
        {
            var kinds = string.Join(" ", x.ByKind.Select(k => $"{k.Key}:{k.Value}"));
            var pers = string.Join(" ", x.ByPersistence.Select(k => $"{k.Key}:{k.Value}"));
            w.WriteLine($"WFP              {x.CoreFilters} filters on L2/IP/TP/FWD layers ({kinds}); {pers}");
            w.WriteLine($"                 provider-less volatile: {x.ProviderlessVolatile}; candidate owner sessions: {(x.DynamicUserSessions.Count == 0 ? "none" : string.Join(", ", x.DynamicUserSessions))}");
        }

        for (int n = 0; n < v.Interfaces.Count; n++)
        {
            var i = v.Interfaces[n];
            string gw = string.Join(" ", i.Gateways.Select((g, k) => k < i.GatewayMacs.Length ? $"gw {g} ({i.GatewayMacs[k]})" : $"gw {g}"));
            string ssid = i.Ssid is null ? "" : $" \"{i.Ssid}\" bssid {i.Bssid}";
            w.WriteLine($"{(n == 0 ? "Interfaces" : ""),-16} {i.Alias} (idx {i.IfIndex}){ssid} {string.Join(" ", i.Ipv4)} {gw}".TrimEnd());
        }

        if (v.Firewall is not { } fw) w.WriteLine("Firewall         unknown");
        else
        {
            string prof = string.Join("  ", fw.Profiles.Select(p => $"{p.Profile}{(p.Active ? "*" : "")}: {(p.Enabled ? "on" : "OFF")} in={p.DefaultInbound} out={p.DefaultOutbound}"));
            w.WriteLine($"Firewall         {prof}");
            w.WriteLine($"                 enabled allow rules: {fw.EnabledAllowIn} in, {fw.EnabledAllowOut} out   (* = active profile)");
        }
        w.WriteLine($"WLAN             allow: {string.Join(", ", v.Wlan.Allow.Select(s => $"\"{s}\""))}; deny-all: {(v.Wlan.DenyAll ? "yes" : "NO")}");
        w.WriteLine(v.Names is { } nm ? $"Names            hosts pins: {nm.Pins} name(s) -> {nm.Addresses} address(es)" : "Names            unknown");
        w.WriteLine(v.Wsl is { } ws
            ? $"WSL              Hyper-V firewall enabled={ws.Enabled} in={ws.DefaultInboundAction} out={ws.DefaultOutboundAction} allowHostPolicyMerge={ws.AllowHostPolicyMerge}"
            : "WSL              Hyper-V firewall setting unknown");
        w.WriteLine($"Audit            {string.Join("; ", v.Audit.Select(s => $"{s.Name}: {s.Setting ?? "?"}"))}");
        w.WriteLine();
        w.WriteLine("Details: wfpu query filters | sessions | firewall | interfaces | wlan | names | wsl | audit");
    }
}
