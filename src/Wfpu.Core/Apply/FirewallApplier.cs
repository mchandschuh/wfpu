using System.Globalization;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text.Json;
using Wfpu.Compile;
using Wfpu.Plan;
using Wfpu.Readers;

namespace Wfpu.Apply;

/// <summary>The writes wfpu makes to Windows Firewall. Tests substitute an in-memory store.</summary>
public interface IFirewallStore
{
    FirewallState Read();
    void SetProfile(string profile, bool enabled, string inbound, string outbound);
    void Add(FirewallRule rule);
    /// <summary>Removes every rule with this name.</summary>
    void Remove(string name);
    void SetEnabled(Func<FirewallRule, bool> match, bool enabled);
}

/// <summary>
/// The firewall scope: profile defaults, wfpu-group rules, and disabling foreign allow rules. Block
/// all inbound ("shields up") is never touched, and foreign rules are never deleted.
/// </summary>
public sealed class FirewallApplier(IFirewallStore store) : IScopeApplier
{
    public string Scope => "firewall";

    private sealed record Captured(
        List<FirewallProfile> Profiles,
        string Group,
        List<FirewallRule> Managed,
        List<string> EnabledForeign);

    /// <summary>The ownership group of the last <see cref="Refusals"/>/write; capture needs it before any change.</summary>
    private string _group = Ownership.FirewallGroup;

    /// <summary>Foreign rules can share names, so a rule is identified by its content too.</summary>
    internal static string Identity(FirewallRule r) =>
        string.Join("|", r.Name, r.Direction, r.Protocol, r.LocalPorts, r.RemotePorts, r.RemoteAddresses, r.Program, r.Service, r.Profiles);

    public IReadOnlyList<string> Refusals(ScopeContext c)
    {
        _group = c.Config.RuleGroup;
        var why = new List<string>();
        var live = c.Live.Firewall;
        if (live is null) return ["Windows Firewall could not be read"];

        foreach (var a in c.Changes(Kinds.FirewallRule))
        {
            if (live.Rules.Any(r => r.Name == a.Id && r.Group != _group))
                why.Add($"a firewall rule named '{a.Id}' exists outside group '{_group}'; rename or delete it");
        }
        if (c.Changes(Kinds.FirewallRule).Where(a => a.Action != PlanActions.Delete).Select(c.Wanted)
                .FirstOrDefault(d => d.Props["interfaces"].Length == 0) is { } empty)
            why.Add($"{empty.Label}: its interface resolves to no adapter, which would widen the rule to all of them");

        foreach (var a in c.Changes(Kinds.FirewallProfile))
        {
            var d = c.Wanted(a);
            var p = live.Profiles.First(x => x.Profile.Equals(d.Id, StringComparison.OrdinalIgnoreCase));
            string inb = d.Props["inbound"], outb = d.Props["outbound"];
            if (inb == "notconfigured" || outb == "notconfigured" || inb == "notConfigured" || outb == "notConfigured")
                why.Add($"profile {d.Id}: 'notConfigured' cannot be applied");
            else if (p.Enabled && d.Props["enabled"] == "false"
                     || Loosens(p.DefaultInbound, inb) || Loosens(p.DefaultOutbound, outb))
                why.Add($"profile {d.Id}: apply does not loosen the firewall baseline");
        }
        return why;
    }

    private static bool Loosens(string live, string wanted) =>
        live.Equals("Block", StringComparison.OrdinalIgnoreCase) && wanted.Equals("allow", StringComparison.OrdinalIgnoreCase);

    public string Capture()
    {
        var s = store.Read();
        return JsonSerializer.Serialize(new Captured(
            s.Profiles.ToList(), _group,
            s.Rules.Where(r => r.Group == _group).ToList(),
            s.Rules.Where(r => r.Group != _group && r.Enabled && r.Action == "Allow").Select(Identity).ToList()));
    }

    public void Tighten(ScopeContext c)
    {
        _group = c.Config.RuleGroup;
        foreach (var a in c.Changes(Kinds.FirewallProfile))
        {
            var d = c.Wanted(a);
            store.SetProfile(d.Id, d.Props["enabled"] == "true", d.Props["inbound"], d.Props["outbound"]);
        }
        if (c.Changes(Kinds.FirewallForeignAllow).Any(a => a.Action != PlanActions.Delete))
            store.SetEnabled(r => r.Group != _group && r.Enabled && r.Action == "Allow", false);
    }

    public void Converge(ScopeContext c)
    {
        var rules = c.Changes(Kinds.FirewallRule).ToList();
        foreach (var a in rules.Where(a => a.Action != PlanActions.Create)) store.Remove(a.Id);
        foreach (var a in rules.Where(a => a.Action != PlanActions.Delete)) store.Add((FirewallRule)c.Wanted(a).Spec!);
    }

    public void Restore(string captured)
    {
        var s = JsonSerializer.Deserialize<Captured>(captured)!;
        var now = store.Read();
        foreach (var name in now.Rules.Where(r => r.Group == s.Group).Select(r => r.Name).Distinct().ToList()) store.Remove(name);
        foreach (var r in s.Managed) store.Add(r);
        var enabled = s.EnabledForeign.ToHashSet(StringComparer.Ordinal);
        store.SetEnabled(r => r.Group != s.Group && !r.Enabled && enabled.Contains(Identity(r)), true);
        foreach (var p in s.Profiles) store.SetProfile(p.Profile.ToLowerInvariant(), p.Enabled, p.DefaultInbound, p.DefaultOutbound);
    }
}

/// <summary>Writes Windows Firewall through the same COM object <see cref="FirewallReader"/> reads (needs elevation).</summary>
public sealed class ComFirewallStore : IFirewallStore
{
    public FirewallState Read() => FirewallReader.Read();

    private static object Create(string progId) => Activator.CreateInstance(Type.GetTypeFromProgID(progId, throwOnError: true)!)!;

    private static void Call(object o, BindingFlags kind, string member, params object[] args)
    {
        try { o.GetType().InvokeMember(member, kind, null, o, args); }
        catch (TargetInvocationException e) when (e.InnerException is not null)
        {
            throw new InvalidOperationException($"Windows Firewall {member}: {e.InnerException.Message}", e.InnerException);
        }
    }

    private static object Get(object o, string member) => o.GetType().InvokeMember(member, BindingFlags.GetProperty, null, o, null)!;

    private static void Set(object o, string member, params object[] args) => Call(o, BindingFlags.SetProperty, member, args);

    private static int Action(string a) => a.Equals("allow", StringComparison.OrdinalIgnoreCase) ? 1 : 0;

    public void SetProfile(string profile, bool enabled, string inbound, string outbound)
    {
        int bit = profile.ToLowerInvariant() switch { "domain" => 1, "private" => 2, "public" => 4, _ => throw new ArgumentException($"profile '{profile}'") };
        object policy = Create("HNetCfg.FwPolicy2");
        Set(policy, "DefaultInboundAction", bit, Action(inbound));
        Set(policy, "DefaultOutboundAction", bit, Action(outbound));
        Set(policy, "FirewallEnabled", bit, enabled);
    }

    public void Add(FirewallRule rule) => Call(Get(Create("HNetCfg.FwPolicy2"), "Rules"), BindingFlags.InvokeMethod, "Add", Build(rule));

    /// <summary>The COM rule object for a rule, without adding it (testable without elevation).</summary>
    internal static object Build(FirewallRule r)
    {
        object o = Create("HNetCfg.FWRule");
        Set(o, "Name", r.Name);
        if (r.Group is not null) Set(o, "Grouping", r.Group);
        if (!string.IsNullOrEmpty(r.Program)) Set(o, "ApplicationName", r.Program);
        if (!string.IsNullOrEmpty(r.Service)) Set(o, "serviceName", r.Service);
        int protocol = ProtocolNumber(r.Protocol);
        Set(o, "Protocol", protocol); // before ports and ICMP types: they are validated against it
        if (protocol is 6 or 17)
        {
            if (r.LocalPorts != "*") Set(o, "LocalPorts", r.LocalPorts);
            if (r.RemotePorts != "*") Set(o, "RemotePorts", r.RemotePorts);
        }
        if (protocol is 1 or 58 && !string.IsNullOrEmpty(r.IcmpTypes)) Set(o, "IcmpTypesAndCodes", r.IcmpTypes);
        if (r.LocalAddresses != "*") Set(o, "LocalAddresses", r.LocalAddresses);
        if (r.RemoteAddresses != "*") Set(o, "RemoteAddresses", r.RemoteAddresses);
        Set(o, "Direction", r.Direction == "in" ? 1 : 2);
        if (r.Interfaces.Length > 0) Set(o, "Interfaces", (object)r.Interfaces.Cast<object>().ToArray());
        if (r.InterfaceTypes != "All") Set(o, "InterfaceTypes", r.InterfaceTypes);
        Set(o, "Profiles", ProfileMask(r.Profiles));
        Set(o, "Action", Action(r.Action));
        Set(o, "Enabled", r.Enabled);
        return o;
    }

    private static int ProtocolNumber(string name) => name switch
    {
        "any" => 256, "tcp" => 6, "udp" => 17, "icmpv4" => 1, "icmpv6" => 58, "igmp" => 2, "gre" => 47,
        _ => int.Parse(name, CultureInfo.InvariantCulture),
    };

    private static int ProfileMask(string names) => names == "All"
        ? 0x7FFFFFFF
        : names.Split(',').Sum(n => n switch { "Domain" => 1, "Private" => 2, "Public" => 4, _ => 0 });

    public void Remove(string name)
    {
        object rules = Get(Create("HNetCfg.FwPolicy2"), "Rules");
        int count = Read().Rules.Count(r => r.Name == name);
        for (int i = 0; i < count; i++) Call(rules, BindingFlags.InvokeMethod, "Remove", name);
    }

    public void SetEnabled(Func<FirewallRule, bool> match, bool enabled)
    {
        object rules = Get(Create("HNetCfg.FwPolicy2"), "Rules");
        foreach (object o in (System.Collections.IEnumerable)rules)
        {
            try
            {
                if (match(FirewallReader.ReadRule(o))) Set(o, "Enabled", enabled);
            }
            finally { if (Marshal.IsComObject(o)) Marshal.ReleaseComObject(o); }
        }
    }
}
