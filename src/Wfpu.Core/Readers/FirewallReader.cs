using System.Collections;
using System.Reflection;
using System.Runtime.InteropServices;

namespace Wfpu.Readers;

public sealed record FirewallProfile(string Profile, bool Enabled, string DefaultInbound, string DefaultOutbound, bool Active);

public sealed record FirewallRule(
    string Name,
    string? Group,
    bool Enabled,
    string Direction,
    string Action,
    string? Program,
    string? Service,
    string Protocol,
    string LocalPorts,
    string RemotePorts,
    string LocalAddresses,
    string RemoteAddresses,
    string? IcmpTypes,
    string Profiles,
    string InterfaceTypes,
    string[] Interfaces,
    bool Managed);

public sealed record FirewallState(IReadOnlyList<FirewallProfile> Profiles, IReadOnlyList<FirewallRule> Rules);

/// <summary>
/// Reads Windows Firewall through the in-box INetFwPolicy2 COM object (HNetCfg.FwPolicy2).
/// Late-bound IDispatch only: no type library or NuGet package needed, and no elevation.
/// Rules come from the local policy store (what wf.msc shows), not Group Policy.
/// </summary>
public static class FirewallReader
{
    private const int Domain = 1, Private = 2, Public = 4;

    public static FirewallState Read()
    {
        Type t = Type.GetTypeFromProgID("HNetCfg.FwPolicy2", throwOnError: true)!;
        object policy = Activator.CreateInstance(t)!;
        try
        {
            int current = Get<int>(policy, "CurrentProfileTypes");
            var profiles = new List<FirewallProfile>();
            foreach (var (name, bit) in new[] { ("Domain", Domain), ("Private", Private), ("Public", Public) })
            {
                profiles.Add(new FirewallProfile(name,
                    Get<bool>(policy, "FirewallEnabled", bit),
                    ActionName(Get<int>(policy, "DefaultInboundAction", bit)),
                    ActionName(Get<int>(policy, "DefaultOutboundAction", bit)),
                    (current & bit) != 0));
            }

            var rules = new List<FirewallRule>();
            object rulesObj = Get<object>(policy, "Rules");
            try
            {
                foreach (object r in (IEnumerable)rulesObj)
                {
                    try { rules.Add(ReadRule(r)); }
                    finally { Release(r); }
                }
            }
            finally { Release(rulesObj); }
            return new FirewallState(profiles, rules);
        }
        finally { Release(policy); }
    }

    internal static FirewallRule ReadRule(object r)
    {
        string? group = Opt<string>(r, "Grouping");
        string name = Opt<string>(r, "Name") ?? "";
        int proto = Opt<int?>(r, "Protocol") ?? 256;
        object? ifaces = Opt<object>(r, "Interfaces");
        string[] ifaceList = ifaces is object[] arr ? arr.Select(x => x?.ToString() ?? "").ToArray() : [];
        return new FirewallRule(
            Name: name,
            Group: string.IsNullOrEmpty(group) ? null : group,
            Enabled: Opt<bool?>(r, "Enabled") ?? false,
            Direction: Opt<int?>(r, "Direction") switch { 1 => "in", 2 => "out", var d => d?.ToString() ?? "?" },
            Action: ActionName(Opt<int?>(r, "Action") ?? -1),
            Program: Opt<string>(r, "ApplicationName"),
            Service: Opt<string>(r, "serviceName"),
            Protocol: ProtocolName(proto),
            LocalPorts: Opt<string>(r, "LocalPorts") ?? "*",
            RemotePorts: Opt<string>(r, "RemotePorts") ?? "*",
            LocalAddresses: Addresses(Opt<string>(r, "LocalAddresses")),
            RemoteAddresses: Addresses(Opt<string>(r, "RemoteAddresses")),
            IcmpTypes: Opt<string>(r, "IcmpTypesAndCodes"),
            Profiles: ProfileNames(Opt<int?>(r, "Profiles") ?? 0x7FFFFFFF),
            InterfaceTypes: Opt<string>(r, "InterfaceTypes") ?? "All",
            Interfaces: ifaceList,
            Managed: string.Equals(group, Ownership.FirewallGroup, StringComparison.Ordinal) && name.StartsWith(Ownership.RulePrefix, StringComparison.Ordinal));
    }

    /// <summary>COM returns "a-a" for single addresses and "/255.255.255.255" masks; show them as plain addresses.</summary>
    internal static string Addresses(string? raw)
    {
        if (string.IsNullOrEmpty(raw)) return "*";
        return string.Join(",", raw.Split(",").Select(a =>
        {
            int dash = a.IndexOf('-');
            if (dash > 0 && a[..dash] == a[(dash + 1)..]) return a[..dash];
            return a.EndsWith("/255.255.255.255", StringComparison.Ordinal) ? a[..^16] : a;
        }));
    }

    internal static string ActionName(int a) => a switch { 0 => "Block", 1 => "Allow", _ => $"?{a}" };

    internal static string ProtocolName(int p) => p switch
    {
        256 => "any", 6 => "tcp", 17 => "udp", 1 => "icmpv4", 58 => "icmpv6", 2 => "igmp", 47 => "gre",
        _ => p.ToString(),
    };

    internal static string ProfileNames(int mask)
    {
        if ((mask & 7) == 7) return "All";
        var parts = new List<string>();
        if ((mask & Domain) != 0) parts.Add("Domain");
        if ((mask & Private) != 0) parts.Add("Private");
        if ((mask & Public) != 0) parts.Add("Public");
        return parts.Count == 0 ? "None" : string.Join(",", parts);
    }

    private static T Get<T>(object o, string prop, params object[] args) =>
        (T)o.GetType().InvokeMember(prop, BindingFlags.GetProperty, null, o, args)!;

    private static T? Opt<T>(object o, string prop)
    {
        try
        {
            object? v = o.GetType().InvokeMember(prop, BindingFlags.GetProperty, null, o, null);
            if (v is null or DBNull) return default;
            Type target = Nullable.GetUnderlyingType(typeof(T)) ?? typeof(T);
            return target == typeof(object) ? (T)v : (T)Convert.ChangeType(v, target);
        }
        catch (TargetInvocationException) { return default; }
        catch (COMException) { return default; }
    }

    private static void Release(object o)
    {
        if (Marshal.IsComObject(o)) Marshal.ReleaseComObject(o);
    }
}
