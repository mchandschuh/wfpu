namespace Wfpu.Config;

/// <summary>
/// The three apply modes as operations on configurations (.docs/cli/03-apply.md). The planner
/// compiles the <em>effective</em> config these produce and diffs it against the live state.
/// Items are replaced as a whole; there is no deep merge (02, "Item identity").
/// </summary>
public static class ConfigOps
{
    /// <summary>merge: base ⊕ file. Items in the file are added or replaced; everything else is kept.</summary>
    public static WfpuConfig Merge(WfpuConfig b, WfpuConfig f)
    {
        var rules = b.Rules.ToList();
        foreach (var r in f.Rules)
        {
            int i = rules.FindIndex(x => x.Id == r.Id);
            if (i >= 0) rules[i] = r; else rules.Add(r);
        }
        return b with
        {
            Name = f.Name ?? b.Name,
            Description = f.Description ?? b.Description,
            Persistence = f.Persistence ?? b.Persistence,
            Interfaces = Over(b.Interfaces, f.Interfaces),
            AddressSets = Over(b.AddressSets, f.AddressSets),
            MacSets = Over(b.MacSets, f.MacSets),
            Programs = Over(b.Programs, f.Programs),
            Link = Over(b.Link, f.Link),
            DefaultsWfp = f.DefaultsWfp ?? b.DefaultsWfp,
            DefaultsFirewall = f.DefaultsFirewall ?? b.DefaultsFirewall,
            Rules = rules,
            Firewall = f.Firewall ?? b.Firewall,
            WslVmCreatorId = f.WslVmCreatorId ?? b.WslVmCreatorId,
            WslHyperV = f.WslHyperV ?? b.WslHyperV,
            WslConfig = f.WslConfig ?? b.WslConfig,
            WlanAllow = Union(b.WlanAllow, f.WlanAllow),
            WlanBlock = Union(b.WlanBlock, f.WlanBlock),
            WlanDenyAllOthers = f.WlanDenyAllOthers ?? b.WlanDenyAllOthers,
            Hosts = Over(b.Hosts, f.Hosts, StringComparer.OrdinalIgnoreCase),
            Bindings = Over(b.Bindings, f.Bindings),
            Registry = Over(b.Registry, f.Registry),
            Audit = f.Audit ?? b.Audit,
            Capture = f.Capture ?? b.Capture,
        };
    }

    /// <summary>remove: base ∖ keys(file). Only the named items go; everything else is kept.</summary>
    public static WfpuConfig Remove(WfpuConfig b, RemoveSpec r)
    {
        bool S(string path) => r.Singletons.Contains(path);
        return b with
        {
            Persistence = S("persistence") ? null : b.Persistence,
            Interfaces = Without(b.Interfaces, r.Interfaces),
            AddressSets = Without(b.AddressSets, r.AddressSets),
            MacSets = Without(b.MacSets, r.MacSets),
            Programs = Without(b.Programs, r.Programs),
            Link = Without(b.Link, r.Link),
            DefaultsWfp = S("defaults.wfp") ? null : b.DefaultsWfp,
            DefaultsFirewall = S("defaults.firewall") ? null : b.DefaultsFirewall,
            Rules = b.Rules.Where(x => !r.Rules.Contains(x.Id)).ToList(),
            Firewall = S("firewall") ? null : b.Firewall,
            WslHyperV = S("wsl.hyperv") ? null : b.WslHyperV,
            WslConfig = S("wsl.wslconfig") ? null : b.WslConfig,
            WlanAllow = b.WlanAllow.Where(s => !r.WlanAllow.Contains(s)).ToList(),
            WlanBlock = b.WlanBlock.Where(s => !r.WlanBlock.Contains(s)).ToList(),
            WlanDenyAllOthers = S("wlan.denyAllOthers") ? null : b.WlanDenyAllOthers,
            Hosts = b.Hosts.Where(kv => !r.Hosts.Contains(kv.Key))
                .ToDictionary(kv => kv.Key, kv => kv.Value, StringComparer.OrdinalIgnoreCase),
            Bindings = b.Bindings.Where(kv => !r.Bindings.Contains(kv.Key) && !r.Bindings.Contains(kv.Key with { Component = "*" }))
                .ToDictionary(kv => kv.Key, kv => kv.Value),
            Registry = Without(b.Registry, r.Registry),
            Audit = S("audit") ? null : b.Audit,
            Capture = S("capture") ? null : b.Capture,
        };
    }

    /// <summary>
    /// Keys a remove file names that the base doesn't contain. Not an error (removing something
    /// absent is a no-op), but worth a warning: it is usually a typo.
    /// </summary>
    public static IEnumerable<string> Unmatched(WfpuConfig b, RemoveSpec r)
    {
        foreach (var k in r.Interfaces.Where(k => !b.Interfaces.ContainsKey(k))) yield return $"interfaces.{k}";
        foreach (var k in r.AddressSets.Where(k => !b.AddressSets.ContainsKey(k))) yield return $"addressSets.{k}";
        foreach (var k in r.MacSets.Where(k => !b.MacSets.ContainsKey(k))) yield return $"macSets.{k}";
        foreach (var k in r.Programs.Where(k => !b.Programs.ContainsKey(k))) yield return $"programs.{k}";
        foreach (var k in r.Link.Where(k => !b.Link.ContainsKey(k))) yield return $"link.{k}";
        foreach (var k in r.Rules.Where(k => b.Rules.All(x => x.Id != k))) yield return $"rules.{k}";
        foreach (var k in r.WlanAllow.Where(k => !b.WlanAllow.Contains(k))) yield return $"wlan.allow.{k}";
        foreach (var k in r.WlanBlock.Where(k => !b.WlanBlock.Contains(k))) yield return $"wlan.block.{k}";
        foreach (var k in r.Hosts.Where(k => !b.Hosts.ContainsKey(k))) yield return $"hosts.{k}";
        foreach (var k in r.Registry.Where(k => !b.Registry.ContainsKey(k))) yield return $"host.registry.{k}";
    }

    private static Dictionary<TKey, T> Over<TKey, T>(IReadOnlyDictionary<TKey, T> b, IReadOnlyDictionary<TKey, T> f, IEqualityComparer<TKey>? cmp = null)
        where TKey : notnull
    {
        var d = new Dictionary<TKey, T>(b, cmp);
        foreach (var (k, v) in f) d[k] = v;
        return d;
    }

    private static Dictionary<string, T> Without<T>(IReadOnlyDictionary<string, T> b, IReadOnlySet<string> keys) =>
        b.Where(kv => !keys.Contains(kv.Key)).ToDictionary(kv => kv.Key, kv => kv.Value, StringComparer.Ordinal);

    private static List<string> Union(IReadOnlyList<string> a, IReadOnlyList<string> b) => a.Concat(b.Where(x => !a.Contains(x))).ToList();
}
