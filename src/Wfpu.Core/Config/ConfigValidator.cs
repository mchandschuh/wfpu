using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using Wfpu.Readers;

namespace Wfpu.Config;

/// <summary>What validation needs from the machine. Tests supply a fake.</summary>
public interface IConfigEnvironment
{
    /// <summary>Adapters, as <c>query interfaces</c> reports them.</summary>
    IReadOnlyList<InterfaceInfo> Interfaces { get; }

    bool FileExists(string path);

    /// <summary>Authenticode signer subject of <paramref name="path"/>, or null when unsigned.</summary>
    string? SignerSubject(string path);
}

/// <summary>The real machine (read-only).</summary>
public sealed class MachineConfigEnvironment : IConfigEnvironment
{
    private readonly Lazy<IReadOnlyList<InterfaceInfo>> _ifs = new(() => InterfaceReader.Read());

    public IReadOnlyList<InterfaceInfo> Interfaces => _ifs.Value;

    public bool FileExists(string path) => File.Exists(path);

    public string? SignerSubject(string path)
    {
        // Extracts the embedded signer certificate. Chain and hash verification (WinVerifyTrust)
        // belong to apply, which re-checks before it trusts the path.
        try
        {
#pragma warning disable SYSLIB0057
            using var cert = X509Certificate.CreateFromSignedFile(path);
#pragma warning restore SYSLIB0057
            return cert.Subject;
        }
        catch (System.Security.Cryptography.CryptographicException) { return null; }
    }
}

/// <summary>Resolves named interface selectors against the live adapter list.</summary>
public static class InterfaceResolver
{
    public static InterfaceInfo? Resolve(InterfaceSelector s, IReadOnlyList<InterfaceInfo> all)
    {
        if (s.Guid is not null)
        {
            var g = Guid.Parse(s.Guid);
            var byGuid = all.FirstOrDefault(i => Guid.TryParse(i.Guid, out var ig) && ig == g);
            if (byGuid is not null) return byGuid;
        }
        if (s.Alias is not null)
        {
            var byAlias = all.FirstOrDefault(i => string.Equals(i.Alias, s.Alias, StringComparison.OrdinalIgnoreCase));
            if (byAlias is not null) return byAlias;
        }
        if (s.Description is not null)
        {
            var rx = new Regex("^" + Regex.Escape(s.Description).Replace(@"\*", ".*").Replace(@"\?", ".") + "$", RegexOptions.IgnoreCase);
            return all.FirstOrDefault(i => rx.IsMatch(i.Description));
        }
        return null;
    }
}

/// <summary>Options for <see cref="ConfigValidator"/>.</summary>
public sealed record ValidateOptions(bool AllowMissingInterfaces = false);

/// <summary>
/// Semantic validation (02, "Semantic validation", rules 1–10 and the warnings). Runs on the
/// <em>effective</em> config, after merge/remove, so references resolve against the result.
/// Rule 1 (duplicates) is enforced by the parser.
/// </summary>
public static class ConfigValidator
{
    /// <summary>Layers a rule compiles to when <c>enforce</c> is not given.</summary>
    public static IReadOnlySet<string> DefaultEnforce(RuleSpec r, WfpuConfig c)
    {
        var set = new HashSet<string>(StringComparer.Ordinal);
        bool vm = ProgramOf(r, c)?.IsVm == true;
        set.Add(vm ? "hyperv" : "firewall");
        if (r.IsAllow || r.Program is null) set.Add("wfp");
        if (r.IsAllow && r.RemoteMac.Count > 0) set.Add("link");
        return set;
    }

    /// <summary>Effective enforcement layers: explicit <c>enforce</c> or the default.</summary>
    public static IReadOnlySet<string> Enforce(RuleSpec r, WfpuConfig c) =>
        r.Enforce is null ? DefaultEnforce(r, c) : r.Enforce.ToHashSet(StringComparer.Ordinal);

    /// <summary>The program spec of a rule: the referenced entry, a literal path, or null.</summary>
    public static ProgramSpec? ProgramOf(RuleSpec r, WfpuConfig c) =>
        r.Program is null ? null
        : r.Program.StartsWith('@') ? c.Programs.GetValueOrDefault(r.Program[1..])
        : new ProgramSpec(r.Program, null, null, null);

    public static IReadOnlyList<ConfigDiagnostic> Validate(WfpuConfig c, IConfigEnvironment env, ValidateOptions? options = null,
        WfpuConfig? removedFrom = null)
    {
        options ??= new ValidateOptions();
        var bag = new DiagnosticBag();

        // Rule 2 (and 3 for remove): references.
        void CheckRef(string name, string path, string kind, Func<string, bool> exists)
        {
            if (exists(name)) return;
            string? other = KindOf(c, name, kind);
            if (other is not null)
            {
                bag.Error("reference", path, $"'@{name}' is a {other}, but this field needs a {kind}");
                return;
            }
            bool wasRemoved = removedFrom is not null && KindOf(removedFrom, name, null) is not null;
            if (wasRemoved) bag.Error("dangling", path, $"'@{name}' is removed by this file but still used here; remove the user too");
            else bag.Error("reference", path, $"'@{name}' is not defined (no {kind} with that name in the file or the base config)");
        }
        void CheckIfRef(string name, string path)
        {
            if (name is "*" or "*physical") return;
            if (c.Interfaces.ContainsKey(name)) return;
            bool wasRemoved = removedFrom?.Interfaces.ContainsKey(name) == true;
            if (wasRemoved) bag.Error("dangling", path, $"interface '{name}' is removed by this file but still used here");
            else bag.Error("reference", path, $"interface '{name}' is not defined in 'interfaces'");
        }

        foreach (var k in c.Link.Keys) CheckIfRef(k, $"$.link.{k}");
        if (c.DefaultsWfp is { } dw)
            for (int i = 0; i < dw.Interfaces.Count; i++) CheckIfRef(dw.Interfaces[i], $"$.defaults.wfp.interfaces[{i}]");
        foreach (var b in c.Bindings.Keys.Select(k => k.Interface).Distinct()) CheckIfRef(b, $"$.host.bindings.{b}");

        // Rule 6: interfaces resolve.
        var resolved = new Dictionary<string, InterfaceInfo>(StringComparer.Ordinal);
        foreach (var (name, sel) in c.Interfaces)
        {
            var info = InterfaceResolver.Resolve(sel, env.Interfaces);
            if (info is null)
            {
                string msg = $"interface '{name}' does not match any adapter on this machine";
                if (options.AllowMissingInterfaces) bag.Warning("interface", $"$.interfaces.{name}", msg);
                else bag.Error("interface", $"$.interfaces.{name}", msg + " (use --allow-missing-interfaces to plan anyway)");
                continue;
            }
            resolved[name] = info;
            if (sel.Guid is not null && sel.Alias is not null && !string.Equals(info.Alias, sel.Alias, StringComparison.OrdinalIgnoreCase))
                bag.Warning("interface-mismatch", $"$.interfaces.{name}", $"GUID matches '{info.Alias}', not alias '{sel.Alias}'");
        }

        // Rule 5: programs.
        foreach (var (name, p) in c.Programs) CheckProgram(p, $"$.programs.{name}", env, bag);

        // Interfaces with an L2 peer allowlist (MAC pinning).
        var pinned = c.Rules.Where(r => r.IsAllow && r.RemoteMac.Count > 0 && Enforce(r, c).Contains("link"))
            .Select(r => r.Interface).ToHashSet(StringComparer.Ordinal);

        for (int i = 0; i < c.Rules.Count; i++)
        {
            var r = c.Rules[i];
            string p = $"$.rules[{i}]";
            CheckIfRef(r.Interface, $"{p}.interface");

            if (r.Program is { } prog)
            {
                if (prog.StartsWith('@')) CheckRef(prog[1..], $"{p}.program", "program", c.Programs.ContainsKey);
                else CheckProgram(new ProgramSpec(prog, null, null, null), $"{p}.program", env, bag);
            }
            for (int j = 0; j < r.Remote.Count; j++)
                if (r.Remote[j].StartsWith('@')) CheckRef(r.Remote[j][1..], $"{p}.remote", "addressSet", c.AddressSets.ContainsKey);
            for (int j = 0; j < r.RemoteMac.Count; j++)
                if (r.RemoteMac[j].StartsWith('@')) CheckRef(r.RemoteMac[j][1..], $"{p}.remoteMac", "macSet", c.MacSets.ContainsKey);

            // Rule 4.
            if ((r.RemotePort.Count > 0 || r.LocalPort.Count > 0) && !r.Protocol.HasPorts)
                bag.Error("ports", p, $"ports are only valid with protocol tcp or udp (protocol is {r.Protocol.Name})");
            if (r.Icmp is not null && r.Protocol.Number != 1)
                bag.Error("icmp", $"{p}.icmp", $"'icmp' needs protocol icmp (protocol is {r.Protocol.Name})");

            // Rule 7.
            if (r.IsAllow && r.RemoteIsAny && r.RemotePort.Count == 0 && r.LocalPort.Count == 0 && r.Icmp is null && !r.AllowBroad)
                bag.Error("broad", p, $"allow rule '{r.Id}' matches any remote address with no port or ICMP restriction; set \"allowBroad\": true if that is intended");

            // Rule 8.
            if (!r.IsAllow && r.RemoteMac.Count > 0) bag.Error("deny-field", $"{p}.remoteMac", "remoteMac is only valid on allow rules");
            if (!r.IsAllow && r.ReturnTraffic is not null) bag.Error("deny-field", $"{p}.returnTraffic", "returnTraffic is only valid on allow rules");

            // Rule 9.
            var spec = ProgramOf(r, c);
            if (r.Enforce is { } en)
            {
                if (spec?.IsVm == true && en.Contains("firewall"))
                    bag.Error("principal", $"{p}.enforce", "a VM principal (vmCreatorId) is enforced by the Hyper-V firewall, not 'firewall'");
                if (spec?.IsVm != true && en.Contains("hyperv"))
                    bag.Error("principal", $"{p}.enforce", "'hyperv' needs a VM principal (a program with vmCreatorId)");
                if (en.Contains("link") && r.RemoteMac.Count == 0)
                    bag.Error("mac-pin", $"{p}.enforce", "'link' needs remoteMac");
                var def = DefaultEnforce(r, c);
                if (def.Except(en).Any())
                    bag.Warning("enforce-narrowed", $"{p}.enforce", $"enforce omits {string.Join(", ", def.Except(en))}; this rule is not enforced at every layer");
            }

            // MAC pinning needs a per-interface link policy that blocks by default.
            if (r.IsAllow && r.RemoteMac.Count > 0)
            {
                if (r.Interface is "*" or "*physical")
                    bag.Error("mac-pin", $"{p}.remoteMac", "MAC pinning is per interface; use a named interface, not '*' or '*physical'");
                else if (!c.Link.TryGetValue(r.Interface, out var lp) || lp.Default != "block")
                    bag.Error("mac-pin", $"{p}.remoteMac", $"MAC pinning needs link.{r.Interface} with \"default\": \"block\"");
            }

            // Warnings.
            // Outbound-only broadcast rules are unaffected: pinning always lets broadcast frames out.
            bool broadcastOnly = r.Outbound && !r.EffectiveReturnTraffic && !r.RemoteIsAny
                && ExpandRemote(r, c).All(a => a.Kind == AddressKind.Single && a.Start == uint.MaxValue);
            if (r.IsAllow && r.RemoteMac.Count == 0 && pinned.Contains(r.Interface) && Enforce(r, c).Contains("wfp") && !broadcastOnly)
                bag.Warning("unpinned-rule", p, $"interface '{r.Interface}' has a MAC peer allowlist, so '{r.Id}' (no remoteMac) only works via the listed peers");
            if (!r.IsAllow && r.Program is not null)
                bag.Warning("deny-program", p, $"deny rule '{r.Id}' names a program, so it is enforced by the firewall only (no WFP backstop)");
            if (r.IsAllow && !r.Outbound && r.Protocol.Number == 17 && r.LocalPort.Contains(new PortRange(68, 68))
                && r.RemotePort.Contains(new PortRange(67, 67)) && !r.RemoteIsAny)
                bag.Warning("dhcp-pinned", p, $"'{r.Id}' accepts DHCP replies from specific server addresses only; a new network's DHCP server will be blocked (F#2)");
        }

        // Warning: hosts pins no allow rule reaches.
        foreach (var (name, addr) in c.Hosts)
        {
            Ipv4.TryParse(addr, out uint a);
            bool reached = c.Rules.Any(r => r.IsAllow && r.Outbound && (r.RemoteIsAny || ExpandRemote(r, c).Any(s => a >= s.Start && a <= s.End)));
            if (!reached) bag.Warning("hosts-unreached", "$.hosts", $"'{name}' is pinned to {addr}, which no outbound allow rule reaches");
        }

        // Warning: physical adapters that are up but have no link or defaults.wfp coverage.
        var covered = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        bool all = false, allPhysical = false;
        foreach (var n in c.Link.Where(kv => kv.Value.Default == "block").Select(kv => kv.Key).Concat(c.DefaultsWfp?.Interfaces ?? []))
        {
            if (n == "*") all = true;
            else if (n == "*physical") allPhysical = true;
            else if (resolved.TryGetValue(n, out var info)) covered.Add(info.Guid);
        }
        if (!all && !allPhysical && (c.Link.Count > 0 || c.DefaultsWfp is not null))
            foreach (var i in env.Interfaces.Where(i => i.Physical && i.Status == "Up" && !covered.Contains(i.Guid)))
                bag.Warning("uncovered-interface", "$", $"physical adapter '{i.Alias}' is up but has no link or defaults.wfp policy");

        return bag.Items;
    }

    /// <summary>Expands a rule's remote entries (refs and literals) into address specs. Unknown refs are skipped.</summary>
    public static IReadOnlyList<AddressSpec> ExpandRemote(RuleSpec r, WfpuConfig c)
    {
        var list = new List<AddressSpec>();
        foreach (var e in r.Remote)
        {
            if (e.StartsWith('@'))
            {
                if (c.AddressSets.TryGetValue(e[1..], out var set)) list.AddRange(set.Select(AddressSpec.Parse));
            }
            else list.Add(AddressSpec.Parse(e));
        }
        return list.DistinctBy(a => a.ToString()).ToList();
    }

    /// <summary>Expands a rule's remoteMac entries into MAC addresses.</summary>
    public static IReadOnlyList<MacAddress> ExpandMacs(RuleSpec r, WfpuConfig c)
    {
        var list = new List<MacAddress>();
        foreach (var e in r.RemoteMac)
        {
            if (e.StartsWith('@'))
            {
                if (c.MacSets.TryGetValue(e[1..], out var set)) list.AddRange(set.Select(m => MacAddress.TryParse(m)!));
            }
            else list.Add(MacAddress.TryParse(e)!);
        }
        return list.Distinct().ToList();
    }

    private static void CheckProgram(ProgramSpec p, string path, IConfigEnvironment env, DiagnosticBag bag)
    {
        if (p.Path is null) return;
        string full = ConfigText.ExpandEnv(p.Path);
        if (!env.FileExists(full))
        {
            bag.Error("program", $"{path}.path", $"'{full}' does not exist");
            return;
        }
        if (p.RequireSignature is { } want)
        {
            var subject = env.SignerSubject(full);
            if (subject is null) bag.Error("signature", $"{path}.requireSignature", $"'{full}' is not Authenticode-signed");
            else if (!subject.Contains(want, StringComparison.OrdinalIgnoreCase))
                bag.Error("signature", $"{path}.requireSignature", $"signer '{subject}' does not contain '{want}'");
        }
    }

    private static string? KindOf(WfpuConfig c, string name, string? exclude)
    {
        if (exclude != "addressSet" && c.AddressSets.ContainsKey(name)) return "addressSet";
        if (exclude != "macSet" && c.MacSets.ContainsKey(name)) return "macSet";
        if (exclude != "program" && c.Programs.ContainsKey(name)) return "program";
        return null;
    }
}
