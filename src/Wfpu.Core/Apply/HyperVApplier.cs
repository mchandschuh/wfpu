using System.Text;
using System.Text.Json;
using Wfpu.Compile;
using Wfpu.Plan;
using Wfpu.Readers;

namespace Wfpu.Apply;

/// <summary>The writes wfpu makes to the Hyper-V firewall (WSL). Tests substitute an in-memory store.</summary>
public interface IHyperVStore
{
    /// <summary>The <em>persistent</em> store: VM settings for the creator (possibly NotConfigured) and wfpu's rules.</summary>
    HyperVState Read(string creator);
    /// <summary>A null value is left as it is.</summary>
    void SetSetting(string creator, string? enabled, string? inbound, string? outbound, string? loopback, string? hostPolicyMerge);
    void AddRule(HyperVRule rule);
    void RemoveRule(string name);
}

/// <summary>
/// The hyperv scope: the WSL VM's firewall defaults and wfpu's <c>NA-</c> rules for it. Rules are
/// owned by that name prefix. Foreign rules are never touched.
/// </summary>
public sealed class HyperVApplier(IHyperVStore store) : IScopeApplier
{
    public string Scope => "hyperv";

    private sealed record Captured(string Creator, HyperVSetting? Setting, List<HyperVRule> Rules);

    private string _creator = HyperVReader.WslCreatorId;

    public IReadOnlyList<string> Refusals(ScopeContext c)
    {
        _creator = c.Config.EffectiveWslCreatorId;
        if (c.Live.HyperV is not { } live) return ["the Hyper-V firewall could not be read"];
        var why = new List<string>();
        if (c.Changes(Kinds.HyperVForeignAllow).Any(a => a.Action != PlanActions.Delete))
            why.Add("wsl.hyperv.builtinAllowRules 'disabled' is not supported by apply; use 'unmanaged'");

        var now = live.Settings.FirstOrDefault(s => s.Name.Equals(_creator, StringComparison.OrdinalIgnoreCase));
        foreach (var a in c.Changes(Kinds.HyperVSetting))
        {
            var want = c.Wanted(a).Props;
            //bool Is(string? live, string value) => string.Equals(live, value, StringComparison.OrdinalIgnoreCase);
            //bool Flips(string key, string? current, string from, string to) => Is(current, from) && Is(want.GetValueOrDefault(key), to);
            // if (now is not null && (Flips("enabled", now.Enabled, "True", "false")
            //         || Flips("defaultInboundAction", now.DefaultInboundAction, "Block", "Allow")
            //         || Flips("defaultOutboundAction", now.DefaultOutboundAction, "Block", "Allow")
            //         || Flips("allowHostPolicyMerge", now.AllowHostPolicyMerge, "False", "true")))
            //     why.Add("wsl.hyperv: apply does not loosen the Hyper-V firewall baseline");
        }
        return why;
    }

    public string Capture()
    {
        var s = store.Read(_creator);
        return JsonSerializer.Serialize(new Captured(_creator, s.Settings.FirstOrDefault(), s.Rules.ToList()));
    }

    public void Tighten(ScopeContext c)
    {
        _creator = c.Config.EffectiveWslCreatorId;
        foreach (var a in c.Changes(Kinds.HyperVSetting).Where(a => a.Action != PlanActions.Delete))
        {
            var p = c.Wanted(a).Props;
            static string? Bool(string? v) => v is null ? null : v == "true" ? "True" : "False";
            store.SetSetting(_creator, Bool(p.GetValueOrDefault("enabled")), p.GetValueOrDefault("defaultInboundAction"),
                p.GetValueOrDefault("defaultOutboundAction"), Bool(p.GetValueOrDefault("loopbackEnabled")), Bool(p.GetValueOrDefault("allowHostPolicyMerge")));
        }
    }

    public void Converge(ScopeContext c)
    {
        var rules = c.Changes(Kinds.HyperVRule).ToList();
        foreach (var a in rules.Where(a => a.Action != PlanActions.Create)) store.RemoveRule(a.Id);
        foreach (var a in rules.Where(a => a.Action != PlanActions.Delete)) store.AddRule((HyperVRule)c.Wanted(a).Spec!);
    }

    public void Restore(string captured)
    {
        var s = JsonSerializer.Deserialize<Captured>(captured)!;
        foreach (var r in store.Read(s.Creator).Rules) store.RemoveRule(r.Name);
        foreach (var r in s.Rules) store.AddRule(r);
        // No persistent setting object means nothing was configured.
        const string none = "NotConfigured";
        var v = s.Setting;
        store.SetSetting(s.Creator, v?.Enabled ?? none, v?.DefaultInboundAction ?? none, v?.DefaultOutboundAction ?? none,
            v?.LoopbackEnabled ?? none, v?.AllowHostPolicyMerge ?? "True");
    }
}

/// <summary>
/// Writes the Hyper-V firewall through the in-box NetSecurity cmdlets (needs elevation). Values reach
/// PowerShell only as base64 JSON, never as script text.
/// </summary>
public sealed class CmdletHyperVStore : IHyperVStore
{
    private const string Prelude = """
        $ErrorActionPreference = 'Stop'
        $ProgressPreference = 'SilentlyContinue'
        $p = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{payload}')) | ConvertFrom-Json

        """;

    internal const string ReadScript = """
        $settings = @(Get-NetFirewallHyperVVMSetting -Name $p.creator -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{
            Name = "$($_.Name)"; Enabled = "$($_.Enabled)"; DefaultInboundAction = "$($_.DefaultInboundAction)"
            DefaultOutboundAction = "$($_.DefaultOutboundAction)"; LoopbackEnabled = "$($_.LoopbackEnabled)"
            AllowHostPolicyMerge = "$($_.AllowHostPolicyMerge)" } })
        $rules = @(Get-NetFirewallHyperVRule | Where-Object { $_.Name -like 'NA-*' } | ForEach-Object { [pscustomobject]@{
            Name = "$($_.Name)"; DisplayName = "$($_.DisplayName)"; Direction = "$($_.Direction)"; Action = "$($_.Action)"
            Enabled = "$($_.Enabled)"; VMCreatorId = "$($_.VMCreatorId)"; Protocol = "$($_.Protocol)"
            LocalPorts = @($_.LocalPorts | ForEach-Object { "$_" }); RemotePorts = @($_.RemotePorts | ForEach-Object { "$_" })
            LocalAddresses = @($_.LocalAddresses | ForEach-Object { "$_" }); RemoteAddresses = @($_.RemoteAddresses | ForEach-Object { "$_" }) } })
        [Console]::Out.Write((ConvertTo-Json -InputObject ([pscustomobject]@{ settings = $settings; rules = $rules }) -Depth 5 -Compress))
        """;

    internal const string SetScript = """
        $a = @{ Name = $p.creator }
        foreach ($k in 'Enabled','DefaultInboundAction','DefaultOutboundAction','LoopbackEnabled','AllowHostPolicyMerge') {
            if ($p.$k) { $a[$k] = $p.$k }
        }
        Set-NetFirewallHyperVVMSetting @a
        """;

    internal const string AddScript = """
        $a = @{ Name = $p.Name; DisplayName = $p.DisplayName; VMCreatorId = $p.VMCreatorId; Direction = $p.Direction
                Action = $p.Action; Enabled = $p.Enabled; Protocol = $p.Protocol }
        foreach ($k in 'LocalPorts','RemotePorts','LocalAddresses','RemoteAddresses') {
            $v = @($p.$k | Where-Object { $_ -and $_ -ne 'Any' -and $_ -ne '*' })
            if ($v.Count) { $a[$k] = [string[]]$v }
        }
        New-NetFirewallHyperVRule @a | Out-Null
        """;

    internal const string RemoveScript = "Remove-NetFirewallHyperVRule -Name $p.name";

    public HyperVState Read(string creator) => HyperVReader.Parse(Run(ReadScript, new { creator }));

    public void SetSetting(string creator, string? enabled, string? inbound, string? outbound, string? loopback, string? hostPolicyMerge) =>
        Run(SetScript, new
        {
            creator, Enabled = enabled, DefaultInboundAction = inbound, DefaultOutboundAction = outbound,
            LoopbackEnabled = loopback, AllowHostPolicyMerge = hostPolicyMerge,
        });

    public void AddRule(HyperVRule rule) => Run(AddScript, rule with { DisplayName = rule.DisplayName ?? rule.Name });

    public void RemoveRule(string name) => Run(RemoveScript, new { name });

    internal static string Compose(string body, object payload) =>
        Prelude.Replace("{payload}", Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(payload, payload.GetType()))) + body;

    private static string Run(string body, object payload) => HyperVReader.Run(Compose(body, payload), TimeSpan.FromSeconds(90));
}
