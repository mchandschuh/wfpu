using System.Diagnostics;
using System.Text;
using System.Text.Json;

namespace Wfpu.Readers;

public sealed record HyperVCreator(string VMCreatorId, string? FriendlyName);

public sealed record HyperVSetting(string Name, string Enabled, string DefaultInboundAction, string DefaultOutboundAction, string LoopbackEnabled, string AllowHostPolicyMerge);

public sealed record HyperVRule(
    string Name,
    string? DisplayName,
    string Direction,
    string Action,
    string Enabled,
    string VMCreatorId,
    string Protocol,
    string[] LocalPorts,
    string[] RemotePorts,
    string[] LocalAddresses,
    string[] RemoteAddresses);

public sealed record HyperVState(IReadOnlyList<HyperVCreator> Creators, IReadOnlyList<HyperVSetting> Settings, IReadOnlyList<HyperVRule> Rules);

/// <summary>
/// Reads the Hyper-V firewall (WSL) through the in-box NetSecurity cmdlets. There is no cached
/// NuGet package for CIM/WMI, and late-bound SWbem returns empty properties for these CDXML
/// classes. Its own script uses Get-* cmdlets only. Note: the machine's PowerShell
/// transcription policy records each invocation in the transcript directory.
/// </summary>
public static class HyperVReader
{
    public const string WslCreatorId = "{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}";

    private const string Script = """
        $ErrorActionPreference = 'Stop'
        $creators = @(Get-NetFirewallHyperVVMCreator | ForEach-Object { [pscustomobject]@{ VMCreatorId = "$($_.VMCreatorId)"; FriendlyName = "$($_.FriendlyName)" } })
        $settings = @(Get-NetFirewallHyperVVMSetting -PolicyStore ActiveStore | ForEach-Object { [pscustomobject]@{
            Name = "$($_.Name)"; Enabled = "$($_.Enabled)"; DefaultInboundAction = "$($_.DefaultInboundAction)"
            DefaultOutboundAction = "$($_.DefaultOutboundAction)"; LoopbackEnabled = "$($_.LoopbackEnabled)"
            AllowHostPolicyMerge = "$($_.AllowHostPolicyMerge)" } })
        $rules = @(Get-NetFirewallHyperVRule -PolicyStore ActiveStore | ForEach-Object { [pscustomobject]@{
            Name = "$($_.Name)"; DisplayName = "$($_.DisplayName)"; Direction = "$($_.Direction)"; Action = "$($_.Action)"
            Enabled = "$($_.Enabled)"; VMCreatorId = "$($_.VMCreatorId)"; Protocol = "$($_.Protocol)"
            LocalPorts = @($_.LocalPorts | ForEach-Object { "$_" }); RemotePorts = @($_.RemotePorts | ForEach-Object { "$_" })
            LocalAddresses = @($_.LocalAddresses | ForEach-Object { "$_" }); RemoteAddresses = @($_.RemoteAddresses | ForEach-Object { "$_" }) } })
        [Console]::Out.Write((ConvertTo-Json -InputObject ([pscustomobject]@{ creators = $creators; settings = $settings; rules = $rules }) -Depth 5 -Compress))
        """;

    public static HyperVState Read(TimeSpan? timeout = null)
    {
        string json = Run(Script, timeout ?? TimeSpan.FromSeconds(90));
        if (json.Length == 0) throw new InvalidOperationException("Hyper-V firewall query returned nothing");
        return Parse(json);
    }

    /// <summary>Runs a script in Windows PowerShell and returns its trimmed stdout; throws when it fails.</summary>
    internal static string Run(string script, TimeSpan timeout)
    {
        string ps = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "WindowsPowerShell", "v1.0", "powershell.exe");
        var psi = new ProcessStartInfo(ps)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8,
        };
        foreach (var a in new[] { "-NoProfile", "-NonInteractive", "-EncodedCommand",
                     Convert.ToBase64String(Encoding.Unicode.GetBytes("[Console]::OutputEncoding = [Text.Encoding]::UTF8\n" + script)) })
            psi.ArgumentList.Add(a);

        using var p = Process.Start(psi) ?? throw new InvalidOperationException("could not start powershell.exe");
        var stdout = p.StandardOutput.ReadToEndAsync();
        var stderr = p.StandardError.ReadToEndAsync();
        if (!p.WaitForExit(timeout))
        {
            try { p.Kill(); } catch (InvalidOperationException) { }
            throw new TimeoutException("Hyper-V firewall command timed out");
        }
        if (p.ExitCode != 0)
            throw new InvalidOperationException($"Hyper-V firewall command failed (exit {p.ExitCode}): {FirstLine(stderr.Result)}");
        return stdout.Result.Trim();
    }

    public static HyperVState Parse(string json)
    {
        var opts = new JsonSerializerOptions { PropertyNameCaseInsensitive = true };
        var raw = JsonSerializer.Deserialize<Raw>(json, opts) ?? new Raw();
        return new HyperVState(raw.Creators ?? [], raw.Settings ?? [], raw.Rules ?? []);
    }

    private static string FirstLine(string s) => s.Split('\n', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault()?.Trim() ?? "";

    private sealed class Raw
    {
        public List<HyperVCreator>? Creators { get; set; }
        public List<HyperVSetting>? Settings { get; set; }
        public List<HyperVRule>? Rules { get; set; }
    }
}
