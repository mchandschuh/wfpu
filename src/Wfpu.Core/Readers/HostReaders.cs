using System.Net.NetworkInformation;
using System.Net.Sockets;
using Microsoft.Win32;
using Wfpu.Native;

namespace Wfpu.Readers;

public sealed record InterfaceInfo(
    string Alias,
    string Description,
    int? IfIndex,
    string Guid,
    string Type,
    string Status,
    string Mac,
    string[] Ipv4,
    string[] Gateways,
    string[] GatewayMacs,
    string[] DnsServers,
    string? Ssid,
    string? Bssid,
    bool Physical,
    ulong? Luid = null);

public static class InterfaceReader
{
    private static readonly System.Text.RegularExpressions.Regex FilterModule = new(@"-\d{4}$");

    public static IReadOnlyList<InterfaceInfo> Read(WlanSnapshot? wlan = null)
    {
        var neighbors = IpHlp.Ipv4Neighbors();
        var list = new List<InterfaceInfo>();
        foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
            // NDIS filter-module instances ("Wi-Fi-WFP Native MAC Layer LightWeight Filter-0000") are not adapters.
            if (FilterModule.IsMatch(ni.Name)) continue;
            var props = ni.GetIPProperties();
            int? idx = null;
            try { idx = props.GetIPv4Properties()?.Index; } catch (NetworkInformationException) { }

            string[] v4 = props.UnicastAddresses
                .Where(a => a.Address.AddressFamily == AddressFamily.InterNetwork)
                .Select(a => $"{a.Address}/{a.PrefixLength}").ToArray();
            string[] gws = props.GatewayAddresses
                .Where(g => g.Address.AddressFamily == AddressFamily.InterNetwork && !g.Address.Equals(System.Net.IPAddress.Any))
                .Select(g => g.Address.ToString()).ToArray();
            string[] gwMacs = gws
                .Select(g => neighbors.FirstOrDefault(n => n.Address == g && (idx is null || n.InterfaceIndex == idx))?.Mac)
                .Where(m => !string.IsNullOrEmpty(m)).Select(m => m!).ToArray();
            string[] dns = props.DnsAddresses.Select(d => d.ToString()).ToArray();

            string guid = ni.Id.Trim('{', '}').ToLowerInvariant();
            var w = wlan?.Interfaces.FirstOrDefault(x => x.Guid.ToString() == guid);
            byte[] mac = ni.GetPhysicalAddress().GetAddressBytes();

            list.Add(new InterfaceInfo(
                ni.Name, ni.Description, idx, guid, ni.NetworkInterfaceType.ToString(), ni.OperationalStatus.ToString(),
                mac.Length == 0 ? "" : WfpFormat.Mac(mac), v4, gws, gwMacs, dns,
                w?.State == "connected" ? w.Ssid : null, w?.State == "connected" ? w.Bssid : null,
                IsPhysical(ni), Guid.TryParse(guid, out var g) ? IpHlp.Luid(g) : null));
        }
        return list.OrderBy(i => i.IfIndex ?? int.MaxValue).ToList();
    }

    private static bool IsPhysical(NetworkInterface ni) =>
        ni.NetworkInterfaceType is NetworkInterfaceType.Wireless80211 or NetworkInterfaceType.Ethernet or NetworkInterfaceType.GigabitEthernet
        && !ni.Description.Contains("Hyper-V", StringComparison.OrdinalIgnoreCase)
        && !ni.Description.Contains("Virtual", StringComparison.OrdinalIgnoreCase)
        && !ni.Name.StartsWith("vEthernet", StringComparison.OrdinalIgnoreCase);
}

public sealed record HostsEntry(int Line, string Address, string[] Names, bool Managed);

public static class HostsFile
{
    public static string DefaultPath =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "drivers", "etc", "hosts");

    public static IReadOnlyList<HostsEntry> Parse(IEnumerable<string> lines)
    {
        var list = new List<HostsEntry>();
        int n = 0;
        foreach (string raw in lines)
        {
            n++;
            string line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('#')) continue;
            int hash = line.IndexOf('#');
            string comment = hash >= 0 ? line[hash..] : "";
            string body = hash >= 0 ? line[..hash] : line;
            string[] parts = body.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2) continue;
            bool managed = comment.StartsWith(Ownership.HostsTag, StringComparison.Ordinal);
            list.Add(new HostsEntry(n, parts[0], parts[1..], managed));
        }
        return list;
    }

    public static IReadOnlyList<HostsEntry> Read(string? path = null) => Parse(File.ReadLines(path ?? DefaultPath));
}

/// <summary>Minimal INI reader for %USERPROFILE%\.wslconfig. Keys are case-insensitive, as in WSL.</summary>
public static class IniFile
{
    public static Dictionary<string, Dictionary<string, string>> Parse(string text)
    {
        var result = new Dictionary<string, Dictionary<string, string>>(StringComparer.OrdinalIgnoreCase);
        Dictionary<string, string>? section = null;
        foreach (string raw in text.Split('\n'))
        {
            string line = raw.Trim().TrimEnd('\r');
            if (line.Length == 0 || line[0] is '#' or ';') continue;
            if (line[0] == '[' && line.EndsWith(']'))
            {
                string name = line[1..^1].Trim();
                if (!result.TryGetValue(name, out section))
                    result[name] = section = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                continue;
            }
            int eq = line.IndexOf('=');
            if (eq <= 0 || section is null) continue;
            string value = line[(eq + 1)..].Trim();
            int hash = value.IndexOf('#');
            if (hash >= 0) value = value[..hash].TrimEnd();
            section[line[..eq].Trim()] = value;
        }
        return result;
    }
}

public sealed record AuditInfo(
    IReadOnlyList<AuditSubcategory> Subcategories,
    string? SecurityLogMaxSizeMB,
    string? SecurityLogRetention,
    TaskInfo? CaptureTask,
    string? CaptureTaskError);

public sealed record AuditSubcategory(string Name, string? Setting, string? Error);

public sealed record TaskInfo(string Path, bool Enabled, string State, DateTime? LastRun, string LastResult);

public static class AuditReader
{
    public const string LegacyCaptureTask = @"\NetworkAudit-Pktmon";
    public const string WfpuCaptureTask = @"\wfpu-capture";

    public static AuditInfo Read()
    {
        var subs = new List<AuditSubcategory>();
        foreach (var (name, g) in new[]
        {
            ("Filtering Platform Packet Drop", AuditPolicy.FilteringPlatformPacketDrop),
            ("Filtering Platform Connection", AuditPolicy.FilteringPlatformConnection),
        })
        {
            var (setting, err) = AuditPolicy.Query(g);
            subs.Add(new AuditSubcategory(name, setting, err));
        }

        string? maxSize = null, retention = null;
        try
        {
            using var k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\EventLog\Security");
            if (k?.GetValue("MaxSize") is int ms) maxSize = (unchecked((uint)ms) / 1024.0 / 1024.0).ToString("0.#");
            if (k?.GetValue("Retention") is int rt) retention = rt switch { 0 => "overwrite as needed", -1 => "never overwrite", _ => $"{rt}s" };
        }
        catch (System.Security.SecurityException) { }
        catch (UnauthorizedAccessException) { }

        TaskInfo? task = null; string? taskErr = null;
        foreach (string path in new[] { WfpuCaptureTask, LegacyCaptureTask })
        {
            (task, taskErr) = ScheduledTask(path);
            if (task is not null) break;
        }
        return new AuditInfo(subs, maxSize, retention, task, taskErr);
    }

    private static (TaskInfo?, string?) ScheduledTask(string path)
    {
        Type? t = Type.GetTypeFromProgID("Schedule.Service");
        if (t is null) return (null, "Task Scheduler COM unavailable");
        dynamic svc = Activator.CreateInstance(t)!;
        try
        {
            svc.Connect();
            dynamic folder = svc.GetFolder("\\");
            dynamic task = folder.GetTask(path.TrimStart('\\'));
            int state = task.State;
            DateTime last = task.LastRunTime;
            int result = task.LastTaskResult;
            return (new TaskInfo(path, task.Enabled, state switch
            {
                0 => "Unknown", 1 => "Disabled", 2 => "Queued", 3 => "Ready", 4 => "Running", _ => state.ToString(),
            }, last.Year < 2000 ? (DateTime?)null : last, $"0x{result:X8}"), null);
        }
        // The dynamic COM binder maps HRESULTs to .NET exception types (FileNotFoundException,
        // UnauthorizedAccessException, COMException, ...), so classify by HResult.
        catch (Exception e) when ((uint)e.HResult is 0x80070002 or 0x80070003)
        {
            return (null, $"{path} not found");
        }
        catch (Exception e) when ((uint)e.HResult == 0x80070005)
        {
            return (null, $"{path}: access denied (needs elevation)");
        }
        catch (Exception e) when (e is System.Runtime.InteropServices.COMException or IOException)
        {
            return (null, $"{path}: 0x{e.HResult:X8}");
        }
    }
}
