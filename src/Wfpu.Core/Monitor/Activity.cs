using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Xml;
using System.Xml.Linq;

namespace Wfpu.Monitor;

/// <summary>The Windows event logs the activity report reads. Tests use a fake.</summary>
public interface IEventLogs
{
    bool IsEnabled(string log);
    void SetEnabled(string log, bool enabled);
    /// <summary>Matching events as XML elements, oldest first. <paramref name="max"/> limits the count.</summary>
    string Query(string log, string xpath, int? max = null);
    /// <summary>Process id to executable path (or name) for the processes running now.</summary>
    IReadOnlyDictionary<int, string> Processes();
}

/// <summary>The in-box <c>wevtutil.exe</c>, by full path.</summary>
public sealed class SystemEventLogs : IEventLogs
{
    public bool IsEnabled(string log) => Run("gl", log).Contains("enabled: true", StringComparison.OrdinalIgnoreCase);

    public void SetEnabled(string log, bool enabled) => Run("sl", log, $"/e:{(enabled ? "true" : "false")}", "/q:true");

    public string Query(string log, string xpath, int? max = null) =>
        Run(["qe", log, $"/q:{xpath}", "/f:xml", .. max is { } n ? [$"/c:{n}"] : Array.Empty<string>()]);

    public IReadOnlyDictionary<int, string> Processes()
    {
        var map = new Dictionary<int, string>();
        foreach (var p in Process.GetProcesses())
            using (p)
            {
                try { map[p.Id] = p.MainModule?.FileName ?? p.ProcessName; }
                catch (Exception e) when (e is System.ComponentModel.Win32Exception or InvalidOperationException)
                { map[p.Id] = p.ProcessName; }    // protected processes hide their path
            }
        return map;
    }

    private static string Run(params string[] args)
    {
        var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "wevtutil.exe"))
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var p = Process.Start(psi) ?? throw new InvalidOperationException("could not start wevtutil.exe");
        var stderr = p.StandardError.ReadToEndAsync();
        string output = p.StandardOutput.ReadToEnd();
        p.WaitForExit();
        if (p.ExitCode != 0) throw new InvalidOperationException($"wevtutil {args[0]} failed ({p.ExitCode}): {stderr.Result.Trim()}");
        return output;
    }
}

/// <summary>A name some process looked up. <see cref="Addresses"/> is empty when no lookup succeeded.</summary>
public sealed record ActivityName(string Name, IReadOnlyList<string> Programs, int Lookups, int Failed, IReadOnlyList<string> Addresses);

/// <summary>Outbound connections of one program to one endpoint, with the names that resolved to it.</summary>
public sealed record ActivityConnection(string Program, string Address, int Port, string Protocol, int Allowed, int Blocked, IReadOnlyList<string> Names);

public sealed record ActivityReport(DateTimeOffset From, DateTimeOffset To, IReadOnlyList<ActivityName> Names,
    IReadOnlyList<ActivityConnection> Connections, IReadOnlyList<string> Warnings);

/// <summary>
/// Who looked up which name and who connected where, from the DNS Client and Security logs. A blocked
/// lookup or connection never reaches the adapter, so the packet capture cannot show it.
/// </summary>
public static class Activity
{
    public const string DnsLog = "Microsoft-Windows-DNS-Client/Operational";

    public static ActivityReport Build(IEventLogs logs, DateTimeOffset from, DateTimeOffset to, IReadOnlyDictionary<int, string> atStart)
    {
        var warnings = new List<string>();
        var programs = new Dictionary<int, string>(atStart);
        Try("process list", () => { foreach (var (id, path) in logs.Processes()) programs[id] = path; });
        string window = $"TimeCreated[@SystemTime>='{Utc(from)}' and @SystemTime<='{Utc(to)}']";

        var connections = new Dictionary<(string Program, string Address, int Port, string Protocol), int[]>();
        Try("Security log", () =>
        {
            var oldest = Events(logs.Query("Security", "*", 1)).FirstOrDefault();
            if (oldest is null) warnings.Add("the Security log is empty: connections are missing");
            else if (oldest.Time > from) warnings.Add($"the Security log only reaches back to {oldest.Time:O}: connections are incomplete");

            foreach (var e in Events(logs.Query("Security", $"*[System[(EventID=5156 or EventID=5157 or EventID=5152) and {window}]]")))
            {
                if (e["Direction"] != "%%14593") continue;    // outbound only
                if (int.TryParse(e["ProcessID"] ?? e["ProcessId"], out int pid) && e["Application"] is { Length: > 1 } app)
                    programs.TryAdd(pid, app);
                var key = (e["Application"] ?? "?", e["DestAddress"] ?? "?", Number(e["DestPort"]), Protocol(Number(e["Protocol"])));
                if (!connections.TryGetValue(key, out var n)) connections[key] = n = new int[3];
                n[e.Id == 5156 ? 0 : e.Id == 5157 ? 1 : 2]++;
            }
        });

        var names = new Dictionary<string, (SortedSet<string> Programs, SortedSet<string> Addresses, int[] Counts)>(StringComparer.OrdinalIgnoreCase);
        Try("DNS log", () =>
        {
            foreach (var e in Events(logs.Query(DnsLog, $"*[System[(EventID=3006 or EventID=3008) and {window}]]")))
            {
                if (e["QueryName"] is not { Length: > 0 } name) continue;
                name = name.TrimEnd('.').ToLowerInvariant();
                if (!names.TryGetValue(name, out var v)) names[name] = v = (new(StringComparer.OrdinalIgnoreCase), new(StringComparer.Ordinal), new int[2]);
                v.Programs.Add(programs.TryGetValue(e.ProcessId, out var path) ? path : $"pid {e.ProcessId}");
                if (e.Id == 3006) v.Counts[0]++;
                else if (e["QueryStatus"] is not (null or "0")) v.Counts[1]++;
                else
                    foreach (var part in (e["QueryResults"] ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries))
                        if (System.Net.IPAddress.TryParse(part.Trim(), out var ip))
                            v.Addresses.Add((ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip).ToString());
            }
        });

        return new ActivityReport(from, to,
            [.. names.OrderBy(n => n.Key, StringComparer.Ordinal)
                .Select(n => new ActivityName(n.Key, [.. n.Value.Programs], n.Value.Counts[0], n.Value.Counts[1], [.. n.Value.Addresses]))],
            [.. connections
                // A blocked connection logs both 5157 and 5152; a packet dropped lower down logs only 5152.
                .Select(c => new ActivityConnection(c.Key.Program, c.Key.Address, c.Key.Port, c.Key.Protocol, c.Value[0], Math.Max(c.Value[1], c.Value[2]),
                    [.. names.Where(n => n.Value.Addresses.Contains(c.Key.Address)).Select(n => n.Key).Order(StringComparer.Ordinal)]))
                .OrderByDescending(c => c.Blocked).ThenBy(c => c.Program, StringComparer.Ordinal).ThenBy(c => c.Address, StringComparer.Ordinal)],
            warnings);

        void Try(string what, Action read)
        {
            try { read(); }
            catch (Exception e) when (e is InvalidOperationException or XmlException or IOException or System.ComponentModel.Win32Exception)
            { warnings.Add($"{what} not read: {e.Message}"); }
        }
    }

    private sealed record Event(int Id, int ProcessId, DateTimeOffset Time, Dictionary<string, string> Data)
    {
        public string? this[string name] => Data.GetValueOrDefault(name);
    }

    private static IEnumerable<Event> Events(string xml)
    {
        var settings = new XmlReaderSettings { ConformanceLevel = ConformanceLevel.Fragment, CheckCharacters = false };
        using var reader = XmlReader.Create(new StringReader(xml), settings);
        reader.MoveToContent();
        while (!reader.EOF)
        {
            if (reader.NodeType != XmlNodeType.Element) { reader.Read(); continue; }
            var x = (XElement)XNode.ReadFrom(reader);
            var ns = x.Name.Namespace;
            var system = x.Element(ns + "System")!;
            yield return new Event(
                Number(system.Element(ns + "EventID")?.Value),
                Number(system.Element(ns + "Execution")?.Attribute("ProcessID")?.Value),
                DateTimeOffset.Parse(system.Element(ns + "TimeCreated")!.Attribute("SystemTime")!.Value, CultureInfo.InvariantCulture),
                x.Element(ns + "EventData")?.Elements(ns + "Data").Where(d => d.Attribute("Name") is not null)
                    .GroupBy(d => d.Attribute("Name")!.Value).ToDictionary(g => g.Key, g => g.First().Value) ?? []);
        }
    }

    private static int Number(string? s) => int.TryParse(s, out int n) ? n : 0;
    private static string Protocol(int p) => p switch { 1 => "icmp", 6 => "tcp", 17 => "udp", 58 => "icmpv6", _ => p.ToString(CultureInfo.InvariantCulture) };
    private static string Utc(DateTimeOffset t) => t.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);
}
