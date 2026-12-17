using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.RegularExpressions;
using Wfpu.Config;
using Wfpu.Plan;
using Wfpu.Query;

namespace Wfpu.Apply;

public sealed record AllowRequest(
    string Domain,
    TimeSpan Duration,
    IReadOnlyList<int>? Ports = null,
    bool Wsl = false,
    string? Program = null,
    IReadOnlyList<string>? Addresses = null,
    string Resolver = "1.1.1.1");

/// <summary>
/// Temporary allows. Neither WFP filters, firewall rules nor hosts lines can expire by themselves, so
/// an allow is an ordinary merge of <c>temp-*</c> rules whose description holds the deadline, and the
/// SYSTEM task <c>\wfpu-expire</c> removes what is past it. The applied config is the only record, so a
/// revert that brings an expired rule back is cleaned up by the next run.
/// </summary>
public sealed partial class ApplyService
{
    private const string DnsRule = "temp-dns-lookup";
    private static readonly Regex Deadline = new(@"^temporary: (?<domain>\S+) until (?<until>\S+)$");
    private static readonly Regex HostName = new(@"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$");

    private sealed record Temp(string Id, string Domain, DateTimeOffset Until);

    private WfpuConfig? Applied() =>
        _live.Ledger() is { } l && l.Source.StartsWith("wfp-provider", StringComparison.Ordinal) ? l.AppliedConfig : null;

    private static List<Temp> Temporaries(WfpuConfig? c) =>
        (from r in c?.Rules ?? []
         let m = Deadline.Match(r.Description ?? "")
         where m.Success && r.Id.StartsWith("temp-", StringComparison.Ordinal)
         select new Temp(r.Id, m.Groups["domain"].Value,
             DateTimeOffset.Parse(m.Groups["until"].Value, CultureInfo.InvariantCulture))).ToList();

    public QueryResult<ApplyView> Allow(AllowRequest r)
    {
        const string op = "allow";
        string domain = r.Domain.Trim().TrimEnd('.').ToLowerInvariant();
        var ports = (r.Ports is { Count: > 0 } p ? p : [443]).Distinct().Order().ToList();
        if (!HostName.IsMatch(domain)) throw new ArgumentException($"'{r.Domain}' is not a host name (no scheme, path, port or wildcard)");
        if (ports.Any(x => x is not (80 or 443))) throw new ArgumentException("--port must be 80 or 443");
        if (r.Duration < TimeSpan.FromMinutes(1) || r.Duration > TimeSpan.FromHours(24))
            throw new ArgumentException("--for must be between 1m and 24h");
        if (!_elevated()) return Result(op, "refused", ExitCodes.NeedsElevation, "allow needs an elevated prompt");
        _store.Secure();
        if (_store.Pending() is not null)
            return Result(op, "refused", ExitCodes.Blocked, "an apply is awaiting confirmation; run 'wfpu confirm' or 'wfpu revert' first");

        var applied = Applied();
        if (applied is null) return Result(op, "refused", ExitCodes.Blocked, "no applied config is recorded; apply a base config first");
        if (applied.Hosts.Any(h => h.Key.Equals(domain, StringComparison.OrdinalIgnoreCase)) && Temporaries(applied).All(t => t.Domain != domain))
            return Result(op, "refused", ExitCodes.Blocked, $"{domain} is already pinned by the applied config; expiry would remove that pin");
        string? vm = null;
        if (r.Wsl)
        {
            vm = applied.Programs.FirstOrDefault(x => x.Value.IsVm).Key;
            if (vm is null) return Result(op, "refused", ExitCodes.Blocked, "--wsl needs a WSL program in the applied config (profiles/claude-wsl.json)");
        }

        IReadOnlyList<string> addresses = r.Addresses ?? [];
        if (addresses.Count == 0)
        {
            var (found, failure) = LookUp(domain, r.Resolver);
            if (failure is not null) return failure;
            addresses = found;
        }
        if (addresses.Count == 0 || addresses.Any(a => !IPAddress.TryParse(a, out var ip) || ip.AddressFamily != AddressFamily.InterNetwork))
            return Result(op, "refused", ExitCodes.Usage, $"no usable IPv4 address for {domain}: '{string.Join(",", addresses)}'");

        var until = _now() + r.Duration;
        string slug = "temp-" + Regex.Replace(domain, "[^a-z0-9]+", "-");
        slug = slug[..Math.Min(slug.Length, 55)].TrimEnd('-');

        Dictionary<string, object> Rule(string id, string? program)
        {
            var rule = Outbound(id, domain, until, "tcp", addresses, ports);
            if (program is not null) rule["program"] = program;
            return rule;
        }
        var rules = new List<object> { Rule(slug, r.Program) };
        if (vm is not null) rules.Add(Rule(slug + "-wsl", "@" + vm));
        var doc = new { schemaVersion = 1, rules, hosts = new[] { new { address = addresses[0], names = new[] { domain } } } };

        var result = MergeTemporary(slug, doc, until, domain);
        if (result.ExitCode != ExitCodes.Ok) return result;
        return result with
        {
            Data = result.Data! with
            {
                Message = $"{domain} ({string.Join(", ", addresses)}) allowed on TCP {string.Join(",", ports)} until {until.ToLocalTime():HH:mm:ss}"
                          + (vm is null ? "" : "; in WSL run 'wsl --shutdown' if the name does not resolve"),
            },
        };
    }

    private static Dictionary<string, object> Outbound(string id, string domain, DateTimeOffset until, string protocol,
        IReadOnlyList<string> remote, IReadOnlyList<int> ports) => new()
    {
        ["id"] = id,
        ["action"] = "allow",
        ["description"] = $"temporary: {domain} until {until.ToString("o", CultureInfo.InvariantCulture)}",
        ["direction"] = "outbound",
        ["interface"] = "*",
        ["protocol"] = protocol,
        ["remote"] = remote,
        ["remotePort"] = ports,
    };

    private string WriteTemp(string name, object doc)
    {
        string dir = Path.Combine(_store.Root, "temp");
        Directory.CreateDirectory(dir);
        string path = Path.Combine(dir, name + ".json");
        File.WriteAllText(path, JsonSerializer.Serialize(doc));
        return path;
    }

    /// <summary>The removal task is registered before the rules exist, so they can never outlive it unnoticed.</summary>
    private QueryResult<ApplyView> MergeTemporary(string name, object doc, DateTimeOffset until, string domain)
    {
        var soonest = Temporaries(Applied()).Select(t => t.Until).Append(until).Min();
        try { ScheduleExpiry(soonest); }
        catch (Exception e) when (e is not OutOfMemoryException)
        {
            return Result("allow", "refused", ExitCodes.Blocked, $"could not schedule the removal, so nothing was allowed: {e.Message}");
        }
        var result = Apply(new ApplyRequest(WriteTemp(name, doc), PlanMode.Merge)
        {
            About = new HistoryEntry(default, "allow", "") { Detail = $"{domain} until {until.ToLocalTime():yyyy-MM-dd HH:mm:ss}", Trigger = "user" },
        });
        SyncExpiry();
        return result;
    }

    /// <summary>DNS is blocked, so it is opened to one resolver for nslookup.exe, used, and closed again.</summary>
    private (IReadOnlyList<string> Addresses, QueryResult<ApplyView>? Failure) LookUp(string domain, string resolver)
    {
        if (!IPAddress.TryParse(resolver, out _)) throw new ArgumentException("--resolver must be an IPv4 address");
        var until = _now() + TimeSpan.FromMinutes(2);
        var rule = Outbound(DnsRule, "dns-lookup", until, "udp", [resolver], [53]);
        rule["program"] = @"%SystemRoot%\System32\nslookup.exe";
        var opened = MergeTemporary(DnsRule, new { schemaVersion = 1, rules = new[] { rule } }, until, $"DNS lookup of {domain}");
        if (opened.ExitCode != ExitCodes.Ok) return ([], opened);
        try { return (_resolve(domain, resolver), null); }
        catch (Exception e) when (e is not OutOfMemoryException)
        {
            return ([], Result("allow", "refused", ExitCodes.Blocked, $"could not resolve {domain}: {e.Message}"));
        }
        finally { Expire(rules: [DnsRule]); }
    }

    internal static IReadOnlyList<string> NsLookup(string domain, string resolver)
    {
        var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "nslookup.exe"))
        {
            RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true,
        };
        foreach (var a in new[] { "-type=A", domain + ".", resolver }) psi.ArgumentList.Add(a);
        using var p = Process.Start(psi) ?? throw new InvalidOperationException("could not start nslookup.exe");
        var errors = p.StandardError.ReadToEndAsync();
        string output = p.StandardOutput.ReadToEnd();
        p.WaitForExit();
        return ParseNsLookup(output);
    }

    /// <summary>The addresses after "Name:"; the ones before it are the resolver's own.</summary>
    internal static IReadOnlyList<string> ParseNsLookup(string output)
    {
        int at = output.IndexOf("Name:", StringComparison.Ordinal);
        return at < 0 ? [] : Regex.Matches(output[at..], @"\b\d{1,3}(\.\d{1,3}){3}\b").Select(m => m.Value).Distinct().ToList();
    }

    /// <summary>Removes temporary allows: those past their deadline, one domain's, or the named rules.</summary>
    public QueryResult<ApplyView> Expire(string? domain = null, IReadOnlyList<string>? rules = null)
    {
        const string op = "expire";
        if (!_elevated()) return Result(op, "refused", ExitCodes.NeedsElevation, "expire needs an elevated prompt");
        _store.Secure();
        var applied = Applied();
        var all = Temporaries(applied);
        var gone = all.Where(t => rules is not null ? rules.Contains(t.Id)
            : domain is not null ? t.Domain.Equals(domain, StringComparison.OrdinalIgnoreCase)
            : t.Until <= _now()).ToList();
        if (gone.Count == 0)
        {
            SyncExpiry();
            return Result(op, "nothing-to-do", ExitCodes.Ok, "no temporary allow to remove");
        }

        var kept = all.Except(gone).Select(t => t.Domain).ToHashSet();
        var pins = gone.Select(t => t.Domain).Distinct().Where(d => !kept.Contains(d))
            .SelectMany(d => applied!.Hosts.Where(h => h.Key.Equals(d, StringComparison.OrdinalIgnoreCase)))
            .Select(h => new { address = h.Value.ToString(), names = new[] { h.Key } }).ToList();
        var doc = new Dictionary<string, object> { ["schemaVersion"] = 1, ["rules"] = gone.Select(t => new { id = t.Id }).ToList() };
        if (pins.Count > 0) doc["hosts"] = pins;

        var result = Apply(new ApplyRequest(WriteTemp("expire", doc), PlanMode.Remove)
        {
            About = new HistoryEntry(default, "expire", "")
            {
                Detail = string.Join(", ", gone.Select(t => t.Domain).Distinct()),
                Trigger = domain is null && rules is null ? "expiry" : "user",
            },
        });
        SyncExpiry();
        return result;
    }

    private void ScheduleExpiry(DateTimeOffset at)
    {
        string exe = _binarySource is null ? "wfpu.exe" : _store.InstallBinaries(_binarySource);
        var earliest = _now() + TimeSpan.FromMinutes(1);
        _expiry!.Schedule(exe, at > earliest ? at.AddSeconds(1) : earliest, _store.Root);
    }

    /// <summary>Points the task at the next deadline, or removes it. A failure leaves the existing task, which retries.</summary>
    private void SyncExpiry()
    {
        if (_expiry is null) return;
        try
        {
            var all = Temporaries(Applied());
            if (all.Count == 0) _expiry.Cancel();
            else ScheduleExpiry(all.Min(t => t.Until));
        }
        catch (Exception e) when (e is not OutOfMemoryException)
        {
            Trace.TraceWarning($"wfpu: could not update the expiry task: {e.Message}");
        }
    }
}
