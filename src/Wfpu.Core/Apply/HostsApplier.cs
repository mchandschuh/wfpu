using System.Text;
using System.Text.Json;
using Wfpu.Compile;
using Wfpu.Plan;
using Wfpu.Readers;

namespace Wfpu.Apply;

/// <summary>
/// The hosts scope: one tagged line per pinned name, <c>address name # wfpu</c>. Lines without the tag
/// are never changed. The file is rewritten in place, so it keeps its ACL.
/// </summary>
public sealed class HostsApplier(string path) : IScopeApplier
{
    public string Scope => "hosts";

    private sealed record Pin(string Name, string Address);

    public IReadOnlyList<string> Refusals(ScopeContext c)
    {
        if (c.Live.Hosts is not { } live) return ["the hosts file could not be read"];
        // Windows takes the first matching line, so an untagged line for another address would win.
        return (from a in c.Changes(Kinds.HostsPin)
                where a.Action != PlanActions.Delete
                let address = c.Wanted(a).Props["address"]
                from h in live
                where !h.Managed && h.Address != address && h.Names.Contains(a.Id, StringComparer.OrdinalIgnoreCase)
                select $"hosts line {h.Line} already maps {a.Id} to {h.Address}; remove it first").ToList();
    }

    public string Capture() => JsonSerializer.Serialize(Tagged(Lines().Lines).ToList());

    public void Tighten(ScopeContext c) { }

    public void Converge(ScopeContext c)
    {
        var pins = Tagged(Lines().Lines).ToDictionary(p => p.Name, p => p.Address, StringComparer.OrdinalIgnoreCase);
        foreach (var a in c.Changes(Kinds.HostsPin))
        {
            if (a.Action == PlanActions.Delete) pins.Remove(a.Id);
            else pins[a.Id] = c.Wanted(a).Props["address"];
        }
        Write(pins.Select(p => new Pin(p.Key, p.Value)));
    }

    public void Restore(string captured) => Write(JsonSerializer.Deserialize<List<Pin>>(captured)!);

    private static bool IsTagged(string line) => HostsFile.Parse([line]) is [{ Managed: true }];

    private static IEnumerable<Pin> Tagged(IEnumerable<string> lines) =>
        HostsFile.Parse(lines).Where(e => e.Managed).SelectMany(e => e.Names.Select(n => new Pin(n.ToLowerInvariant(), e.Address)));

    private (List<string> Lines, string NewLine, bool Bom) Lines()
    {
        byte[] bytes = File.Exists(path) ? File.ReadAllBytes(path) : [];
        bool bom = bytes.AsSpan().StartsWith(Encoding.UTF8.Preamble);
        // Latin-1 round-trips every byte, so foreign lines in any code page come back unchanged.
        string text = Encoding.Latin1.GetString(bytes, bom ? 3 : 0, bytes.Length - (bom ? 3 : 0));
        string newline = text.Contains("\r\n") || !text.Contains('\n') ? "\r\n" : "\n";
        var lines = text.Split('\n').Select(l => l.TrimEnd('\r')).ToList();
        if (lines.Count > 0 && lines[^1].Length == 0) lines.RemoveAt(lines.Count - 1);
        return (lines, newline, bom);
    }

    private void Write(IEnumerable<Pin> pins)
    {
        var (lines, newline, bom) = Lines();
        var keep = lines.Where(l => !IsTagged(l))
            .Concat(pins.OrderBy(p => p.Name, StringComparer.Ordinal).Select(p => $"{p.Address} {p.Name} {Ownership.HostsTag}"));
        byte[] body = Encoding.Latin1.GetBytes(string.Concat(keep.Select(l => l + newline)));
        File.WriteAllBytes(path, bom ? [.. Encoding.UTF8.Preamble, .. body] : body);
    }
}
