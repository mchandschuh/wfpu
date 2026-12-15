namespace Wfpu.Config;

/// <summary>Severity of a <see cref="ConfigDiagnostic"/>.</summary>
public enum DiagnosticSeverity { Error, Warning }

/// <summary>
/// One validation finding. <c>Path</c> is a JSONPath-like location (<c>$.rules[2].remotePort</c>).
/// <c>Code</c> is a stable token: <c>schema</c> for structural errors, otherwise the semantic rule
/// (<c>duplicate</c>, <c>reference</c>, <c>dangling</c>, <c>ports</c>, <c>icmp</c>, <c>program</c>,
/// <c>signature</c>, <c>interface</c>, <c>broad</c>, <c>deny-field</c>, <c>principal</c>,
/// <c>address</c>, <c>mac-pin</c>) or a warning token (<c>hosts-unreached</c>, <c>uncovered-interface</c>,
/// <c>unpinned-rule</c>, <c>deny-program</c>, <c>enforce-narrowed</c>, <c>dhcp-pinned</c>,
/// <c>interface-mismatch</c>, <c>not-checked</c>).
/// </summary>
public sealed record ConfigDiagnostic(DiagnosticSeverity Severity, string Code, string Path, string Message)
{
    public override string ToString() => $"{(Severity == DiagnosticSeverity.Error ? "error" : "warning")} [{Code}] {Path}: {Message}";
}

/// <summary>Collects diagnostics while parsing and validating.</summary>
public sealed class DiagnosticBag
{
    private readonly List<ConfigDiagnostic> _items = [];

    public IReadOnlyList<ConfigDiagnostic> Items => _items;
    public bool HasErrors => _items.Any(d => d.Severity == DiagnosticSeverity.Error);

    public void Error(string code, string path, string message) => _items.Add(new(DiagnosticSeverity.Error, code, path, message));
    public void Warning(string code, string path, string message) => _items.Add(new(DiagnosticSeverity.Warning, code, path, message));
    public void AddRange(IEnumerable<ConfigDiagnostic> d) => _items.AddRange(d);
}
