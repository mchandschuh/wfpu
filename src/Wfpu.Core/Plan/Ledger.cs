using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Wfpu.Config;
using Wfpu.Readers;

namespace Wfpu.Plan;

/// <summary>
/// What wfpu last applied, read back from the machine (.docs/cli/04-implementation-notes.md
/// "Applied state"). apply writes the same JSON document to two places:
/// <list type="number">
/// <item>the <c>providerData</c> blob of the persistent wfpu WFP provider — the primary copy: it lives in
/// BFE's own store next to the filters it describes, survives reboots, and is removed with the
/// provider, so "what is applied" can never outlive the objects;</item>
/// <item><c>%ProgramData%\wfpu\ledger.json</c> — a fallback for scopes with no WFP objects and for
/// reading without elevation.</item>
/// </list>
/// <para>Document: <c>{ "format": 1, "applied": { "at", "mode", "tool", "sha256", "config": {…} },
/// "objects": { "&lt;id&gt;": { "kind", "scope", "item", "component" } } }</c>. <c>applied.config</c> is the
/// full effective config (the base for merge and remove); <c>objects</c> gives ownership for kinds
/// that carry no on-object marker. This build only reads it.</para>
/// </summary>
/// <param name="Source">"wfp-provider {key}" or the ledger file path.</param>
/// <param name="AppliedConfig">Effective config last applied.</param>
/// <param name="Owned">Kind/id pairs wfpu created.</param>
public sealed record Ledger(string Source, WfpuConfig? AppliedConfig, IReadOnlySet<(string Kind, string Id)> Owned)
{
    /// <summary>When apply ran (ISO 8601), as recorded.</summary>
    public string? AppliedAt { get; init; }
    /// <summary>merge, remove or replace.</summary>
    public string? Mode { get; init; }
    /// <summary>wfpu version that applied it.</summary>
    public string? Tool { get; init; }
    /// <summary>SHA-256 of the canonical applied config JSON, as recorded.</summary>
    public string? Sha256 { get; init; }
    /// <summary>SHA-256 recomputed from the stored config text; differs from <see cref="Sha256"/> if the record was edited.</summary>
    public string? ComputedSha256 { get; init; }
    /// <summary>Canonical JSON of the applied config (for <c>query applied --json</c> and export).</summary>
    public string? ConfigJson { get; init; }

    /// <summary>Back-compat alias for <see cref="Source"/> when it is a file.</summary>
    public string Path => Source;

    public static string DefaultPath =>
        System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "wfpu", "ledger.json");

    /// <summary>Loads the ledger file; null when it does not exist. Throws <see cref="InvalidDataException"/> when it is corrupt.</summary>
    public static Ledger? TryLoad(string? path = null)
    {
        path ??= DefaultPath;
        return File.Exists(path) ? Parse(File.ReadAllText(path), path) : null;
    }

    /// <summary>Reads the applied state from the wfpu provider's data; null when there is no provider or no data.</summary>
    public static Ledger? FromProvider(IEnumerable<WfpProvider> providers)
    {
        var p = providers.FirstOrDefault(x => x.Key == Ownership.ProviderKey);
        if (p is null || p.DataSize == 0) return null;
        if (p.Data is null) throw new InvalidDataException($"wfp-provider {p.Key}: providerData ({p.DataSize} bytes) is not UTF-8 JSON");
        return Parse(p.Data, $"wfp-provider {p.Key:B}");
    }

    /// <summary>Parses an applied-state document. Throws <see cref="InvalidDataException"/> or <see cref="JsonException"/>.</summary>
    public static Ledger Parse(string json, string source)
    {
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        WfpuConfig? cfg = null;
        string? at = null, mode = null, tool = null, sha = null, computed = null, cfgJson = null;
        if (root.TryGetProperty("applied", out var applied) && applied.ValueKind == JsonValueKind.Object)
        {
            at = Str(applied, "at");
            mode = Str(applied, "mode");
            tool = Str(applied, "tool");
            sha = Str(applied, "sha256");
            if (applied.TryGetProperty("config", out var c) && c.ValueKind == JsonValueKind.Object)
            {
                cfgJson = c.GetRawText();
                computed = Hash(cfgJson);
                var parsed = ConfigParser.Parse(cfgJson, removeProfile: false);
                if (!parsed.Ok) throw new InvalidDataException($"{source}: applied.config is invalid: {parsed.Diagnostics.First(d => d.Severity == DiagnosticSeverity.Error)}");
                cfg = parsed.Config;
            }
        }
        var owned = new HashSet<(string, string)>();
        if (root.TryGetProperty("objects", out var objs) && objs.ValueKind == JsonValueKind.Object)
            foreach (var p in objs.EnumerateObject())
                if (p.Value.TryGetProperty("kind", out var k) && k.GetString() is { } kind)
                    owned.Add((kind, p.Name));
        return new Ledger(source, cfg, owned)
        {
            AppliedAt = at, Mode = mode, Tool = tool, Sha256 = sha, ComputedSha256 = computed, ConfigJson = cfgJson,
        };
    }

    /// <summary>Lower-case hex SHA-256 of the UTF-8 text.</summary>
    public static string Hash(string text) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)));

    private static string? Str(JsonElement e, string name) =>
        e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
}
