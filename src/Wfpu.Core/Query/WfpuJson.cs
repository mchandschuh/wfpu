using System.Reflection;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Wfpu.Query;

/// <summary>Error detail in a JSON envelope. <c>Code</c> is a stable token such as <c>usage</c>,
/// <c>not_implemented</c> or <c>internal</c>.</summary>
public sealed record JsonError(string Code, string Message);

/// <summary>
/// The one JSON document every <c>wfpu … --json</c> invocation writes to stdout
/// (schema: .docs/cli/schema/wfpu-output.schema.json). <c>Data</c> holds the command's typed view
/// (for example <see cref="SummaryView"/>) and is null on error.
/// </summary>
public sealed record JsonEnvelope(
    int SchemaVersion,
    string Command,
    string Version,
    DateTimeOffset GeneratedAt,
    bool Elevated,
    bool Ok,
    int ExitCode,
    IReadOnlyList<string> Unavailable,
    IReadOnlyList<string> Warnings,
    object? Data,
    JsonError? Error);

/// <summary>Serialization settings and envelope helpers shared by the CLI and library consumers.</summary>
public static class WfpuJson
{
    /// <summary>Envelope format version. Bump only for breaking changes (renamed or removed members).</summary>
    public const int SchemaVersion = 1;

    /// <summary>camelCase, enums as strings, indented, non-ASCII kept readable.</summary>
    public static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DictionaryKeyPolicy = null,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.CamelCase) },
    };

    /// <summary>Library version, including the git commit when built from a repository.</summary>
    public static string Version { get; } =
        typeof(WfpuJson).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "0.0.0";

    public static JsonEnvelope Envelope<T>(string command, QueryResult<T> result) where T : class =>
        new(SchemaVersion, command, Version, DateTimeOffset.Now, WfpuEnvironment.IsElevated(), Ok: true,
            result.ExitCode, result.Unavailable, result.Warnings, result.Data, null);

    public static JsonEnvelope Envelope(string command, object data, int exitCode = ExitCodes.Ok) =>
        new(SchemaVersion, command, Version, DateTimeOffset.Now, WfpuEnvironment.IsElevated(), Ok: true,
            exitCode, [], [], data, null);

    public static JsonEnvelope Error(string command, string code, string message, int exitCode) =>
        new(SchemaVersion, command, Version, DateTimeOffset.Now, WfpuEnvironment.IsElevated(), Ok: false,
            exitCode, [], [], null, new JsonError(code, message));

    public static string Serialize(JsonEnvelope envelope) => JsonSerializer.Serialize(envelope, Options);

    public static JsonEnvelope? Deserialize(string json) => JsonSerializer.Deserialize<JsonEnvelope>(json, Options);
}
