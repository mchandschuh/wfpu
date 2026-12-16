using System.Text;
using System.Text.Json;
using Wfpu.Plan;

namespace Wfpu.Apply;

/// <summary>
/// The applied-state record (.docs/cli/04-implementation-notes.md "Applied state"), written as the wfpu
/// provider's data and as ledger.json; read back by <see cref="Ledger.Parse"/>.
/// </summary>
public static class AppliedRecord
{
    /// <summary>
    /// Upper bound for providerData. The boot-readiness probe confirmed BFE accepts 64 KB; stay well
    /// under it so a growing config fails here, with a clear message, rather than inside the transaction.
    /// </summary>
    public const int MaxBytes = 48 * 1024;

    /// <summary>The config file's JSON, re-written compact (the form that is stored and hashed).</summary>
    public static string Canonical(string configText)
    {
        using var doc = JsonDocument.Parse(configText, new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip });
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms, new JsonWriterOptions { Indented = false, Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping }))
            doc.RootElement.WriteTo(w);
        return Encoding.UTF8.GetString(ms.ToArray());
    }

    /// <summary>Builds the record. <paramref name="canonicalConfig"/> comes from <see cref="Canonical"/>; its SHA-256 is recorded.</summary>
    public static (byte[] Bytes, string Sha256) Build(string canonicalConfig, string mode, string tool, DateTimeOffset at)
    {
        string sha = Ledger.Hash(canonicalConfig);
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms))
        {
            w.WriteStartObject();
            w.WriteNumber("format", 1);
            w.WriteStartObject("applied");
            w.WriteString("at", at.ToString("o", System.Globalization.CultureInfo.InvariantCulture));
            w.WriteString("mode", mode);
            w.WriteString("tool", tool);
            w.WriteString("sha256", sha);
            w.WritePropertyName("config");
            w.WriteRawValue(canonicalConfig, skipInputValidation: false);
            w.WriteEndObject();
            // Ownership of unmarked kinds; the wfp and link scopes are marked on the objects themselves.
            w.WriteStartObject("objects");
            w.WriteEndObject();
            w.WriteEndObject();
        }
        return (ms.ToArray(), sha);
    }
}
