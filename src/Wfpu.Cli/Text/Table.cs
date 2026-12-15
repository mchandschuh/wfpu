using System.Text;

namespace Wfpu.Cli.Text;

/// <summary>Plain-text table with left-aligned columns. Cells are single-line.</summary>
internal sealed class Table(params string[] headers)
{
    private readonly List<string[]> _rows = [];

    public int Count => _rows.Count;

    public Table Add(params object?[] cells)
    {
        _rows.Add(cells.Select(c => (c?.ToString() ?? "").Replace('\n', ' ').Replace("\r", "")).ToArray());
        return this;
    }

    public void Write(TextWriter w, string indent = "")
    {
        int cols = headers.Length;
        var widths = new int[cols];
        for (int i = 0; i < cols; i++)
            widths[i] = Math.Max(headers[i].Length, _rows.Count == 0 ? 0 : _rows.Max(r => i < r.Length ? r[i].Length : 0));
        w.WriteLine(indent + Line(headers, widths));
        foreach (var r in _rows) w.WriteLine(indent + Line(r, widths));
    }

    private static string Line(string[] cells, int[] widths)
    {
        var sb = new StringBuilder();
        for (int i = 0; i < widths.Length; i++)
        {
            string c = i < cells.Length ? cells[i] : "";
            if (i == widths.Length - 1) sb.Append(c);
            else sb.Append(c.PadRight(widths[i])).Append("  ");
        }
        return sb.ToString().TrimEnd();
    }
}
