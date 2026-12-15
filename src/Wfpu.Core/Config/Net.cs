using System.Globalization;
using System.Numerics;
using System.Text.RegularExpressions;

namespace Wfpu.Config;

/// <summary>Kind of an IPv4 address specification.</summary>
public enum AddressKind { Single, Cidr, Range }

/// <summary>
/// One IPv4 address, CIDR subnet or inclusive range, as written in config.
/// Addresses are kept as host-order UINT32, which is how WFP stores them.
/// </summary>
public sealed partial record AddressSpec(AddressKind Kind, uint Start, uint End, int Prefix)
{
    /// <summary>Netmask for <see cref="AddressKind.Cidr"/> (and 0xFFFFFFFF for a single address).</summary>
    public uint Mask => Prefix == 0 ? 0u : uint.MaxValue << (32 - Prefix);

    /// <summary>Canonical text: <c>a.b.c.d</c>, <c>a.b.c.d/n</c> or <c>a.b.c.d-e.f.g.h</c>.</summary>
    public override string ToString() => Kind switch
    {
        AddressKind.Single => Ipv4.Format(Start),
        AddressKind.Cidr => $"{Ipv4.Format(Start)}/{Prefix}",
        _ => $"{Ipv4.Format(Start)}-{Ipv4.Format(End)}",
    };

    /// <summary>
    /// Parses config syntax. Returns null with an error message for malformed input, a CIDR with host
    /// bits set (validation rule 10) or a reversed range (rule 10). A /32 becomes a single address.
    /// </summary>
    public static AddressSpec? TryParse(string text, out string? error)
    {
        error = null;
        text = text.Trim();
        int slash = text.IndexOf('/');
        int dash = text.IndexOf('-');
        if (slash > 0)
        {
            if (!Ipv4.TryParse(text[..slash], out uint a) || !int.TryParse(text[(slash + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out int p) || p is < 0 or > 32)
            {
                error = $"'{text}' is not a valid IPv4 CIDR subnet";
                return null;
            }
            var s = new AddressSpec(AddressKind.Cidr, a, 0, p);
            if ((a & ~s.Mask) != 0)
            {
                error = $"'{text}' has host bits set; did you mean {Ipv4.Format(a & s.Mask)}/{p}?";
                return null;
            }
            return p == 32 ? new AddressSpec(AddressKind.Single, a, a, 32) : s with { End = a | ~s.Mask };
        }
        if (dash > 0)
        {
            if (!Ipv4.TryParse(text[..dash], out uint lo) || !Ipv4.TryParse(text[(dash + 1)..], out uint hi))
            {
                error = $"'{text}' is not a valid IPv4 range";
                return null;
            }
            if (lo > hi)
            {
                error = $"range '{text}' starts after it ends";
                return null;
            }
            return lo == hi ? new AddressSpec(AddressKind.Single, lo, lo, 32) : new AddressSpec(AddressKind.Range, lo, hi, 0);
        }
        if (!Ipv4.TryParse(text, out uint x))
        {
            error = $"'{text}' is not a valid IPv4 address";
            return null;
        }
        return new AddressSpec(AddressKind.Single, x, x, 32);
    }

    /// <summary>Parses a value known to be valid (tests and canonicalization).</summary>
    public static AddressSpec Parse(string text) =>
        TryParse(text, out var e) ?? throw new FormatException(e);
}

/// <summary>IPv4 helpers (host-order UINT32, the WFP representation).</summary>
public static partial class Ipv4
{
    [GeneratedRegex(@"^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$")]
    private static partial Regex Dotted();

    public static bool TryParse(string s, out uint value)
    {
        value = 0;
        if (!Dotted().IsMatch(s)) return false;
        foreach (var part in s.Split('.')) value = (value << 8) | uint.Parse(part, CultureInfo.InvariantCulture);
        return true;
    }

    public static string Format(uint v) => $"{(v >> 24) & 0xFF}.{(v >> 16) & 0xFF}.{(v >> 8) & 0xFF}.{v & 0xFF}";

    /// <summary>Prefix length of a contiguous netmask, or -1.</summary>
    public static int PrefixOf(uint mask)
    {
        int p = BitOperations.PopCount(mask);
        return p == 0 ? (mask == 0 ? 0 : -1) : (mask == uint.MaxValue << (32 - p) ? p : -1);
    }
}

/// <summary>A 48-bit MAC address.</summary>
public sealed partial record MacAddress(string Canonical)
{
    public static readonly MacAddress Broadcast = new("FF-FF-FF-FF-FF-FF");

    [GeneratedRegex("^[0-9A-Fa-f]{2}([-:][0-9A-Fa-f]{2}){5}$")]
    private static partial Regex Syntax();

    public static MacAddress? TryParse(string s) =>
        Syntax().IsMatch(s) ? new MacAddress(s.Replace(':', '-').ToUpperInvariant()) : null;

    public byte[] Bytes() => Canonical.Split('-').Select(h => byte.Parse(h, NumberStyles.HexNumber, CultureInfo.InvariantCulture)).ToArray();

    public override string ToString() => Canonical;
}

/// <summary>An inclusive port range; a single port has Low == High.</summary>
public readonly record struct PortRange(ushort Low, ushort High)
{
    public bool IsSingle => Low == High;
    public override string ToString() => IsSingle ? Low.ToString(CultureInfo.InvariantCulture) : $"{Low}-{High}";

    public static PortRange? TryParse(string s)
    {
        int dash = s.IndexOf('-');
        if (dash < 0)
            return ushort.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out var p) ? new PortRange(p, p) : null;
        if (!ushort.TryParse(s[..dash], NumberStyles.None, CultureInfo.InvariantCulture, out var lo)
            || !ushort.TryParse(s[(dash + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out var hi) || lo > hi)
            return null;
        return new PortRange(lo, hi);
    }
}

/// <summary>Well-known EtherTypes accepted by <c>link.*.allowEtherTypes</c>.</summary>
public static class EtherTypes
{
    public static readonly IReadOnlyDictionary<string, ushort> Named = new Dictionary<string, ushort>
    {
        ["eapol"] = 0x888E,
        ["arp"] = 0x0806,
        ["ipv4"] = 0x0800,
        ["ipv6"] = 0x86DD,
    };

    public static ushort? TryParse(string s)
    {
        if (Named.TryGetValue(s, out var t)) return t;
        if (s.Length == 6 && s.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
            && ushort.TryParse(s[2..], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var v))
            return v;
        return null;
    }
}
