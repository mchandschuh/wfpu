using System.Numerics;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;

namespace Wfpu.Native;

/// <summary>Turns raw WFP values into human-readable strings. Pure functions; unit-tested.</summary>
internal static unsafe class WfpFormat
{
    public static string LayerName(Guid key) =>
        WfpNames.Layers.TryGetValue(key, out var n) ? n["FWPM_LAYER_".Length..] : key.ToString();

    public static string ConditionName(Guid key) =>
        WfpNames.Conditions.TryGetValue(key, out var n) ? n["FWPM_CONDITION_".Length..] : key.ToString();

    public static string? WellKnownSublayer(Guid key) =>
        WfpNames.Sublayers.TryGetValue(key, out var n) ? n : null;

    public static string? WellKnownProvider(Guid key) =>
        WfpNames.Providers.TryGetValue(key, out var n) ? n : null;

    /// <summary>
    /// Coarse layer family used by the query views: L2 (MAC frame), IP (IP packet),
    /// TP (transport), FWD (IP forward), ALE, or OTHER. Discard layers count as OTHER.
    /// </summary>
    public static string LayerKind(string layerName)
    {
        if (layerName.Contains("DISCARD", StringComparison.Ordinal)) return "OTHER";
        if (layerName.Contains("MAC_FRAME", StringComparison.Ordinal)) return "L2";
        if (layerName.Contains("IPPACKET", StringComparison.Ordinal)) return "IP";
        if (layerName.StartsWith("ALE_", StringComparison.Ordinal)) return "ALE";
        if (layerName.Contains("TRANSPORT", StringComparison.Ordinal)) return "TP";
        if (layerName.Contains("IPFORWARD", StringComparison.Ordinal)) return "FWD";
        return "OTHER";
    }

    public static string MatchSymbol(FwpMatchType m) => m switch
    {
        FwpMatchType.Equal => "==",
        FwpMatchType.NotEqual => "!=",
        FwpMatchType.Greater => ">",
        FwpMatchType.Less => "<",
        FwpMatchType.GreaterOrEqual => ">=",
        FwpMatchType.LessOrEqual => "<=",
        FwpMatchType.Range => "in",
        FwpMatchType.FlagsAllSet => "has-all",
        FwpMatchType.FlagsAnySet => "has-any",
        FwpMatchType.FlagsNoneSet => "has-none",
        FwpMatchType.EqualCaseInsensitive => "==(i)",
        FwpMatchType.Prefix => "prefix",
        FwpMatchType.NotPrefix => "!prefix",
        _ => $"match#{(uint)m}",
    };

    /// <summary>WFP stores IPv4 addresses as host-order UINT32: 160.79.104.10 == 0xA04F680A.</summary>
    public static string Ipv4HostOrder(uint v) =>
        $"{(v >> 24) & 0xFF}.{(v >> 16) & 0xFF}.{(v >> 8) & 0xFF}.{v & 0xFF}";

    public static string Ipv4WithMask(uint addr, uint mask)
    {
        int prefix = BitOperations.PopCount(mask);
        return prefix == 32 ? Ipv4HostOrder(addr) : $"{Ipv4HostOrder(addr)}/{prefix}";
    }

    public static string EtherType(ushort t)
    {
        string? name = t switch
        {
            0x0800 => "IPv4",
            0x0806 => "ARP",
            0x86DD => "IPv6",
            0x888E => "EAPOL",
            0x8100 => "VLAN",
            0x88CC => "LLDP",
            0x8035 => "RARP",
            0x88E5 => "MACsec",
            0x893A => "IEEE1905",
            _ => null,
        };
        return name is null ? $"0x{t:X4}" : $"0x{t:X4} ({name})";
    }

    public static string Protocol(byte p)
    {
        string? name = p switch
        {
            1 => "icmp", 2 => "igmp", 6 => "tcp", 17 => "udp", 41 => "ipv6",
            47 => "gre", 50 => "esp", 51 => "ah", 58 => "icmpv6",
            _ => null,
        };
        return name is null ? p.ToString() : $"{p} ({name})";
    }

    public static string Mac(ReadOnlySpan<byte> b) => Convert.ToHexString(b).Chunk(2)
        .Select(c => new string(c)).Aggregate((a, x) => a + "-" + x);

    /// <summary>Formats a value, using the condition field to pick a friendlier rendering.</summary>
    public static string Value(string field, in FWP_VALUE0 v)
    {
        ulong raw = v.value;
        void* p = (void*)raw;
        bool isAddr = field.Contains("ADDRESS", StringComparison.Ordinal) && !field.Contains("MAC", StringComparison.Ordinal);
        switch (v.type)
        {
            case FwpDataType.Empty:
                return "(empty)";
            case FwpDataType.UInt8:
                return field == "IP_PROTOCOL" ? Protocol((byte)raw) : ((byte)raw).ToString();
            case FwpDataType.UInt16:
                if (field == "ETHER_TYPE") return EtherType((ushort)raw);
                return field.Contains("FLAGS", StringComparison.Ordinal) ? $"0x{(ushort)raw:X4}" : ((ushort)raw).ToString();
            case FwpDataType.UInt32:
                if (isAddr) return Ipv4HostOrder((uint)raw);
                return field.Contains("FLAGS", StringComparison.Ordinal) ? $"0x{(uint)raw:X8}" : ((uint)raw).ToString();
            case FwpDataType.UInt64:
                if (p == null) return "(null)";
                ulong u64 = *(ulong*)p;
                return field.Contains("INTERFACE", StringComparison.Ordinal) || field.Contains("FLAGS", StringComparison.Ordinal)
                    ? $"0x{u64:X16}" : u64.ToString();
            case FwpDataType.Int8: return ((sbyte)raw).ToString();
            case FwpDataType.Int16: return ((short)raw).ToString();
            case FwpDataType.Int32: return ((int)raw).ToString();
            case FwpDataType.Int64: return p == null ? "(null)" : (*(long*)p).ToString();
            case FwpDataType.Float: return BitConverter.Int32BitsToSingle((int)raw).ToString("R");
            case FwpDataType.Double: return p == null ? "(null)" : (*(double*)p).ToString("R");
            case FwpDataType.ByteArray16:
                return p == null ? "(null)" : new System.Net.IPAddress(new ReadOnlySpan<byte>(p, 16)).ToString();
            case FwpDataType.ByteArray6:
                return p == null ? "(null)" : Mac(new ReadOnlySpan<byte>(p, 6));
            case FwpDataType.ByteBlob:
                return p == null ? "(null)" : Blob(field, (FWP_BYTE_BLOB*)p);
            case FwpDataType.UnicodeString:
                return p == null ? "(null)" : new string((char*)p);
            case FwpDataType.Sid:
                return p == null ? "(null)" : SidString((nint)p);
            case FwpDataType.SecurityDescriptor:
                return p == null ? "(null)" : SecurityDescriptor((FWP_BYTE_BLOB*)p);
            case FwpDataType.TokenInformation:
            case FwpDataType.TokenAccessInformation:
                return "(token)";
            case FwpDataType.V4AddrMask:
            {
                if (p == null) return "(null)";
                var am = (FWP_V4_ADDR_AND_MASK*)p;
                return Ipv4WithMask(am->addr, am->mask);
            }
            case FwpDataType.V6AddrMask:
            {
                if (p == null) return "(null)";
                var am = (FWP_V6_ADDR_AND_MASK*)p;
                var ip = new System.Net.IPAddress(new ReadOnlySpan<byte>(am->addr, 16));
                return $"{ip}/{am->prefixLength}";
            }
            case FwpDataType.Range:
            {
                if (p == null) return "(null)";
                var r = (FWP_RANGE0*)p;
                return $"{Value(field, r->valueLow)}-{Value(field, r->valueHigh)}";
            }
            default:
                return $"(type 0x{(uint)v.type:X})";
        }
    }

    private static string Blob(string field, FWP_BYTE_BLOB* b)
    {
        if (b->data == null || b->size == 0) return "(empty)";
        var bytes = new ReadOnlySpan<byte>(b->data, checked((int)b->size));
        // ALE_APP_ID and similar are NUL-terminated UTF-16 NT paths (\device\harddiskvolumeN\...).
        if ((field.Contains("APP_ID", StringComparison.Ordinal) || field.Contains("PACKAGE", StringComparison.Ordinal)) && bytes.Length % 2 == 0)
            return Encoding.Unicode.GetString(bytes).TrimEnd('\0');
        return bytes.Length <= 32 ? "0x" + Convert.ToHexString(bytes) : $"0x{Convert.ToHexString(bytes[..32])}… ({bytes.Length} bytes)";
    }

    private static string SidString(nint p)
    {
        try { return new SecurityIdentifier(p).Value; }
        catch (ArgumentException) { return "(invalid SID)"; }
    }

    private static string SecurityDescriptor(FWP_BYTE_BLOB* b)
    {
        if (b->data == null || b->size == 0) return "(empty)";
        try
        {
            var bytes = new ReadOnlySpan<byte>(b->data, checked((int)b->size)).ToArray();
            return new RawSecurityDescriptor(bytes, 0).GetSddlForm(AccessControlSections.All);
        }
        catch (ArgumentException) { return $"(security descriptor, {b->size} bytes)"; }
    }

    public static string Weight(in FWP_VALUE0 w) => w.type switch
    {
        FwpDataType.Empty => "auto",
        FwpDataType.UInt8 => ((byte)w.value).ToString(),
        FwpDataType.UInt64 => w.value == 0 ? "(null)" : (*(ulong*)w.value).ToString(),
        _ => $"(type {(uint)w.type})",
    };

    public static ulong? WeightNumber(in FWP_VALUE0 w) => w.type switch
    {
        FwpDataType.UInt8 => (byte)w.value,
        FwpDataType.UInt64 when w.value != 0 => *(ulong*)w.value,
        _ => null,
    };

    public static string? Str(char* p) => p == null ? null : new string(p);

    public static string[] FilterFlags(uint flags)
    {
        var list = new List<string>();
        foreach (FwpmFilterFlags f in Enum.GetValues<FwpmFilterFlags>())
            if (f != FwpmFilterFlags.None && (flags & (uint)f) != 0) list.Add(f.ToString());
        uint known = Enum.GetValues<FwpmFilterFlags>().Aggregate(0u, (a, f) => a | (uint)f);
        if ((flags & ~known) != 0) list.Add($"0x{flags & ~known:X}");
        return list.ToArray();
    }

    /// <summary>"persistent" | "boottime" | "volatile" (lost when BFE stops; dynamic-session filters are volatile).</summary>
    public static string Persistence(uint flags) =>
        (flags & (uint)FwpmFilterFlags.Persistent) != 0 ? "persistent"
        : (flags & (uint)FwpmFilterFlags.BootTime) != 0 ? "boottime"
        : "volatile";
}
