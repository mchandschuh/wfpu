using System.Runtime.InteropServices;
using Wfpu.Readers;

namespace Wfpu.Native;

// Read-only IP Helper, WLAN and audit-policy interop. Layouts per Windows SDK 10.0.26100
// (shared/netioapi.h, um/wlanapi.h, um/ntsecapi.h), 64-bit. No Set*/Add*/Delete* functions.

internal static unsafe class IpHlp
{
    public const ushort AF_INET = 2;

    // MIB_IPNET_ROW2: SOCKADDR_INET(28) ifIndex(4) LUID(8) PhysicalAddress[32] PhysLen(4) State(4) Flags(1)+pad ReachabilityTime(4) = 88
    public const int RowSize = 88;
    public const int TableHeader = 8; // ULONG NumEntries, padded to the row's 8-byte alignment

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    public static extern uint GetIpNetTable2(ushort family, void** table);

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    public static extern void FreeMibTable(void* memory);

    /// <summary>Pure conversion (no state change): interface GUID → NET_LUID.</summary>
    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    public static extern uint ConvertInterfaceGuidToLuid(Guid* guid, ulong* luid);

    /// <summary>The adapter's NET_LUID. Unlike ifIndex, the LUID persists across reboots and re-enumeration.</summary>
    public static ulong? Luid(Guid g)
    {
        ulong l;
        return ConvertInterfaceGuidToLuid(&g, &l) == 0 ? l : null;
    }

    public sealed record Neighbor(uint InterfaceIndex, string Address, string Mac, string State, bool IsRouter);

    public static IReadOnlyList<Neighbor> Ipv4Neighbors()
    {
        void* table;
        uint rc = GetIpNetTable2(AF_INET, &table);
        if (rc != 0) return [];
        try
        {
            uint n = *(uint*)table;
            var list = new List<Neighbor>((int)n);
            byte* rows = (byte*)table + TableHeader;
            for (uint i = 0; i < n; i++)
            {
                byte* r = rows + i * RowSize;
                // SOCKADDR_IN: family(2) port(2) addr(4, network order)
                var addr = new System.Net.IPAddress(new ReadOnlySpan<byte>(r + 4, 4));
                uint ifIndex = *(uint*)(r + 28);
                uint physLen = *(uint*)(r + 72);
                uint state = *(uint*)(r + 76);
                byte flags = *(r + 80);
                string mac = physLen is > 0 and <= 32 ? WfpFormat.Mac(new ReadOnlySpan<byte>(r + 40, (int)physLen)) : "";
                list.Add(new Neighbor(ifIndex, addr.ToString(), mac, NeighborState(state), (flags & 1) != 0));
            }
            return list;
        }
        finally { FreeMibTable(table); }
    }

    private static string NeighborState(uint s) => s switch
    {
        0 => "Unreachable", 1 => "Incomplete", 2 => "Probe", 3 => "Delay",
        4 => "Stale", 5 => "Reachable", 6 => "Permanent", _ => s.ToString(),
    };
}

internal static unsafe class Wlan
{
    private const string Dll = "wlanapi.dll";

    [DllImport(Dll, ExactSpelling = true)]
    public static extern uint WlanOpenHandle(uint clientVersion, void* reserved, uint* negotiatedVersion, nint* handle);
    [DllImport(Dll, ExactSpelling = true)]
    public static extern uint WlanCloseHandle(nint handle, void* reserved);
    [DllImport(Dll, ExactSpelling = true)]
    public static extern void WlanFreeMemory(void* memory);
    [DllImport(Dll, ExactSpelling = true)]
    public static extern uint WlanEnumInterfaces(nint handle, void* reserved, void** list);
    [DllImport(Dll, ExactSpelling = true)]
    public static extern uint WlanQueryInterface(nint handle, Guid* iface, uint opcode, void* reserved, uint* dataSize, void** data, uint* valueType);
    [DllImport(Dll, ExactSpelling = true)]
    public static extern uint WlanGetFilterList(nint handle, uint filterListType, void* reserved, void** networkList);
    [DllImport(Dll, ExactSpelling = true)]
    public static extern uint WlanGetProfileList(nint handle, Guid* iface, void* reserved, void** profileList);

    private const uint OpcodeCurrentConnection = 7;

    // WLAN_INTERFACE_INFO: GUID(16) WCHAR[256](512) state(4) = 532
    private const int InterfaceInfoSize = 532;
    // DOT11_NETWORK: DOT11_SSID(4+32) bssType(4) = 40
    private const int NetworkSize = 40;
    // WLAN_PROFILE_INFO: WCHAR[256](512) flags(4) = 516
    private const int ProfileInfoSize = 516;



    public static WlanSnapshot Read()
    {
        nint h; uint ver;
        uint rc = WlanOpenHandle(2, null, &ver, &h);
        if (rc != 0) return new WlanSnapshot([], [], [], rc == 1062 ? "WLAN AutoConfig service is not running" : $"WlanOpenHandle failed: {rc}");
        try
        {
            var ifaces = new List<WlanInterface>();
            var profiles = new List<WlanProfile>();
            void* list;
            if (WlanEnumInterfaces(h, null, &list) == 0)
            {
                try
                {
                    uint n = *(uint*)list;
                    byte* items = (byte*)list + 8;
                    for (uint i = 0; i < n; i++)
                    {
                        byte* it = items + i * InterfaceInfoSize;
                        Guid g = *(Guid*)it;
                        string desc = new string((char*)(it + 16)).TrimEnd('\0');
                        uint state = *(uint*)(it + 528);
                        ifaces.Add(Connection(h, g, desc, state));
                        profiles.AddRange(Profiles(h, g));
                    }
                }
                finally { WlanFreeMemory(list); }
            }

            var filters = new List<WlanFilter>();
            foreach (var (type, name) in new[] { (0u, "gp-permit"), (1u, "gp-deny"), (2u, "user-permit"), (3u, "user-deny") })
            {
                void* nl;
                if (WlanGetFilterList(h, type, null, &nl) != 0 || nl == null) continue;
                try
                {
                    uint n = *(uint*)nl;
                    byte* nets = (byte*)nl + 8;
                    for (uint i = 0; i < n; i++)
                    {
                        byte* net = nets + i * NetworkSize;
                        filters.Add(new WlanFilter(name, Ssid(net), BssType(*(uint*)(net + 36))));
                    }
                }
                finally { WlanFreeMemory(nl); }
            }
            return new WlanSnapshot(ifaces, filters, profiles, null);
        }
        finally { WlanCloseHandle(h, null); }
    }

    private static WlanInterface Connection(nint h, Guid g, string desc, uint state)
    {
        uint size, vt; void* data;
        if (WlanQueryInterface(h, &g, OpcodeCurrentConnection, null, &size, &data, &vt) != 0 || data == null)
            return new WlanInterface(g, desc, StateName(state), null, null, null, null);
        try
        {
            // WLAN_CONNECTION_ATTRIBUTES: state(4) mode(4) profile WCHAR[256] (512) then
            // WLAN_ASSOCIATION_ATTRIBUTES at 520: DOT11_SSID(36) bssType(4) bssid(6)+pad2 phyType(4) phyIndex(4) signal(4)
            byte* d = (byte*)data;
            string profile = new string((char*)(d + 8)).TrimEnd('\0');
            byte* assoc = d + 520;
            string ssid = Ssid(assoc);
            string bssid = WfpFormat.Mac(new ReadOnlySpan<byte>(assoc + 40, 6));
            uint signal = *(uint*)(assoc + 56);
            return new WlanInterface(g, desc, StateName(state), ssid, bssid, profile, signal);
        }
        finally { WlanFreeMemory(data); }
    }

    private static IEnumerable<WlanProfile> Profiles(nint h, Guid g)
    {
        void* pl;
        if (WlanGetProfileList(h, &g, null, &pl) != 0 || pl == null) return [];
        try
        {
            uint n = *(uint*)pl;
            byte* items = (byte*)pl + 8;
            var list = new List<WlanProfile>();
            for (uint i = 0; i < n; i++)
            {
                byte* it = items + i * ProfileInfoSize;
                list.Add(new WlanProfile(g, new string((char*)it).TrimEnd('\0'), *(uint*)(it + 512)));
            }
            return list;
        }
        finally { WlanFreeMemory(pl); }
    }

    internal static string Ssid(byte* dot11Ssid)
    {
        uint len = Math.Min(*(uint*)dot11Ssid, 32);
        return System.Text.Encoding.UTF8.GetString(new ReadOnlySpan<byte>(dot11Ssid + 4, (int)len));
    }

    private static string BssType(uint t) => t switch { 1 => "infrastructure", 2 => "adhoc", 3 => "any", _ => t.ToString() };

    private static string StateName(uint s) => s switch
    {
        0 => "not_ready", 1 => "connected", 2 => "ad_hoc_network_formed", 3 => "disconnecting",
        4 => "disconnected", 5 => "associating", 6 => "discovering", 7 => "authenticating", _ => s.ToString(),
    };
}

internal static unsafe class AuditPolicy
{
    public static readonly Guid FilteringPlatformPacketDrop = new("0cce9225-69ae-11d9-bed3-505054503030");
    public static readonly Guid FilteringPlatformConnection = new("0cce9226-69ae-11d9-bed3-505054503030");

    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern byte AuditQuerySystemPolicy(Guid* subCategoryGuids, uint policyCount, void** auditPolicy);
    [DllImport("advapi32.dll", ExactSpelling = true)]
    private static extern void AuditFree(void* buffer);

    /// <summary>Returns "success,failure" style text, or null with an error (needs elevation).</summary>
    public static (string? Setting, string? Error) Query(Guid subcategory)
    {
        void* p;
        if (AuditQuerySystemPolicy(&subcategory, 1, &p) == 0)
        {
            int err = Marshal.GetLastPInvokeError();
            return (null, err is 5 or 1314 ? "needs elevation" : $"error {err}");
        }
        try
        {
            // AUDIT_POLICY_INFORMATION: GUID(16) ULONG AuditingInformation(4) GUID category(16)
            uint info = *(uint*)((byte*)p + 16);
            var parts = new List<string>();
            if ((info & 1) != 0) parts.Add("success");
            if ((info & 2) != 0) parts.Add("failure");
            return (parts.Count == 0 ? "no auditing" : string.Join(",", parts), null);
        }
        finally { AuditFree(p); }
    }
}
