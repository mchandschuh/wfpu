using System.Runtime.InteropServices;
using System.Text;
using Wfpu.Native;
using Wfpu.Readers;

namespace Wfpu.Tests;

public class FormatTests
{
    [Theory]
    [InlineData(2689558538u, "160.79.104.10")]
    [InlineData(3232235777u, "192.168.1.1")]
    [InlineData(4294967295u, "255.255.255.255")]
    [InlineData(0u, "0.0.0.0")]
    public void Ipv4IsHostOrder(uint v, string expected) => Assert.Equal(expected, WfpFormat.Ipv4HostOrder(v));

    [Fact]
    public void Ipv4Mask()
    {
        Assert.Equal("10.0.0.0/8", WfpFormat.Ipv4WithMask(0x0A000000, 0xFF000000));
        Assert.Equal("192.168.1.1", WfpFormat.Ipv4WithMask(3232235777u, 0xFFFFFFFF));
    }

    [Theory]
    [InlineData((ushort)0x0800, "0x0800 (IPv4)")]
    [InlineData((ushort)0x0806, "0x0806 (ARP)")]
    [InlineData((ushort)0x888E, "0x888E (EAPOL)")]
    [InlineData((ushort)0x86DD, "0x86DD (IPv6)")]
    [InlineData((ushort)0x1234, "0x1234")]
    public void EtherTypes(ushort t, string expected) => Assert.Equal(expected, WfpFormat.EtherType(t));

    [Theory]
    [InlineData("INBOUND_MAC_FRAME_NATIVE", "L2")]
    [InlineData("OUTBOUND_MAC_FRAME_ETHERNET", "L2")]
    [InlineData("INBOUND_IPPACKET_V4", "IP")]
    [InlineData("INBOUND_IPPACKET_V4_DISCARD", "OTHER")]
    [InlineData("OUTBOUND_TRANSPORT_V4", "TP")]
    [InlineData("IPFORWARD_V4", "FWD")]
    [InlineData("ALE_AUTH_CONNECT_V4", "ALE")]
    [InlineData("STREAM_V4", "OTHER")]
    public void LayerKinds(string layer, string kind) => Assert.Equal(kind, WfpFormat.LayerKind(layer));

    [Fact]
    public void Persistence()
    {
        Assert.Equal("persistent", WfpFormat.Persistence(1));
        Assert.Equal("boottime", WfpFormat.Persistence(2));
        Assert.Equal("volatile", WfpFormat.Persistence(0));
        Assert.Equal(["Persistent", "ClearActionRight"], WfpFormat.FilterFlags(0x9));
    }

    [Fact]
    public void Mac() => Assert.Equal("02-11-22-33-44-55", WfpFormat.Mac([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]));

    [Fact]
    public void FirewallAddresses()
    {
        Assert.Equal("192.168.1.1,192.168.43.1", FirewallReader.Addresses("192.168.1.1-192.168.1.1,192.168.43.1-192.168.43.1"));
        Assert.Equal("10.0.0.1-10.0.0.9", FirewallReader.Addresses("10.0.0.1-10.0.0.9"));
        Assert.Equal("1.2.3.4", FirewallReader.Addresses("1.2.3.4/255.255.255.255"));
        Assert.Equal("*", FirewallReader.Addresses(null));
        Assert.Equal("All", FirewallReader.ProfileNames(0x7FFFFFFF));
        Assert.Equal("Private,Public", FirewallReader.ProfileNames(6));
    }
}

/// <summary>Builds synthetic FWPM_FILTER0 structures in native memory and decodes them.</summary>
public unsafe class DecodeTests : IDisposable
{
    private readonly List<nint> _allocs = [];

    private T* Alloc<T>(T value) where T : unmanaged
    {
        var p = (T*)NativeMemory.AllocZeroed((nuint)sizeof(T));
        *p = value;
        _allocs.Add((nint)p);
        return p;
    }

    private char* Str(string s)
    {
        var bytes = Encoding.Unicode.GetBytes(s + "\0");
        var p = (byte*)NativeMemory.Alloc((nuint)bytes.Length);
        bytes.CopyTo(new Span<byte>(p, bytes.Length));
        _allocs.Add((nint)p);
        return (char*)p;
    }

    public void Dispose()
    {
        foreach (var p in _allocs) NativeMemory.Free((void*)p);
    }

    private static readonly Guid IfIndex = new("667fd755-d695-434a-8af5-d3835a1259bc");
    private static readonly Guid RemoteAddr = new("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
    private static readonly Guid Proto = new("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");
    private static readonly Guid RemotePort = new("c35a604d-d22b-4e1a-91b4-68f674ee674b");
    private static readonly Guid EtherType = new("fd08948d-a219-4d52-bb98-1a5540ee7b4e");
    private static readonly Guid OutTransportV4 = new("09e61aea-d214-46e2-9b21-b26b0b2f28c8");

    private WfpFilter Decode(FWPM_FILTER_CONDITION0[] conds, uint flags = 0, Guid? provider = null, uint action = FwpActionType.Permit)
    {
        var arr = (FWPM_FILTER_CONDITION0*)NativeMemory.AllocZeroed((nuint)(sizeof(FWPM_FILTER_CONDITION0) * Math.Max(1, conds.Length)));
        _allocs.Add((nint)arr);
        for (int i = 0; i < conds.Length; i++) arr[i] = conds[i];
        ulong* w = Alloc(65534UL);
        var f = new FWPM_FILTER0
        {
            filterKey = Guid.NewGuid(),
            displayData = new FWPM_DISPLAY_DATA0 { name = Str("Hand Claude HTTPS Out") },
            flags = flags,
            providerKey = provider is { } pk ? Alloc(pk) : null,
            layerKey = OutTransportV4,
            subLayerKey = Guid.NewGuid(),
            weight = new FWP_VALUE0 { type = FwpDataType.UInt8, value = 15 },
            numFilterConditions = (uint)conds.Length,
            filterCondition = arr,
            action = new FWPM_ACTION0 { type = action },
            filterId = 70418,
            effectiveWeight = new FWP_VALUE0 { type = FwpDataType.UInt64, value = (ulong)w },
        };
        return WfpReader.Decode(Alloc(f), new Dictionary<Guid, WfpProvider>(), new Dictionary<Guid, WfpSublayer>());
    }

    private static FWPM_FILTER_CONDITION0 C(Guid field, FwpDataType t, ulong v, FwpMatchType m = FwpMatchType.Equal) =>
        new() { fieldKey = field, matchType = m, conditionValue = new FWP_VALUE0 { type = t, value = v } };

    [Fact]
    public void LockdownStyleTransportFilter()
    {
        var f = Decode(
        [
            C(IfIndex, FwpDataType.UInt32, 5),
            C(RemoteAddr, FwpDataType.UInt32, 2689558538u),
            C(Proto, FwpDataType.UInt8, 6),
            C(RemotePort, FwpDataType.UInt16, 443),
        ]);
        Assert.Equal(70418UL, f.Id);
        Assert.Equal("OUTBOUND_TRANSPORT_V4", f.Layer);
        Assert.Equal("TP", f.LayerKind);
        Assert.Equal("PERMIT", f.Action);
        Assert.Equal("15", f.Weight);
        Assert.Equal(65534UL, f.EffectiveWeight);
        Assert.Equal("volatile", f.Persistence);
        Assert.Null(f.ProviderKey);
        Assert.False(f.Managed);
        Assert.Equal(5u, f.InterfaceIndex);
        Assert.Equal("Hand Claude HTTPS Out", f.Name);
        Assert.Equal(
            ["INTERFACE_INDEX == 5", "IP_REMOTE_ADDRESS == 160.79.104.10", "IP_PROTOCOL == 6 (tcp)", "IP_REMOTE_PORT == 443"],
            f.Conditions.Select(c => $"{c.Field} {c.Match} {c.Value}"));
    }

    [Fact]
    public void PointerBackedValues()
    {
        var mask = Alloc(new FWP_V4_ADDR_AND_MASK { addr = 0xC0A80100, mask = 0xFFFFFF00 });
        var range = Alloc(new FWP_RANGE0
        {
            valueLow = new FWP_VALUE0 { type = FwpDataType.UInt16, value = 8000 },
            valueHigh = new FWP_VALUE0 { type = FwpDataType.UInt16, value = 8100 },
        });
        byte* mac = (byte*)NativeMemory.Alloc(6);
        _allocs.Add((nint)mac);
        new byte[] { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 }.CopyTo(new Span<byte>(mac, 6));
        var macField = new Guid("408f2ed4-3a70-4b4d-92a6-415ac20e2f12"); // FWPM_CONDITION_MAC_REMOTE_ADDRESS (from WfpNames.g.cs)
        var f = Decode(
        [
            C(RemoteAddr, FwpDataType.V4AddrMask, (ulong)mask),
            C(RemotePort, FwpDataType.Range, (ulong)range, FwpMatchType.Range),
            C(EtherType, FwpDataType.UInt16, 0x0806),
            C(macField, FwpDataType.ByteArray6, (ulong)mac),
        ], flags: 1, provider: Ownership.ProviderKey, action: FwpActionType.Block);

        Assert.Equal("persistent", f.Persistence);
        Assert.True(f.Managed);
        Assert.Equal("BLOCK", f.Action);
        Assert.Null(f.InterfaceIndex);
        Assert.Equal(
            ["IP_REMOTE_ADDRESS == 192.168.1.0/24", "IP_REMOTE_PORT in 8000-8100", "ETHER_TYPE == 0x0806 (ARP)", "MAC_REMOTE_ADDRESS == 02-11-22-33-44-55"],
            f.Conditions.Select(c => $"{c.Field} {c.Match} {c.Value}"));
    }

    [Fact]
    public void AppIdBlobIsUtf16Path()
    {
        var appId = new Guid("d78e1e87-8644-4ea5-9437-d809ecefc971"); // FWPM_CONDITION_ALE_APP_ID
        string path = @"\device\harddiskvolume3\program files\claude\claude.exe";
        var bytes = Encoding.Unicode.GetBytes(path + "\0");
        byte* data = (byte*)NativeMemory.Alloc((nuint)bytes.Length);
        _allocs.Add((nint)data);
        bytes.CopyTo(new Span<byte>(data, bytes.Length));
        var blob = Alloc(new FWP_BYTE_BLOB { size = (uint)bytes.Length, data = data });
        var f = Decode([C(appId, FwpDataType.ByteBlob, (ulong)blob)]);
        Assert.Equal(path, f.Conditions[0].Value);
        Assert.Equal("ALE_APP_ID", f.Conditions[0].Field);
    }
}
