using System.Buffers.Binary;
using System.Net;
using System.Text;
using Wfpu.Config;
using Wfpu.Monitor;

namespace Wfpu.Tests;

/// <summary>The traffic report, from pcapng files built here: nothing is captured.</summary>
public sealed class CaptureReportTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "wfpu-report-tests", Guid.NewGuid().ToString("N"));
    private readonly MemoryStream _file = new();
    private long _micros = 1_797_000_000_000_000;

    private const string Host = "192.168.1.10", Guest = "172.26.209.157", Listed = "160.79.104.10", Unlisted = "203.0.113.7";

    private static readonly ReportInterface[] Interfaces =
    [
        new("Wi-Fi", Host, 24, "host"),
        new("vEthernet (WSL (Hyper-V firewall))", "172.26.208.1", 20, "wsl"),
    ];

    private static readonly WfpuConfig Applied = ConfigParser.Parse("""
        { "schemaVersion": 1, "addressSets": { "anthropic-api": ["160.79.104.0/23"] },
          "hosts": [ { "address": "160.79.104.10", "names": ["api.anthropic.com"] } ] }
        """, false).Config!;

    public CaptureReportTests()
    {
        Directory.CreateDirectory(_dir);
        Block(0x0A0D0D0A, [0x4D, 0x3C, 0x2B, 0x1A, 1, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
        Block(1, [1, 0, 0, 0, 0, 0, 0, 0]);
    }

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    // ------------------------------------------------------------------ building packets

    private void Block(uint type, byte[] body)
    {
        var pad = new byte[(4 - body.Length % 4) % 4];
        var head = new byte[8];
        BinaryPrimitives.WriteUInt32LittleEndian(head, type);
        BinaryPrimitives.WriteUInt32LittleEndian(head.AsSpan(4), (uint)(12 + body.Length + pad.Length));
        _file.Write(head);
        _file.Write(body);
        _file.Write(pad);
        _file.Write(head.AsSpan(4, 4));
    }

    /// <summary>One captured frame. <paramref name="original"/> above the frame's length means it was cut short.</summary>
    private void Frame(byte[] frame, int? original = null, int afterMs = 100)
    {
        _micros += afterMs * 1000L;
        var body = new byte[20 + frame.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(body.AsSpan(4), (uint)(_micros >> 32));
        BinaryPrimitives.WriteUInt32LittleEndian(body.AsSpan(8), (uint)_micros);
        BinaryPrimitives.WriteUInt32LittleEndian(body.AsSpan(12), (uint)frame.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(body.AsSpan(16), (uint)(original ?? frame.Length));
        frame.CopyTo(body, 20);
        Block(6, body);
    }

    private static byte[] Ip(string from, string to, byte protocol, byte[] rest, ushort id)
    {
        var p = new byte[20 + rest.Length];
        p[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(2), (ushort)p.Length);
        BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(4), id);
        p[8] = 64;
        p[9] = protocol;
        IPAddress.Parse(from).GetAddressBytes().CopyTo(p, 12);
        IPAddress.Parse(to).GetAddressBytes().CopyTo(p, 16);
        rest.CopyTo(p, 20);
        return p;
    }

    private static byte[] Tcp(int from, int to, uint sequence, byte flags, byte[]? data = null)
    {
        var t = new byte[20 + (data?.Length ?? 0)];
        BinaryPrimitives.WriteUInt16BigEndian(t, (ushort)from);
        BinaryPrimitives.WriteUInt16BigEndian(t.AsSpan(2), (ushort)to);
        BinaryPrimitives.WriteUInt32BigEndian(t.AsSpan(4), sequence);
        t[12] = 0x50;
        t[13] = flags;
        data?.CopyTo(t, 20);
        return t;
    }

    private static byte[] Udp(int from, int to, byte[] data)
    {
        var u = new byte[8 + data.Length];
        BinaryPrimitives.WriteUInt16BigEndian(u, (ushort)from);
        BinaryPrimitives.WriteUInt16BigEndian(u.AsSpan(2), (ushort)to);
        data.CopyTo(u, 8);
        return u;
    }

    private static byte[] Ethernet(byte[] ip) => [.. new byte[12], 0x08, 0x00, .. ip];

    /// <summary>The way pktmon logs a Wi-Fi packet: an 802.11 data frame with LLC/SNAP.</summary>
    private static byte[] Wifi(byte[] ip) => [0x08, 0x01, .. new byte[22], 0xAA, 0xAA, 0x03, 0, 0, 0, 0x08, 0x00, .. ip];

    private static byte[] ClientHello(string name)
    {
        byte[] host = Encoding.ASCII.GetBytes(name);
        byte[] sni = [0, 0, 0, (byte)(host.Length + 5), 0, (byte)(host.Length + 3), 0, 0, (byte)host.Length, .. host];
        byte[] hello = [3, 3, .. new byte[32], 0, 0, 2, 0x13, 0x01, 1, 0, 0, (byte)sni.Length, .. sni];
        return [0x16, 3, 1, 0, (byte)(hello.Length + 4), 1, 0, 0, (byte)hello.Length, .. hello];
    }

    private static byte[] DnsAnswer(string name, string address)
    {
        var q = new List<byte>();
        foreach (string label in name.Split('.')) { q.Add((byte)label.Length); q.AddRange(Encoding.ASCII.GetBytes(label)); }
        q.Add(0);
        return [0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, .. q, 0, 1, 0, 1, 0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, .. IPAddress.Parse(address).GetAddressBytes()];
    }

    private const byte Syn = 0x02, SynAck = 0x12, Ack = 0x10, Reset = 0x04;

    private CaptureReport Build(ActivityReport? activity = null, WfpuConfig? applied = null, bool noInterfaces = false)
    {
        string path = Path.Combine(_dir, "c.pcapng");
        File.WriteAllBytes(path, _file.ToArray());
        return CaptureReports.Build(path, null, activity, applied ?? Applied, noInterfaces ? [] : Interfaces, DateTimeOffset.UnixEpoch, "wfpu test");
    }

    // ------------------------------------------------------------------ tests

    [Fact]
    public void WslTrafficIsCountedOnceAndToldFromItsCopyAfterNat()
    {
        byte[] syn = Ip(Guest, Unlisted, 6, Tcp(40000, 443, 7000, Syn), 1);
        Frame(Ethernet(syn));
        Frame(Ethernet(syn), afterMs: 0);                                           // the same packet at another adapter layer
        Frame(Wifi(Ip(Host, Unlisted, 6, Tcp(61000, 443, 7000, Syn), 1)), afterMs: 1);   // after NAT: other address and port, same sequence
        Frame(Ethernet(Ip(Unlisted, Guest, 6, Tcp(443, 40000, 9000, SynAck), 2)));
        Frame(Wifi(Ip(Unlisted, Host, 6, Tcp(443, 61000, 9000, SynAck), 2)), afterMs: 0);
        byte[] hello = Ip(Guest, Unlisted, 6, Tcp(40000, 443, 7001, Ack, ClientHello("evil.example")), 3);
        Frame(Ethernet(hello), original: 200_000);

        var r = Build();
        Assert.Equal(1, r.Capture.RepeatedPackets);
        Assert.Equal(5, r.Capture.Packets);
        Assert.Equal(1, r.Capture.TruncatedPackets);
        var e = Assert.Single(r.Endpoints);
        Assert.Equal((Unlisted, 443, "tcp", "outbound", "https", "public", "unlisted"), (e.Address, e.Port, e.Protocol, e.Direction, e.Service, e.Scope, e.Category));
        Assert.Equal(["tls:evil.example"], e.Names);
        Assert.Equal(["unlisted", "upload-heavy", "from-wsl"], e.Flags);
        Assert.Equal(["wsl", "wsl-nat"], e.Sources.Select(s => s.Origin));
        var wsl = e.Sources[0];
        Assert.Equal((Guest, 1, 2L, 1L, 1, 0), (wsl.LocalAddress, wsl.Connections, wsl.PacketsOut, wsl.PacketsIn, wsl.Established, wsl.Unanswered));
        Assert.Empty(wsl.Programs);
        Assert.Equal(e.BytesOut, wsl.BytesOut);                                     // the copy after NAT is not added
        Assert.Equal(["wsl", "wsl-nat"], r.ByOrigin.Select(t => t.Key));
        Assert.Equal("unlisted", Assert.Single(r.ByCategory).Key);
        Assert.Contains(r.Warnings, w => w.Contains("cut short"));
    }

    [Fact]
    public void HostTrafficGetsItsProgramItsNamesAndWhatTheConfigCallsIt()
    {
        Frame(Wifi(Ip(Host, Listed, 6, Tcp(50000, 443, 1, Syn), 1)));
        Frame(Wifi(Ip(Listed, Host, 6, Tcp(443, 50000, 5, SynAck), 2)));
        Frame(Wifi(Ip(Host, Unlisted, 6, Tcp(50001, 4444, 1, Syn), 3)));           // never answered
        Frame(Wifi(Ip(Host, Unlisted, 6, Tcp(50002, 80, 1, Ack, Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: Plain.Example\r\n\r\n")), 4)));
        Frame(Wifi(Ip(Unlisted, Host, 6, Tcp(80, 50002, 1, Reset), 5)));
        var activity = new ActivityReport(default, default,
            [new ActivityName("api-alias.example", ["claude.exe"], 1, 0, [Listed])],
            [new ActivityConnection("claude.exe", Listed, 443, "tcp", 1, 0, []), new ActivityConnection("bad.exe", "198.51.100.9", 443, "tcp", 0, 4, ["blocked.example"])],
            []);

        var r = Build(activity);
        Assert.Equal(["unlisted", "unlisted", "listed"], r.Endpoints.Select(e => e.Category));
        var listed = r.Endpoints.Single(e => e.Address == Listed);
        Assert.Equal(["addressSet:anthropic-api", "hosts:api.anthropic.com"], listed.KnownAs);
        Assert.Equal(["dns-log:api-alias.example", "hosts:api.anthropic.com"], listed.Names);
        Assert.Equal(["claude.exe"], Assert.Single(listed.Sources).Programs);
        Assert.Empty(listed.Flags);

        var odd = r.Endpoints.Single(e => e.Port == 4444);
        Assert.Equal(["unlisted", "no-name", "unusual-port", "unanswered", "program-unknown"], odd.Flags);
        var http = r.Endpoints.Single(e => e.Port == 80);
        Assert.Equal(["http:plain.example"], http.Names);
        Assert.Contains("plain-http", http.Flags);
        Assert.Contains("reset", http.Flags);

        var blocked = Assert.Single(r.Blocked);
        Assert.Equal(("bad.exe", "198.51.100.9", 4), (blocked.Program, blocked.Address, blocked.Attempts));
        Assert.Equal(["blocked.example"], blocked.Names);
    }

    [Fact]
    public void DnsAnswersNameTheAddressesAndAnOpenConnectionKeepsItsDirection()
    {
        Frame(Wifi(Ip("192.168.1.1", Host, 17, Udp(53, 51000, DnsAnswer("files.example", Unlisted)), 1)));
        Frame(Wifi(Ip(Unlisted, Host, 6, Tcp(443, 52000, 77, Ack, new byte[10]), 2)));    // open before the capture: first packet is the server's

        var r = Build();
        var query = Assert.Single(r.Dns);
        Assert.Equal(("files.example", "A", 0, 1), (query.Name, query.Type, query.Queries, query.Responses));
        Assert.Equal([Unlisted], query.Answers);
        var web = r.Endpoints.Single(e => e.Address == Unlisted);
        Assert.Equal(("outbound", 443), (web.Direction, web.Port));
        Assert.Equal(["dns:files.example"], web.Names);
        var resolver = r.Endpoints.Single(e => e.Address == "192.168.1.1");
        Assert.Equal(("name-resolution", "dns", "outbound"), (resolver.Category, resolver.Service, resolver.Direction));
    }

    [Fact]
    public void MissingInputsAreSaidNotGuessedAround()
    {
        Frame(Ethernet([1, 2, 3]));                                                 // not a packet
        Frame(Ethernet(Ip("10.0.0.5", Unlisted, 6, Tcp(40000, 443, 1, Syn), 1)));
        var r = CaptureReports.Build(Write(), Path.Combine(_dir, "none.pcapng"), null, null, [], DateTimeOffset.UnixEpoch, "wfpu test");
        Assert.Equal(1, r.Capture.UndecodedPackets);
        Assert.Equal("other", Assert.Single(Assert.Single(r.Endpoints).Sources).Origin);
        Assert.Contains(r.Warnings, w => w.Contains("no activity report"));
        Assert.Contains(r.Warnings, w => w.Contains("applied wfpu config"));
        Assert.Contains(r.Warnings, w => w.Contains("no adapter list"));
        Assert.NotEmpty(r.Guide);

        File.WriteAllText(Path.Combine(_dir, "junk.pcapng"), "this is not a capture at all");
        var junk = CaptureReports.Build(Path.Combine(_dir, "junk.pcapng"), null, null, Applied, Interfaces, DateTimeOffset.UnixEpoch, "wfpu test");
        Assert.Empty(junk.Endpoints);
        Assert.NotEmpty(junk.Warnings);
    }

    private string Write()
    {
        string path = Path.Combine(_dir, "c.pcapng");
        File.WriteAllBytes(path, _file.ToArray());
        return path;
    }

    [Theory]
    [InlineData(null, @"C:\caps\capture-1.report.json")]
    [InlineData(@"D:\reports", @"D:\reports\capture-1.report.json")]
    [InlineData(@"D:\reports\today.json", @"D:\reports\today.json")]
    public void ReportGoesBesideTheCaptureOrWhereItIsSent(string? wanted, string expected) =>
        Assert.Equal(expected, MonitorService.ReportPath(@"C:\caps\capture-1.pcapng", wanted));

    [Fact]
    public void ReportOutputInTheConfigNeedsMonitor()
    {
        static ParsedConfig P(string apply) => ConfigParser.Parse($$"""{ "schemaVersion": 1, "apply": {{apply}} }""", false);
        Assert.Equal(@"C:\reports", P("""{ "requireConfirmTimeout": true, "monitor": true, "reportOutput": "C:\\reports" }""").Config!.Apply!.ReportOutput);
        Assert.False(P("""{ "reportOutput": "C:\\reports" }""").Ok);
    }
}
