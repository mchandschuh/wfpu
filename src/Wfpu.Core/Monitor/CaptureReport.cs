using System.Buffers.Binary;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using Wfpu.Config;

namespace Wfpu.Monitor;

/// <summary>A local adapter address when the report was built: tells the host's own traffic from a guest's (WSL).</summary>
public sealed record ReportInterface(string Name, string Address, int PrefixLength, string Kind);

/// <summary>Traffic to one endpoint from one local address. Bytes are whole frames as sent, not the captured part.</summary>
public sealed record ReportSource(string Origin, string LocalAddress, IReadOnlyList<string> Programs, int Connections, long PacketsOut, long PacketsIn,
    long BytesOut, long BytesIn, DateTimeOffset First, DateTimeOffset Last, int Established, int Unanswered, int Resets);

/// <summary>One remote address and port (or, for <c>inbound</c>, one remote address reaching a local port).</summary>
public sealed record ReportEndpoint(string Address, int Port, string Protocol, string Direction, string Service, string Scope, string Category,
    IReadOnlyList<string> Names, IReadOnlyList<string> KnownAs, IReadOnlyList<string> Flags, long BytesOut, long BytesIn, long DroppedPackets,
    IReadOnlyList<ReportSource> Sources);

/// <summary>A DNS question seen in the packets, with the addresses answered.</summary>
public sealed record ReportDnsQuery(string Name, string Type, IReadOnlyList<string> Askers, IReadOnlyList<string> Servers, IReadOnlyList<string> Answers, int Queries, int Responses);

/// <summary>An outbound connection Windows blocked (Security log). It never reached an adapter, so no packet shows it.</summary>
public sealed record ReportBlocked(string Program, string Address, int Port, string Protocol, int Attempts, IReadOnlyList<string> Names, IReadOnlyList<string> KnownAs);

public sealed record ReportTotal(string Key, int Endpoints, int Connections, long BytesOut, long BytesIn);

/// <summary><c>Packets</c> and <c>Bytes</c> count each packet once; pktmon records it again at every adapter layer it passes (<c>RepeatedPackets</c>).</summary>
public sealed record ReportCapture(string File, DateTimeOffset? From, DateTimeOffset? To, long Packets, long Bytes, long RepeatedPackets, long TruncatedPackets, long UndecodedPackets);

public sealed record CaptureReport(string Tool, DateTimeOffset Generated, ReportCapture Capture, IReadOnlyList<string> Guide,
    IReadOnlyList<ReportInterface> Interfaces, IReadOnlyList<ReportTotal> ByCategory, IReadOnlyList<ReportTotal> ByOrigin,
    IReadOnlyList<ReportEndpoint> Endpoints, IReadOnlyList<ReportDnsQuery> Dns, IReadOnlyList<ReportBlocked> Blocked, IReadOnlyList<string> Warnings);

/// <summary>
/// Turns a capture into something a reviewer (a person or a model) can assess: every remote endpoint with who
/// talked to it, how much went each way, the names it goes by, whether the applied config lists it, and
/// flags for what deserves a look. Reads the pcapng pktmon wrote; programs come from the activity report,
/// because packets carry no process.
/// </summary>
public static class CaptureReports
{
    public static readonly IReadOnlyList<string> Guide =
    [
        "endpoints: one entry per remote address, port and protocol. direction 'inbound' means the remote side started it and port is the local port.",
        "category: unlisted = a public address the applied wfpu config names nowhere (no address set, no hosts pin); listed = it does; local-network = private, link-local, multicast or broadcast; name-resolution = DNS, mDNS, LLMNR, NetBIOS names; address-setup = DHCP, ICMP, IGMP and other non-TCP/UDP.",
        "sources[].origin: host = a Windows program on this machine; wsl = a Linux process in the WSL VM (seen before NAT); wsl-nat = the same WSL traffic after NAT, on the physical adapter (do not add it to wsl: it is a second copy); vm = another virtual network; other = not a local address.",
        "sources[].programs: Windows programs the Security log shows connecting to that address and port during the capture. Empty for wsl: Windows cannot see which Linux process it was. Empty for host means connection auditing was off or the log did not reach back.",
        "bytesOut and bytesIn count whole frames. established = TCP connections that were answered; unanswered = started and never answered; resets = connections that saw a RST.",
        "names: tls = server name in a TLS hello; http = Host header; dns = an answer seen in the capture; dns-log = Windows DNS Client log; hosts = a hosts-file pin in the applied config. No name does not mean no name was used: packets are cut short unless captured whole, and a pinned or cached name is never looked up.",
        "knownAs: address sets and hosts pins of the applied config that contain the address.",
        "flags: unlisted, no-name, upload-heavy (over 100 kB out and more than twice what came back), plain-http, unusual-port, unanswered, reset, from-wsl, program-unknown (host traffic no program was recorded for), dropped (pktmon saw packets to it dropped).",
        "blocked: outbound attempts Windows refused. They show what tried to get out and could not.",
        "capture: packets and bytes count each packet once. pktmon records a packet again at every adapter layer it crosses; those copies are in repeatedPackets and nowhere else.",
    ];

    /// <summary>The adapters of this machine, as the report needs them.</summary>
    public static IReadOnlyList<ReportInterface> LocalInterfaces()
    {
        var list = new List<ReportInterface>();
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
            string kind = nic.Name.Contains("WSL", StringComparison.OrdinalIgnoreCase) ? "wsl"
                : nic.Name.StartsWith("vEthernet", StringComparison.OrdinalIgnoreCase) || nic.Description.Contains("Hyper-V", StringComparison.OrdinalIgnoreCase) ? "vm" : "host";
            foreach (var a in nic.GetIPProperties().UnicastAddresses)
                if (a.Address.AddressFamily is AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)
                    list.Add(new ReportInterface(nic.Name, new IPAddress(a.Address.GetAddressBytes()).ToString(), a.PrefixLength, kind));
        }
        return list;
    }

    // ------------------------------------------------------------------ model

    private readonly record struct Addr(ulong Hi, ulong Lo, bool V6) : IComparable<Addr>
    {
        public static Addr V4(ReadOnlySpan<byte> b) => new(0, BinaryPrimitives.ReadUInt32BigEndian(b), false);
        public static Addr V6Of(ReadOnlySpan<byte> b) => new(BinaryPrimitives.ReadUInt64BigEndian(b), BinaryPrimitives.ReadUInt64BigEndian(b[8..]), true);

        public static Addr? Parse(string text)
        {
            if (!IPAddress.TryParse(text, out var ip)) return null;
            if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
            var b = ip.GetAddressBytes();
            return b.Length == 4 ? V4(b) : V6Of(b);
        }

        public int CompareTo(Addr o) => V6 != o.V6 ? V6.CompareTo(o.V6) : Hi != o.Hi ? Hi.CompareTo(o.Hi) : Lo.CompareTo(o.Lo);

        public override string ToString()
        {
            if (!V6) return Ipv4.Format((uint)Lo);
            Span<byte> b = stackalloc byte[16];
            BinaryPrimitives.WriteUInt64BigEndian(b, Hi);
            BinaryPrimitives.WriteUInt64BigEndian(b[8..], Lo);
            return new IPAddress(b).ToString();
        }

        public string Scope()
        {
            if (V6)
            {
                if (Hi == 0 && Lo <= 1) return Lo == 1 ? "loopback" : "unspecified";
                byte top = (byte)(Hi >> 56);
                if (top == 0xFF) return "multicast";
                if ((Hi >> 54) == 0x3FA) return "link-local";      // fe80::/10
                return (top & 0xFE) == 0xFC ? "private" : "public";    // fc00::/7
            }
            uint a = (uint)Lo;
            if (a == 0) return "unspecified";
            if (a == uint.MaxValue) return "broadcast";
            return (a >> 24) switch
            {
                127 => "loopback",
                10 => "private",
                >= 224 and < 240 => "multicast",
                _ when (a >> 20) == 0xAC1 => "private",             // 172.16.0.0/12
                _ when (a >> 16) == 0xC0A8 => "private",            // 192.168.0.0/16
                _ when (a >> 22) == 0x191 => "private",             // 100.64.0.0/10, carrier NAT
                _ when (a >> 16) == 0xA9FE => "link-local",         // 169.254.0.0/16
                _ => "public",
            };
        }

        public bool In(Addr net, int prefix)
        {
            if (V6 != net.V6) return false;
            if (!V6) return prefix <= 0 || (prefix >= 32 ? Lo == net.Lo : ((uint)Lo ^ (uint)net.Lo) >> (32 - prefix) == 0);
            if (prefix <= 0) return true;
            if (prefix <= 64) return (Hi ^ net.Hi) >> (64 - prefix) == 0;
            return Hi == net.Hi && (prefix >= 128 ? Lo == net.Lo : (Lo ^ net.Lo) >> (128 - prefix) == 0);
        }
    }

    private readonly record struct ConvKey(byte Protocol, Addr A, int APort, Addr B, int BPort);

    private sealed class Conv
    {
        public Addr Local, Remote;
        public int LocalPort, RemotePort;
        public byte Protocol;
        public bool Inbound, Syn, Answered, Reset;
        public long PacketsOut, PacketsIn, BytesOut, BytesIn;
        public DateTimeOffset First, Last;
        public string? Tls, Http;
        public bool NatCopy;
        /// <summary>Something NAT leaves alone in the first packet seen: its TCP sequence number, or a hash of its payload.</summary>
        public ulong Mark;
    }

    private sealed class Dns
    {
        public SortedSet<string> Askers = new(StringComparer.Ordinal), Servers = new(StringComparer.Ordinal), Answers = new(StringComparer.Ordinal);
        public int Queries, Responses;
    }

    private ref struct Packet
    {
        public Addr Source, Destination;
        public int SourcePort, DestinationPort;
        public byte Protocol, TcpFlags;
        public uint Sequence;
        public ReadOnlySpan<byte> Payload;
        /// <summary>The IP packet, from its header on.</summary>
        public ReadOnlySpan<byte> Ip;
    }

    // ------------------------------------------------------------------ build

    /// <param name="capture">The pcapng pktmon wrote.</param>
    /// <param name="drops">pktmon's drop-only pcapng, when there is one.</param>
    /// <param name="activity">Programs and names from the Windows logs, when they were read.</param>
    /// <param name="applied">The applied wfpu config: its address sets and hosts pins say which destinations are listed.</param>
    /// <param name="interfaces">The machine's adapters.</param>
    /// <param name="generated">When the report is built.</param>
    /// <param name="tool">Name and version, for the report's header.</param>
    public static CaptureReport Build(string capture, string? drops, ActivityReport? activity, WfpuConfig? applied,
        IReadOnlyList<ReportInterface> interfaces, DateTimeOffset generated, string tool)
    {
        var warnings = new List<string>();
        var nets = interfaces.Select(i => (Net: Addr.Parse(i.Address), i.PrefixLength, i.Kind)).Where(x => x.Net is not null)
            .Select(x => (Net: x.Net!.Value, x.PrefixLength, x.Kind)).ToList();
        var own = nets.Select(n => n.Net).ToHashSet();

        // host: one of this machine's addresses. wsl / vm: another address on a virtual adapter's subnet.
        string? Origin(Addr a)
        {
            if (own.Contains(a)) return "host";
            foreach (var n in nets)
                if (n.Kind != "host" && a.Scope() is "private" or "link-local" && a.In(n.Net, n.PrefixLength)) return n.Kind;
            return null;
        }

        var convs = new Dictionary<ConvKey, Conv>();
        var dns = new Dictionary<(string Name, string Type), Dns>();
        var answered = new Dictionary<Addr, SortedSet<string>>();
        long packets = 0, bytes = 0, truncated = 0, undecoded = 0, repeated = 0;
        DateTimeOffset? from = null, to = null;
        var seen = new Dictionary<ulong, long>();

        Read(capture, (at, frame, original) =>
        {
            from ??= at;
            to = at;
            if (!Decode(frame, out var p)) { undecoded++; packets++; bytes += original; return; }
            // pktmon logs a packet at every adapter layer it crosses: the same bytes again within moments.
            // A retransmission comes later and with another IP id; the copy after NAT has other addresses.
            ulong hash = 14695981039346656037UL ^ (ulong)original;
            foreach (byte x in p.Ip[..Math.Min(p.Ip.Length, 96)]) hash = (hash ^ x) * 1099511628211UL;
            bool again = seen.TryGetValue(hash, out long last) && at.UtcTicks - last < TimeSpan.TicksPerMillisecond * 20;
            seen[hash] = at.UtcTicks;
            if (seen.Count > 400_000) seen.Clear();
            if (again) { repeated++; return; }
            packets++;
            bytes += original;
            if (frame.Length < original) truncated++;

            bool swap = p.Source.CompareTo(p.Destination) > 0 || p.Source == p.Destination && p.SourcePort > p.DestinationPort;
            var key = swap ? new ConvKey(p.Protocol, p.Destination, p.DestinationPort, p.Source, p.SourcePort)
                : new ConvKey(p.Protocol, p.Source, p.SourcePort, p.Destination, p.DestinationPort);
            bool synOnly = p.Protocol == 6 && (p.TcpFlags & 0x12) == 0x02, synAck = p.Protocol == 6 && (p.TcpFlags & 0x12) == 0x12;
            if (!convs.TryGetValue(key, out var c))
            {
                bool sourceLocal = Origin(p.Source) is not null, destinationLocal = Origin(p.Destination) is not null;
                string toScope = p.Destination.Scope();
                bool sourceIsLocal =
                    toScope is "multicast" or "broadcast" ? sourceLocal || p.Source.Scope() == "unspecified"
                    : sourceLocal != destinationLocal ? sourceLocal
                    : synAck ? false
                    : synOnly || p.Source.Scope() != "public" || toScope == "public";
                // The sender of the first packet started it, unless that packet is an answer: a SYN-ACK, or,
                // for a connection that was already open, a packet from the side with the service port.
                bool started = synOnly || !synAck && !(p.SourcePort is > 0 and < 1024 && p.DestinationPort >= 1024);
                ulong mark = p.Sequence;
                if (p.Protocol != 6)
                {
                    mark = 14695981039346656037UL;
                    foreach (byte x in p.Payload[..Math.Min(p.Payload.Length, 64)]) mark = (mark ^ x) * 1099511628211UL;
                }
                c = convs[key] = new Conv
                {
                    Protocol = p.Protocol, First = at, Mark = mark,
                    Local = sourceIsLocal ? p.Source : p.Destination, LocalPort = sourceIsLocal ? p.SourcePort : p.DestinationPort,
                    Remote = sourceIsLocal ? p.Destination : p.Source, RemotePort = sourceIsLocal ? p.DestinationPort : p.SourcePort,
                    Inbound = sourceIsLocal != started,
                };
            }
            c.Last = at;
            bool outbound = p.Source == c.Local && p.SourcePort == c.LocalPort;
            if (outbound) { c.PacketsOut++; c.BytesOut += original; } else { c.PacketsIn++; c.BytesIn += original; }
            if (p.Protocol == 6)
            {
                if (synOnly) c.Syn = true;
                if (synAck) c.Answered = true;
                if ((p.TcpFlags & 0x04) != 0) c.Reset = true;
                if (outbound != c.Inbound && p.Payload.Length > 0)
                {
                    c.Tls ??= TlsServerName(p.Payload);
                    c.Http ??= HttpHost(p.Payload);
                }
            }
            else if (c.PacketsOut > 0 && c.PacketsIn > 0) c.Answered = true;

            if (p.Protocol == 17 && (p.SourcePort is 53 or 5353 or 5355 || p.DestinationPort is 53 or 5353 or 5355))
                DnsMessage(p.Payload, p.Source.ToString(), p.Destination.ToString(), dns, answered);
        }, warnings);

        var dropped = new Dictionary<(Addr, int, byte), long>();
        if (drops is not null && File.Exists(drops))
            Read(drops, (_, frame, _) =>
            {
                if (!Decode(frame, out var p)) return;
                bool sourceLocal = Origin(p.Source) is not null;
                var k = sourceLocal ? (p.Destination, p.DestinationPort, p.Protocol) : (p.Source, p.DestinationPort, p.Protocol);
                dropped[k] = dropped.GetValueOrDefault(k) + 1;
            }, warnings);

        if (packets == 0) warnings.Add("the capture holds no packets");
        if (truncated > 0)
            warnings.Add($"{truncated} of {packets} packets were cut short when captured: TLS and HTTP names past the cut are missing");
        if (activity is null) warnings.Add("no activity report: programs and blocked connections are missing");
        else warnings.AddRange(activity.Warnings.Select(w => $"activity: {w}"));
        if (applied is null) warnings.Add("the applied wfpu config could not be read: every public destination counts as unlisted");
        if (interfaces.Count == 0) warnings.Add("no adapter list: local and remote sides were guessed from the packets");

        // WSL traffic is seen twice: before NAT on its virtual adapter and after NAT on the physical one.
        var guest = convs.Values.Where(c => Origin(c.Local) is "wsl" or "vm").ToLookup(c => (c.Remote, c.RemotePort, c.Protocol));
        foreach (var c in convs.Values.Where(c => !c.Inbound && Origin(c.Local) == "host"))
            c.NatCopy = guest[(c.Remote, c.RemotePort, c.Protocol)].Any(g => g.Mark == c.Mark && Math.Abs((g.First - c.First).Ticks) < TimeSpan.TicksPerSecond);

        // What the applied config calls each address.
        var sets = (applied?.AddressSets ?? new Dictionary<string, IReadOnlyList<string>>())
            .SelectMany(kv => kv.Value.Select(v => (kv.Key, Spec: AddressSpec.TryParse(v, out _)))).Where(x => x.Spec is not null).ToList();
        var pins = (applied?.Hosts ?? new Dictionary<string, string>()).ToLookup(kv => kv.Value, kv => kv.Key);
        List<string> KnownAs(Addr a)
        {
            var known = new List<string>();
            if (a.V6) return known;
            known.AddRange(sets.Where(s => (uint)a.Lo >= s.Spec!.Start && (uint)a.Lo <= s.Spec.End).Select(s => $"addressSet:{s.Key}").Distinct());
            known.AddRange(pins[a.ToString()].Order(StringComparer.Ordinal).Select(n => $"hosts:{n}"));
            return known;
        }
        var logged = (activity?.Names ?? []).SelectMany(n => n.Addresses.Select(a => (a, n.Name))).ToLookup(x => x.a, x => x.Name);

        var endpoints = new List<ReportEndpoint>();
        foreach (var group in convs.Values.GroupBy(c => (c.Remote, Port: c.Inbound ? c.LocalPort : c.RemotePort, c.Protocol, c.Inbound)))
        {
            var (remote, port, protocol, inbound) = group.Key;
            string address = remote.ToString(), proto = ProtocolName(protocol), scope = remote.Scope();
            var known = KnownAs(remote);
            var names = new List<string>();
            void Name(string source, IEnumerable<string?> found) =>
                names.AddRange(found.Where(n => n is not null).Distinct().Order(StringComparer.Ordinal).Select(n => $"{source}:{n}").Where(n => !names.Contains(n)));
            Name("tls", group.Select(c => c.Tls));
            Name("http", group.Select(c => c.Http));
            Name("dns", answered.GetValueOrDefault(remote) ?? []);
            Name("dns-log", logged[address]);
            Name("hosts", pins[address]);

            var programs = (activity?.Connections ?? []).Where(a => a.Address == address && a.Port == port && a.Protocol == proto && a.Allowed > 0)
                .Select(a => a.Program).Distinct().Order(StringComparer.Ordinal).ToList();
            var sources = group.GroupBy(c => (Origin: c.NatCopy ? "wsl-nat" : Origin(c.Local) ?? "other", c.Local))
                .Select(s => new ReportSource(s.Key.Origin, s.Key.Local.ToString(), s.Key.Origin == "host" && !inbound ? programs : [], s.Count(),
                    s.Sum(c => c.PacketsOut), s.Sum(c => c.PacketsIn), s.Sum(c => c.BytesOut), s.Sum(c => c.BytesIn), s.Min(c => c.First), s.Max(c => c.Last),
                    s.Count(c => c.Answered), s.Count(c => !c.Answered && (c.Protocol != 6 || c.Syn)), s.Count(c => c.Reset)))
                .OrderBy(s => s.Origin, StringComparer.Ordinal).ThenByDescending(s => s.BytesOut).ToList();

            string service = Service(protocol, port);
            string category =
                protocol is not (6 or 17) || port is 67 or 68 or 546 or 547 ? "address-setup"
                : port is 53 or 853 or 5353 or 5355 or 137 ? "name-resolution"
                : scope != "public" ? "local-network"
                : known.Count > 0 ? "listed" : "unlisted";

            // The NAT copy repeats the WSL bytes: count each packet once.
            var counted = sources.Where(s => s.Origin != "wsl-nat" || !sources.Any(x => x.Origin is "wsl" or "vm")).ToList();
            long sent = counted.Sum(s => s.BytesOut), received = counted.Sum(s => s.BytesIn);
            long lost = dropped.GetValueOrDefault((remote, port, protocol));
            var flags = new List<string>();
            if (category == "unlisted") flags.Add("unlisted");
            if (scope == "public" && names.Count == 0) flags.Add("no-name");
            if (sent >= 100_000 && sent > 2 * received) flags.Add("upload-heavy");
            if (scope == "public" && protocol == 6 && port == 80) flags.Add("plain-http");
            if (scope == "public" && !inbound && category is "listed" or "unlisted" && service == "") flags.Add("unusual-port");
            if (scope == "public" && sources.Any(s => s.Unanswered > 0)) flags.Add("unanswered");
            if (sources.Any(s => s.Resets > 0)) flags.Add("reset");
            if (sources.Any(s => s.Origin is "wsl" or "wsl-nat")) flags.Add("from-wsl");
            if (scope == "public" && !inbound && sources.Any(s => s.Origin == "host" && s.Programs.Count == 0)) flags.Add("program-unknown");
            if (lost > 0) flags.Add("dropped");

            endpoints.Add(new ReportEndpoint(address, port, proto, inbound ? "inbound" : "outbound", service, scope, category, names, known, flags,
                sent, received, lost, sources));
        }

        string[] order = ["unlisted", "listed", "local-network", "name-resolution", "address-setup"];
        endpoints = [.. endpoints.OrderBy(e => Array.IndexOf(order, e.Category)).ThenByDescending(e => e.BytesOut + e.BytesIn).ThenBy(e => e.Address, StringComparer.Ordinal)];

        static ReportTotal Total(string key, IEnumerable<(ReportEndpoint E, ReportSource S)> rows)
        {
            var list = rows.ToList();
            return new ReportTotal(key, list.Select(r => r.E).Distinct().Count(), list.Sum(r => r.S.Connections), list.Sum(r => r.S.BytesOut), list.Sum(r => r.S.BytesIn));
        }
        var rows = endpoints.SelectMany(e => e.Sources.Select(s => (E: e, S: s))).ToList();

        return new CaptureReport(tool, generated,
            new ReportCapture(capture, from, to, packets, bytes, repeated, truncated, undecoded), Guide, interfaces,
            [.. order.Select(c => Total(c, rows.Where(r => r.E.Category == c && r.S.Origin != "wsl-nat"))).Where(t => t.Endpoints > 0)],
            [.. rows.GroupBy(r => r.S.Origin).OrderBy(g => g.Key, StringComparer.Ordinal).Select(g => Total(g.Key, g))],
            endpoints,
            [.. dns.OrderBy(d => d.Key.Name, StringComparer.Ordinal).ThenBy(d => d.Key.Type, StringComparer.Ordinal)
                .Select(d => new ReportDnsQuery(d.Key.Name, d.Key.Type, [.. d.Value.Askers], [.. d.Value.Servers], [.. d.Value.Answers], d.Value.Queries, d.Value.Responses))],
            [.. (activity?.Connections ?? []).Where(a => a.Blocked > 0).OrderByDescending(a => a.Blocked)
                .Select(a => new ReportBlocked(a.Program, a.Address, a.Port, a.Protocol, a.Blocked, a.Names, Addr.Parse(a.Address) is { } x ? KnownAs(x) : []))],
            warnings);
    }

    private static string ProtocolName(byte p) => p switch { 1 => "icmp", 2 => "igmp", 6 => "tcp", 17 => "udp", 58 => "icmpv6", _ => p.ToString(System.Globalization.CultureInfo.InvariantCulture) };

    /// <summary>The usual meaning of a port, or "" when it has none here.</summary>
    private static string Service(byte protocol, int port) => (protocol, port) switch
    {
        (1, _) => "icmp", (58, _) => "icmpv6", (2, _) => "igmp",
        (6, 443) => "https", (17, 443) => "quic", (6, 80) => "http", (_, 53) => "dns", (6, 853) => "dns-over-tls", (6, 22) => "ssh",
        (17, 67) or (17, 68) => "dhcp", (17, 546) or (17, 547) => "dhcpv6", (17, 123) => "ntp", (17, 5353) => "mdns", (17, 5355) => "llmnr",
        (17, 137) or (17, 138) => "netbios", (6, 139) or (6, 445) => "smb", (17, 1900) => "ssdp", (6, 3389) => "rdp", (6, 25) or (6, 465) or (6, 587) => "smtp",
        (6, 993) => "imaps", (6, 21) => "ftp", (6, 23) => "telnet", (6, 9418) => "git", (17, 3478) => "stun", (6, 8080) or (6, 8443) => "http-alt",
        _ => "",
    };

    // ------------------------------------------------------------------ pcapng

    private delegate void Frame(DateTimeOffset at, ReadOnlySpan<byte> frame, int originalLength);

    /// <summary>Calls <paramref name="frame"/> for every Ethernet packet of a little-endian pcapng file.</summary>
    private static void Read(string path, Frame frame, List<string> warnings)
    {
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 20, FileOptions.SequentialScan);
        var header = new byte[8];
        var body = new byte[1 << 16];
        var ticksPerUnit = new List<double>();    // per interface: 100 ns ticks in one timestamp unit
        var ethernet = new List<bool>();
        bool other = false;
        while (file.ReadAtLeast(header, 8, throwOnEndOfStream: false) == 8)
        {
            uint type = BinaryPrimitives.ReadUInt32LittleEndian(header);
            int length = (int)BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(4));
            if (length < 12 || length > 1 << 26) { warnings.Add($"{Path.GetFileName(path)}: not a pcapng block at {file.Position - 8}; the rest was not read"); return; }
            if (body.Length < length - 8) body = new byte[length - 8];
            var b = body.AsSpan(0, length - 8);
            if (file.ReadAtLeast(b, b.Length, throwOnEndOfStream: false) < b.Length) { warnings.Add($"{Path.GetFileName(path)}: ends inside a block"); return; }

            if (type == 0x0A0D0D0A)
            {
                if (BinaryPrimitives.ReadUInt32LittleEndian(b) != 0x1A2B3C4D) { warnings.Add($"{Path.GetFileName(path)}: big-endian pcapng is not supported"); return; }
                ticksPerUnit.Clear();
                ethernet.Clear();
            }
            else if (type == 1)
            {
                ethernet.Add(BinaryPrimitives.ReadUInt16LittleEndian(b) == 1);
                double unit = 10;    // microseconds
                for (int o = 8; o + 4 <= b.Length - 4;)
                {
                    int code = BinaryPrimitives.ReadUInt16LittleEndian(b[o..]), size = BinaryPrimitives.ReadUInt16LittleEndian(b[(o + 2)..]);
                    if (code == 0) break;
                    if (code == 9 && size >= 1 && o + 4 < b.Length)
                    {
                        byte r = b[o + 4];
                        unit = 1e7 * ((r & 0x80) != 0 ? Math.Pow(2, -(r & 0x7F)) : Math.Pow(10, -r));
                    }
                    o += 4 + size + (4 - size % 4) % 4;
                }
                ticksPerUnit.Add(unit);
            }
            else if (type == 6 && b.Length >= 24)
            {
                int id = (int)BinaryPrimitives.ReadUInt32LittleEndian(b);
                ulong stamp = (ulong)BinaryPrimitives.ReadUInt32LittleEndian(b[4..]) << 32 | BinaryPrimitives.ReadUInt32LittleEndian(b[8..]);
                int captured = (int)BinaryPrimitives.ReadUInt32LittleEndian(b[12..]), original = (int)BinaryPrimitives.ReadUInt32LittleEndian(b[16..]);
                if (captured < 0 || 20 + captured > b.Length - 4) continue;
                if (id >= ethernet.Count || !ethernet[id]) { other = true; continue; }
                long ticks = (long)(stamp * ticksPerUnit[id]);
                var at = ticks is > 0 and < 2_000_000_000_000_000_000 ? DateTimeOffset.UnixEpoch.AddTicks(ticks).ToLocalTime() : DateTimeOffset.UnixEpoch;
                frame(at, b.Slice(20, captured), Math.Max(original, captured));
            }
        }
        if (other) warnings.Add($"{Path.GetFileName(path)}: packets that are not Ethernet frames were skipped");
    }

    // ------------------------------------------------------------------ packets

    private static bool Decode(ReadOnlySpan<byte> f, out Packet p)
    {
        p = default;
        if (f.Length < 14) return false;
        int at = 12;
        int etherType = BinaryPrimitives.ReadUInt16BigEndian(f[at..]);
        while (etherType is 0x8100 or 0x88A8 && f.Length >= at + 6)
        {
            at += 4;
            etherType = BinaryPrimitives.ReadUInt16BigEndian(f[at..]);
        }
        if (etherType is not (0x0800 or 0x86DD))
        {
            // pktmon logs Wi-Fi packets as 802.11 data frames, in a file that calls everything Ethernet:
            // frame control, three or four addresses, optional QoS and HT fields, then LLC/SNAP and the EtherType.
            if ((f[0] & 0x0F) != 0x08) return false;
            int header = 24 + ((f[1] & 0x03) == 0x03 ? 6 : 0) + ((f[0] & 0x80) != 0 ? 2 : 0) + ((f[0] & 0x80) != 0 && (f[1] & 0x80) != 0 ? 4 : 0);
            if (f.Length < header + 8 || f[header] != 0xAA || f[header + 1] != 0xAA || f[header + 2] != 0x03) return false;
            at = header + 6;
            etherType = BinaryPrimitives.ReadUInt16BigEndian(f[at..]);
        }
        var ip = f[(at + 2)..];
        p.Ip = ip;
        ReadOnlySpan<byte> rest;
        if (etherType == 0x0800)
        {
            if (ip.Length < 20 || ip[0] >> 4 != 4) return false;
            int header = (ip[0] & 0x0F) * 4;
            if (header < 20 || ip.Length < header) return false;
            p.Protocol = ip[9];
            p.Source = Addr.V4(ip[12..]);
            p.Destination = Addr.V4(ip[16..]);
            bool laterFragment = (BinaryPrimitives.ReadUInt16BigEndian(ip[6..]) & 0x1FFF) != 0;
            rest = laterFragment ? default : ip[header..];
        }
        else if (etherType == 0x86DD)
        {
            if (ip.Length < 40) return false;
            p.Source = Addr.V6Of(ip[8..]);
            p.Destination = Addr.V6Of(ip[24..]);
            byte next = ip[6];
            rest = ip[40..];
            // Hop-by-hop, routing and destination options are skipped; anything else ends the walk.
            for (int i = 0; i < 4 && next is 0 or 43 or 60 && rest.Length >= 8; i++)
            {
                int size = (rest[1] + 1) * 8;
                next = rest[0];
                rest = rest.Length >= size ? rest[size..] : default;
            }
            p.Protocol = next;
        }
        else return false;

        if (p.Protocol == 6 && rest.Length >= 14)
        {
            p.SourcePort = BinaryPrimitives.ReadUInt16BigEndian(rest);
            p.DestinationPort = BinaryPrimitives.ReadUInt16BigEndian(rest[2..]);
            p.TcpFlags = rest[13];
            p.Sequence = BinaryPrimitives.ReadUInt32BigEndian(rest[4..]);
            int header = (rest[12] >> 4) * 4;
            p.Payload = header >= 20 && rest.Length > header ? rest[header..] : default;
        }
        else if (p.Protocol == 17 && rest.Length >= 8)
        {
            p.SourcePort = BinaryPrimitives.ReadUInt16BigEndian(rest);
            p.DestinationPort = BinaryPrimitives.ReadUInt16BigEndian(rest[2..]);
            p.Payload = rest[8..];
        }
        return true;
    }

    /// <summary>The server name of a TLS ClientHello that starts in this segment, as far as the captured bytes go.</summary>
    private static string? TlsServerName(ReadOnlySpan<byte> d)
    {
        if (d.Length < 44 || d[0] != 0x16 || d[1] != 3 || d[5] != 1) return null;
        int o = 43;                                         // record (5), handshake (4), version (2), random (32)
        if (o >= d.Length) return null;
        o += 1 + d[o];                                      // session id
        if (o + 2 > d.Length) return null;
        o += 2 + BinaryPrimitives.ReadUInt16BigEndian(d[o..]);    // cipher suites
        if (o + 1 > d.Length) return null;
        o += 1 + d[o];                                      // compression
        o += 2;                                             // extensions length
        while (o + 4 <= d.Length)
        {
            int type = BinaryPrimitives.ReadUInt16BigEndian(d[o..]), size = BinaryPrimitives.ReadUInt16BigEndian(d[(o + 2)..]);
            o += 4;
            if (type == 0)
            {
                if (o + 5 > d.Length) return null;
                int length = BinaryPrimitives.ReadUInt16BigEndian(d[(o + 3)..]);
                return d[o + 2] == 0 && o + 5 + length <= d.Length ? Clean(Encoding.ASCII.GetString(d.Slice(o + 5, length))) : null;
            }
            o += size;
        }
        return null;
    }

    private static string? HttpHost(ReadOnlySpan<byte> d)
    {
        if (d.Length < 16 || !(d.StartsWith("GET "u8) || d.StartsWith("POST "u8) || d.StartsWith("HEAD "u8) || d.StartsWith("PUT "u8)
                               || d.StartsWith("CONNECT "u8) || d.StartsWith("OPTIONS "u8) || d.StartsWith("DELETE "u8) || d.StartsWith("PATCH "u8))) return null;
        string text = Encoding.ASCII.GetString(d[..Math.Min(d.Length, 2048)]);
        int at = text.IndexOf("\nHost:", StringComparison.OrdinalIgnoreCase);
        if (at < 0) return null;
        int end = text.IndexOf('\r', at + 6);
        return end < 0 ? null : Clean(text[(at + 6)..end].Trim());
    }

    /// <summary>Names come from the network: keep only what a host name can hold.</summary>
    private static string? Clean(string name) =>
        name.Length is > 0 and <= 253 && name.All(ch => char.IsAsciiLetterOrDigit(ch) || ch is '.' or '-' or '_' or ':' or '*') ? name.ToLowerInvariant() : null;

    private static void DnsMessage(ReadOnlySpan<byte> d, string from, string to, Dictionary<(string, string), Dns> queries, Dictionary<Addr, SortedSet<string>> answered)
    {
        if (d.Length < 17) return;
        bool response = (d[2] & 0x80) != 0;
        int questions = BinaryPrimitives.ReadUInt16BigEndian(d[4..]), answers = BinaryPrimitives.ReadUInt16BigEndian(d[6..]);
        if (questions != 1) return;
        int o = 12;
        if (DnsName(d, ref o) is not { } name || o + 4 > d.Length) return;
        int qtype = BinaryPrimitives.ReadUInt16BigEndian(d[o..]);
        o += 4;
        string type = qtype switch { 1 => "A", 28 => "AAAA", 5 => "CNAME", 12 => "PTR", 15 => "MX", 16 => "TXT", 33 => "SRV", 65 => "HTTPS", 255 => "ANY", _ => $"type{qtype}" };
        if (!queries.TryGetValue((name, type), out var q)) queries[(name, type)] = q = new Dns();
        if (!response)
        {
            q.Queries++;
            q.Askers.Add(from);
            q.Servers.Add(to);
            return;
        }
        q.Responses++;
        for (int i = 0; i < answers && o < d.Length; i++)
        {
            if (DnsName(d, ref o) is null || o + 10 > d.Length) return;
            int rtype = BinaryPrimitives.ReadUInt16BigEndian(d[o..]), size = BinaryPrimitives.ReadUInt16BigEndian(d[(o + 8)..]);
            o += 10;
            if (o + size > d.Length) return;
            Addr? address = rtype == 1 && size == 4 ? Addr.V4(d[o..]) : rtype == 28 && size == 16 ? Addr.V6Of(d[o..]) : null;
            if (address is { } a)
            {
                q.Answers.Add(a.ToString());
                if (!answered.TryGetValue(a, out var names)) answered[a] = names = new SortedSet<string>(StringComparer.Ordinal);
                names.Add(name);
            }
            o += size;
        }
    }

    private static string? DnsName(ReadOnlySpan<byte> d, ref int o)
    {
        var sb = new StringBuilder();
        int at = o, jumps = 0;
        bool jumped = false;
        while (true)
        {
            if (at >= d.Length) return null;
            int n = d[at];
            if (n == 0)
            {
                if (!jumped) o = at + 1;
                break;
            }
            if ((n & 0xC0) == 0xC0)
            {
                if (at + 1 >= d.Length || ++jumps > 8) return null;
                if (!jumped) o = at + 2;
                jumped = true;
                at = (n & 0x3F) << 8 | d[at + 1];
                continue;
            }
            if (n > 63 || at + 1 + n > d.Length) return null;
            if (sb.Length > 0) sb.Append('.');
            sb.Append(Encoding.ASCII.GetString(d.Slice(at + 1, n)));
            at += 1 + n;
        }
        return Clean(sb.ToString());
    }
}
