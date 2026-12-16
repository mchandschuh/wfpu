using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Wfpu.Native;
using Wfpu.Readers;

namespace Wfpu.BootProbe;

/// <summary>
/// Write-capable WFP imports, used ONLY through <see cref="AbortOnlyTransaction"/>. There is
/// deliberately no FwpmTransactionCommit0 and no Delete function here (NativeSafetyTests).
/// </summary>
internal static unsafe class Txn
{
    private const string Dll = "fwpuclnt.dll";

    [DllImport(Dll, ExactSpelling = true)] public static extern uint FwpmTransactionBegin0(nint engine, uint flags);
    [DllImport(Dll, ExactSpelling = true)] public static extern uint FwpmTransactionAbort0(nint engine);
    [DllImport(Dll, ExactSpelling = true)] public static extern uint FwpmProviderAdd0(nint engine, FWPM_PROVIDER0* provider, void* sd);
    [DllImport(Dll, ExactSpelling = true)] public static extern uint FwpmSubLayerAdd0(nint engine, FWPM_SUBLAYER0* subLayer, void* sd);
    [DllImport(Dll, ExactSpelling = true)] public static extern uint FwpmFilterAdd0(nint engine, FWPM_FILTER0* filter, void* sd, ulong* id);
    [DllImport(Dll, ExactSpelling = true)] public static extern uint FwpmProviderGetByKey0(nint engine, Guid* key, FWPM_PROVIDER0** provider);
    [DllImport(Dll, ExactSpelling = true)] public static extern uint FwpmSubLayerGetByKey0(nint engine, Guid* key, FWPM_SUBLAYER0** subLayer);
    [DllImport(Dll, ExactSpelling = true)] public static extern uint FwpmFilterGetByKey0(nint engine, Guid* key, FWPM_FILTER0** filter);
}

/// <summary>
/// An explicit transaction that can only be aborted. Constructing it begins the transaction (and
/// throws if Begin fails, so no Add ever runs outside a transaction, F#23); Dispose aborts it.
/// </summary>
internal sealed unsafe class AbortOnlyTransaction : IDisposable
{
    private readonly nint _engine;
    private bool _open;
    public uint AbortResult { get; private set; }

    public AbortOnlyTransaction(nint engine)
    {
        _engine = engine;
        uint rc = Txn.FwpmTransactionBegin0(engine, 0);
        if (rc != 0) throw new WfpException("FwpmTransactionBegin0", rc);
        _open = true;
    }

    private void EnsureOpen()
    {
        if (!_open) throw new InvalidOperationException("transaction is not open; refusing to add (it would commit implicitly)");
    }

    public uint Add(FWPM_PROVIDER0* p) { EnsureOpen(); return Txn.FwpmProviderAdd0(_engine, p, null); }
    public uint Add(FWPM_SUBLAYER0* s) { EnsureOpen(); return Txn.FwpmSubLayerAdd0(_engine, s, null); }
    public uint Add(FWPM_FILTER0* f) { EnsureOpen(); ulong id; return Txn.FwpmFilterAdd0(_engine, f, null, &id); }

    public void Dispose()
    {
        if (!_open) return;
        _open = false;
        AbortResult = Txn.FwpmTransactionAbort0(_engine);
    }
}

/// <summary>Unmanaged memory for one probe run; freed on dispose.</summary>
internal sealed unsafe class Arena : IDisposable
{
    private readonly List<nint> _blocks = [];

    public T* Alloc<T>(int count = 1) where T : unmanaged
    {
        nint p = (nint)NativeMemory.AllocZeroed((nuint)(sizeof(T) * count));
        _blocks.Add(p);
        return (T*)p;
    }

    public char* Str(string s)
    {
        var p = Alloc<char>(s.Length + 1);
        s.AsSpan().CopyTo(new Span<char>(p, s.Length));
        return p;
    }

    public void Dispose()
    {
        foreach (var p in _blocks) NativeMemory.Free((void*)p);
        _blocks.Clear();
    }
}

internal sealed record ProbeResult(string Id, string Question, string Result, uint Code, string CodeName, string? Note);

internal static unsafe class Program
{
    private const uint ProviderFlagPersistent = 0x1;   // FWPM_PROVIDER_FLAG_PERSISTENT
    private const uint SublayerFlagPersistent = 0x1;   // FWPM_SUBLAYER_FLAG_PERSISTENT
    private const uint IsLoopback = 0x1;               // FWP_CONDITION_FLAG_IS_LOOPBACK
    private const uint TestNet1 = 0xC0000201;          // 192.0.2.1 (RFC 5737 TEST-NET-1), host order
    private const ushort LocalExperimentalEtherType = 0x88B5; // IEEE 802 local experimental EtherType

    private static readonly Dictionary<string, Guid> Layer = WfpNames.Layers.ToDictionary(kv => kv.Value["FWPM_LAYER_".Length..], kv => kv.Key);
    private static readonly Dictionary<string, Guid> Field = WfpNames.Conditions.ToDictionary(kv => kv.Value["FWPM_CONDITION_".Length..], kv => kv.Key);
    private static readonly Guid Universal = WfpNames.Sublayers.Single(kv => kv.Value == "FWPM_SUBLAYER_UNIVERSAL").Key;

    private static readonly List<(string Kind, Guid Key)> KeysUsed = [];

    private static int Main(string[] args)
    {
        string? ifName = null, outFile = null;
        for (int i = 0; i < args.Length; i++)
        {
            if (args[i] == "--interface" && i + 1 < args.Length) ifName = args[++i];
            else if (args[i] == "--out" && i + 1 < args.Length) outFile = args[++i];
            else { Console.Error.WriteLine("usage: wfpu-bootprobe [--interface <alias|guid>] [--out <file.json>]"); return 2; }
        }

        if (!new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator))
        {
            Console.Error.WriteLine("needs elevation (run from an elevated prompt)");
            return 6;
        }

        var adapters = InterfaceReader.Read();
        var adapter = ifName is null
            ? adapters.FirstOrDefault(a => a.Physical && a.Status == "Up" && a.Luid is not null)
            : adapters.FirstOrDefault(a => a.Alias.Equals(ifName, StringComparison.OrdinalIgnoreCase)
                                           || (Guid.TryParse(a.Guid, out var g) && Guid.TryParse(ifName, out var g2) && g == g2));
        if (adapter?.Luid is null)
        {
            Console.Error.WriteLine($"no adapter with a LUID found{(ifName is null ? " (no physical adapter is up)" : $" for '{ifName}'")}");
            return 2;
        }
        ulong luid = adapter.Luid.Value;
        Console.WriteLine($"adapter for LUID probes: {adapter.Alias} (LUID 0x{luid:X16})");
        Console.WriteLine("every probe runs inside a transaction that is ABORTED; nothing is committed.");
        Console.WriteLine();

        nint engine;
        var session = new FWPM_SESSION0 { txnWaitTimeoutInMSec = 5000 }; // non-dynamic; don't wait long for BFE's write lock
        uint rc = Fwpm.FwpmEngineOpen0(null, Fwpm.RPC_C_AUTHN_WINNT, null, &session, &engine);
        if (rc != 0) { Console.Error.WriteLine(new WfpException("FwpmEngineOpen0", rc).Message); return 8; }

        var results = new List<ProbeResult>();
        try
        {
            results.AddRange(RunProbes(engine, luid));
            results.Add(LeakCheck(engine));
        }
        finally
        {
            Fwpm.FwpmEngineClose0(engine); // also aborts any transaction still open
        }

        foreach (var r in results)
            Console.WriteLine($"{r.Result,-9} {r.Id,-34} {(r.Code == 0 ? "" : $"0x{r.Code:X8} {r.CodeName}"),-48} {r.Question}{(r.Note is null ? "" : $"  [{r.Note}]")}");

        if (outFile is not null)
            File.WriteAllText(outFile, JsonSerializer.Serialize(new
            {
                adapter = adapter.Alias,
                results,
            }, new JsonSerializerOptions { WriteIndented = true, PropertyNamingPolicy = JsonNamingPolicy.CamelCase }));

        return results.Any(r => r.Id == "leak-check" && r.Result != "ok") ? 1 : 0;
    }

    private static string Name(uint code) =>
        code == 0 ? "" : FwpErrors.Names.TryGetValue(code, out var n) ? n : new System.ComponentModel.Win32Exception(unchecked((int)code)).Message;

    // ------------------------------------------------------------------ object builders

    private static FWPM_PROVIDER0* Provider(Arena a, int dataBytes)
    {
        var p = a.Alloc<FWPM_PROVIDER0>();
        p->providerKey = Guid.NewGuid();
        KeysUsed.Add(("provider", p->providerKey));
        p->displayData.name = a.Str("wfpu boot-readiness probe (aborted)");
        p->flags = ProviderFlagPersistent;
        if (dataBytes > 0)
        {
            // Applied-state record stand-in: JSON text of the requested size.
            var json = Encoding.UTF8.GetBytes("{\"format\":1,\"probe\":\"" + new string('x', Math.Max(0, dataBytes - 24)) + "\"}");
            var buf = a.Alloc<byte>(json.Length);
            json.CopyTo(new Span<byte>(buf, json.Length));
            p->providerData.size = (uint)json.Length;
            p->providerData.data = buf;
        }
        return p;
    }

    private static FWPM_SUBLAYER0* Sublayer(Arena a, Guid* providerKey)
    {
        var s = a.Alloc<FWPM_SUBLAYER0>();
        s->subLayerKey = Guid.NewGuid();
        KeysUsed.Add(("sublayer", s->subLayerKey));
        s->displayData.name = a.Str("wfpu boot-readiness probe sublayer (aborted)");
        s->flags = SublayerFlagPersistent;
        s->providerKey = providerKey;
        s->weight = 0x8101;
        return s;
    }

    private static FWPM_FILTER_CONDITION0 Cond(string field, FwpMatchType match, FwpDataType type, ulong value) =>
        new() { fieldKey = Field[field], matchType = match, conditionValue = new FWP_VALUE0 { type = type, value = value } };

    private static FWPM_FILTER_CONDITION0 NotLoopback() => Cond("FLAGS", FwpMatchType.FlagsNoneSet, FwpDataType.UInt32, IsLoopback);
    private static FWPM_FILTER_CONDITION0 RemoteTestNet() => Cond("IP_REMOTE_ADDRESS", FwpMatchType.Equal, FwpDataType.UInt32, TestNet1);

    private static FWPM_FILTER_CONDITION0 RemoteTestNetV6(Arena a)
    {
        var addr = a.Alloc<byte>(16);
        var b = System.Net.IPAddress.Parse("2001:db8::1").GetAddressBytes(); // RFC 3849 documentation prefix
        b.CopyTo(new Span<byte>(addr, 16));
        return Cond("IP_REMOTE_ADDRESS", FwpMatchType.Equal, FwpDataType.ByteArray16, (ulong)addr);
    }

    private static FWPM_FILTER_CONDITION0 Luid(Arena a, ulong luid)
    {
        var p = a.Alloc<ulong>();
        *p = luid;
        // FWPM_CONDITION_INTERFACE == FWPM_CONDITION_IP_LOCAL_INTERFACE (fwpmu.h), UINT64 by pointer.
        return Cond("IP_LOCAL_INTERFACE", FwpMatchType.Equal, FwpDataType.UInt64, (ulong)p);
    }

    private static FWPM_FILTER_CONDITION0 EtherType() => Cond("ETHER_TYPE", FwpMatchType.Equal, FwpDataType.UInt16, LocalExperimentalEtherType);

    /// <summary>A BLOCK filter that, by construction, only matches documentation/experimental traffic.</summary>
    private static FWPM_FILTER0* Filter(Arena a, string layer, Guid sublayer, Guid* provider, FwpmFilterFlags flags, params FWPM_FILTER_CONDITION0[] conds)
    {
        var f = a.Alloc<FWPM_FILTER0>();
        f->filterKey = Guid.NewGuid();
        KeysUsed.Add(("filter", f->filterKey));
        f->displayData.name = a.Str("wfpu boot-readiness probe (aborted)");
        f->flags = (uint)flags;
        f->providerKey = provider;
        f->layerKey = Layer[layer];
        f->subLayerKey = sublayer;
        f->weight = new FWP_VALUE0 { type = FwpDataType.UInt8, value = 0 };
        var c = a.Alloc<FWPM_FILTER_CONDITION0>(conds.Length);
        for (int i = 0; i < conds.Length; i++) c[i] = conds[i];
        f->numFilterConditions = (uint)conds.Length;
        f->filterCondition = c;
        f->action.type = FwpActionType.Block;
        return f;
    }

    // ------------------------------------------------------------------ probes

    /// <summary>Prerequisites + target inside one aborted transaction. Returns the target's HRESULT.</summary>
    private delegate uint Body(AbortOnlyTransaction t, Arena a, List<string> notes);

    private static ProbeResult Probe(nint engine, string id, string question, Body body)
    {
        using var arena = new Arena();
        var notes = new List<string>();
        uint code;
        uint abort;
        try
        {
            using (var t = new AbortOnlyTransaction(engine))
            {
                code = body(t, arena, notes);
                t.Dispose();
                abort = t.AbortResult;
            }
        }
        catch (WfpException e)
        {
            return new ProbeResult(id, question, "error", e.Code, Name(e.Code), "transaction did not begin; nothing was added");
        }
        if (abort != 0) notes.Add($"ABORT returned 0x{abort:X8} {Name(abort)}");
        string result = notes.Any(n => n.StartsWith("prereq", StringComparison.Ordinal)) ? "blocked" : code == 0 ? "accepted" : "rejected";
        return new ProbeResult(id, question, result, code, Name(code), notes.Count == 0 ? null : string.Join("; ", notes));
    }

    /// <summary>Adds a prerequisite; records it if it failed (the target result is then not meaningful).</summary>
    private static void Pre(uint rc, string what, List<string> notes)
    {
        if (rc != 0) notes.Add($"prereq {what} failed: 0x{rc:X8} {Name(rc)}");
    }

    private static List<ProbeResult> RunProbes(nint engine, ulong luid)
    {
        var r = new List<ProbeResult>();
        r.Add(Probe(engine, "txn-begin-abort", "Can a transaction be opened and aborted?", (t, a, n) => 0));

        r.Add(Probe(engine, "provider-persistent-4k", "Persistent provider with 4 KB providerData (applied-state record)?",
            (t, a, n) => t.Add(Provider(a, 4 * 1024))));

        r.Add(Probe(engine, "provider-persistent-64k", "Persistent provider with 64 KB providerData (large config)?",
            (t, a, n) => t.Add(Provider(a, 64 * 1024))));

        r.Add(Probe(engine, "sublayer-persistent", "Persistent sublayer owned by the provider, weight 0x8101?",
            (t, a, n) =>
            {
                var p = Provider(a, 0); Pre(t.Add(p), "provider", n);
                return t.Add(Sublayer(a, &p->providerKey));
            }));

        foreach (var (id, layer, l2) in new[]
                 {
                     ("persistent-luid-ip", "OUTBOUND_IPPACKET_V4", false),
                     ("persistent-luid-transport", "OUTBOUND_TRANSPORT_V4", false),
                     ("persistent-luid-l2", "OUTBOUND_MAC_FRAME_ETHERNET", true),
                 })
        {
            r.Add(Probe(engine, id, $"Persistent filter on {layer} with an IP_LOCAL_INTERFACE (LUID) condition, in the custom sublayer?",
                (t, a, n) =>
                {
                    var p = Provider(a, 0); Pre(t.Add(p), "provider", n);
                    var s = Sublayer(a, &p->providerKey); Pre(t.Add(s), "sublayer", n);
                    return t.Add(Filter(a, layer, s->subLayerKey, &p->providerKey, FwpmFilterFlags.Persistent,
                        l2 ? [Luid(a, luid), EtherType()] : [Luid(a, luid), RemoteTestNet()]));
                }));
        }

        r.Add(Probe(engine, "boottime-provider-customsub", "BOOTTIME filter with the wfpu provider in the custom (persistent) sublayer?",
            (t, a, n) =>
            {
                var p = Provider(a, 0); Pre(t.Add(p), "provider", n);
                var s = Sublayer(a, &p->providerKey); Pre(t.Add(s), "sublayer", n);
                return t.Add(Filter(a, "OUTBOUND_IPPACKET_V4", s->subLayerKey, &p->providerKey, FwpmFilterFlags.BootTime, NotLoopback(), RemoteTestNet()));
            }));

        r.Add(Probe(engine, "boottime-noprovider-customsub", "BOOTTIME filter without a provider, in a custom sublayer without a provider?",
            (t, a, n) =>
            {
                var s = Sublayer(a, null); Pre(t.Add(s), "sublayer", n);
                return t.Add(Filter(a, "OUTBOUND_IPPACKET_V4", s->subLayerKey, null, FwpmFilterFlags.BootTime, NotLoopback(), RemoteTestNet()));
            }));

        r.Add(Probe(engine, "boottime-provider-universal", "BOOTTIME filter with the wfpu provider in FWPM_SUBLAYER_UNIVERSAL?",
            (t, a, n) =>
            {
                var p = Provider(a, 0); Pre(t.Add(p), "provider", n);
                return t.Add(Filter(a, "OUTBOUND_IPPACKET_V4", Universal, &p->providerKey, FwpmFilterFlags.BootTime, NotLoopback(), RemoteTestNet()));
            }));

        r.Add(Probe(engine, "boottime-noprovider-universal", "BOOTTIME filter, no provider, FWPM_SUBLAYER_UNIVERSAL (most conservative form)?",
            (t, a, n) => t.Add(Filter(a, "OUTBOUND_IPPACKET_V4", Universal, null, FwpmFilterFlags.BootTime, NotLoopback(), RemoteTestNet()))));

        r.Add(Probe(engine, "boottime-inbound-v4", "BOOTTIME filter on INBOUND_IPPACKET_V4 (universal, no provider)?",
            (t, a, n) => t.Add(Filter(a, "INBOUND_IPPACKET_V4", Universal, null, FwpmFilterFlags.BootTime, NotLoopback(), RemoteTestNet()))));

        r.Add(Probe(engine, "boottime-ipv6", "BOOTTIME filter on OUTBOUND_IPPACKET_V6 (universal, no provider)?",
            (t, a, n) => t.Add(Filter(a, "OUTBOUND_IPPACKET_V6", Universal, null, FwpmFilterFlags.BootTime, NotLoopback(), RemoteTestNetV6(a)))));

        r.Add(Probe(engine, "boottime-luid", "BOOTTIME filter with an IP_LOCAL_INTERFACE (LUID) condition?",
            (t, a, n) => t.Add(Filter(a, "OUTBOUND_IPPACKET_V4", Universal, null, FwpmFilterFlags.BootTime, Luid(a, luid), RemoteTestNet()))));

        r.Add(Probe(engine, "boottime-l2", "BOOTTIME filter on OUTBOUND_MAC_FRAME_ETHERNET (EtherType condition)?",
            (t, a, n) => t.Add(Filter(a, "OUTBOUND_MAC_FRAME_ETHERNET", Universal, null, FwpmFilterFlags.BootTime, EtherType()))));

        r.Add(Probe(engine, "boottime-and-persistent", "BOOTTIME|PERSISTENT on one filter (expected: rejected; they are separate objects)?",
            (t, a, n) => t.Add(Filter(a, "OUTBOUND_IPPACKET_V4", Universal, null, FwpmFilterFlags.BootTime | FwpmFilterFlags.Persistent, NotLoopback(), RemoteTestNet()))));
        return r;
    }

    /// <summary>After all aborts, none of the probe keys may exist.</summary>
    private static ProbeResult LeakCheck(nint engine)
    {
        var found = new List<string>();
        foreach (var (kind, key) in KeysUsed)
        {
            Guid k = key;
            uint rc;
            switch (kind)
            {
                case "provider": { FWPM_PROVIDER0* p; rc = Txn.FwpmProviderGetByKey0(engine, &k, &p); if (rc == 0) Fwpm.FwpmFreeMemory0((void**)&p); break; }
                case "sublayer": { FWPM_SUBLAYER0* s; rc = Txn.FwpmSubLayerGetByKey0(engine, &k, &s); if (rc == 0) Fwpm.FwpmFreeMemory0((void**)&s); break; }
                default: { FWPM_FILTER0* f; rc = Txn.FwpmFilterGetByKey0(engine, &k, &f); if (rc == 0) Fwpm.FwpmFreeMemory0((void**)&f); break; }
            }
            if (rc == 0) found.Add($"{kind} {key}");
        }
        return found.Count == 0
            ? new ProbeResult("leak-check", $"None of the {KeysUsed.Count} probe objects exist after abort?", "ok", 0, "", null)
            : new ProbeResult("leak-check", $"None of the {KeysUsed.Count} probe objects exist after abort?", "LEAKED", 0, "",
                "remove by key from an elevated prompt: " + string.Join(", ", found));
    }
}
