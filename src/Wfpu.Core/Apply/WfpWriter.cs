using System.Runtime.InteropServices;
using Wfpu.Compile;
using Wfpu.Native;
using Wfpu.Readers;

namespace Wfpu.Apply;

/// <summary>The wfpu provider to (re)create, with its applied-state record as providerData.</summary>
public sealed record WfpProviderSpec(bool Persistent, byte[] Data);

/// <summary>
/// Everything one WFP transaction does, in this order: delete filters, delete sublayers, delete the
/// provider, add the provider, add sublayers, add filters, commit. Deleting and re-adding everything
/// wfpu owns is how the provider's data (the applied-state record) is replaced: WFP has no provider
/// update call, and a provider cannot be deleted while sublayers or filters reference it. Inside one
/// transaction there is no observable gap (.docs/cli/03-apply.md "Safe ordering", step 2).
/// </summary>
public sealed record WfpWritePlan(
    IReadOnlyList<Guid> DeleteFilters,
    IReadOnlyList<Guid> DeleteSublayers,
    bool DeleteProvider,
    WfpProviderSpec? Provider,
    IReadOnlyList<WfpSublayerSpec> Sublayers,
    IReadOnlyList<WfpFilterSpec> Filters)
{
    private static readonly HashSet<Guid> OurSublayers = [Ownership.SublayerLink, Ownership.SublayerGuard, Ownership.SublayerDeny];

    /// <summary>
    /// Replace everything wfpu owns in WFP with <paramref name="sublayers"/> and <paramref name="filters"/>
    /// (<paramref name="provider"/> null = remove everything, as remove-all does). Only objects carrying
    /// the wfpu provider key, and the wfpu sublayers, are deleted. A foreign filter inside a wfpu
    /// sublayer blocks the plan (the sublayer cannot be deleted with it inside, and wfpu does not delete
    /// what it does not own).
    /// </summary>
    public static WfpWritePlan Replace(WfpSnapshot live, WfpProviderSpec? provider, IReadOnlyList<WfpSublayerSpec> sublayers, IReadOnlyList<WfpFilterSpec> filters)
    {
        var all = live.Filters.Concat(live.BootTimeFilters).DistinctBy(f => f.Key).ToList();
        var foreignInOurs = all.Where(f => f.ProviderKey != Ownership.ProviderKey && OurSublayers.Contains(f.SublayerKey)).ToList();
        if (foreignInOurs.Count > 0)
            throw new InvalidOperationException(
                $"{foreignInOurs.Count} filter(s) without the wfpu provider are inside a wfpu sublayer (e.g. #{foreignInOurs[0].Id} \"{foreignInOurs[0].Name}\"); " +
                "wfpu will not delete objects it does not own. Remove them by hand first.");
        if (filters.Any(f => !OurSublayers.Contains(f.SublayerKey)))
            throw new InvalidOperationException("a wfpu filter targets a sublayer wfpu does not own");
        var dupe = filters.GroupBy(f => f.Key).FirstOrDefault(g => g.Count() > 1);
        if (dupe is not null) throw new InvalidOperationException($"two filters compile to the same key {dupe.Key} ({dupe.First().Name})");
        var missingSublayer = filters.Select(f => f.SublayerKey).Distinct().FirstOrDefault(k => sublayers.All(s => s.Key != k));
        if (missingSublayer != Guid.Empty) throw new InvalidOperationException($"filters use sublayer {missingSublayer} but it is not created");
        if (provider is null && (sublayers.Count > 0 || filters.Count > 0)) throw new InvalidOperationException("objects without the wfpu provider");

        return new WfpWritePlan(
            all.Where(f => f.ProviderKey == Ownership.ProviderKey).Select(f => f.Key).ToList(),
            live.Sublayers.Where(s => OurSublayers.Contains(s.Key)).Select(s => s.Key).ToList(),
            live.Providers.Any(p => p.Key == Ownership.ProviderKey),
            provider, sublayers, filters);
    }
}

/// <summary>Counts of what a committed transaction did.</summary>
public sealed record WfpWriteResult(int FiltersDeleted, int SublayersDeleted, bool ProviderDeleted, bool ProviderAdded, int SublayersAdded, int FiltersAdded);

/// <summary>Runs a <see cref="WfpWritePlan"/>. Tests use a fake.</summary>
public interface IWfpWriter
{
    /// <summary>Executes the plan in one transaction; throws <see cref="WfpWriteException"/> (nothing changed) on any failure.</summary>
    WfpWriteResult Execute(WfpWritePlan plan);
}

/// <summary>A WFP call failed; the transaction was aborted, so nothing changed.</summary>
public sealed class WfpWriteException(string step, uint code, string? abortNote = null)
    : Exception($"{step} failed: 0x{code:X8}{(FwpErrors.Names.TryGetValue(code, out var n) ? $" ({n})" : "")}. The transaction was aborted; nothing was changed.{abortNote}")
{
    public uint Code { get; } = code;
    public string Step { get; } = step;
}

/// <summary>The real writer (fwpuclnt.dll). Needs elevation.</summary>
public sealed unsafe class WfpWriter : IWfpWriter
{
    /// <summary>How long BFE waits for another session's transaction before failing ours (FWP_E_TIMEOUT).</summary>
    private const uint TxnWaitMs = 15000;

    public WfpWriteResult Execute(WfpWritePlan plan)
    {
        nint engine;
        var session = new FWPM_SESSION0 { txnWaitTimeoutInMSec = TxnWaitMs }; // non-dynamic: committed objects outlive the handle
        using var a = new NativeArena();
        session.displayData.name = a.Str("wfpu apply");
        uint rc = Fwpm.FwpmEngineOpen0(null, Fwpm.RPC_C_AUTHN_WINNT, null, &session, &engine);
        if (rc != 0) throw new WfpException("FwpmEngineOpen0", rc);
        try
        {
            rc = FwpmWrite.FwpmTransactionBegin0(engine, 0);
            if (rc != 0) throw new WfpException("FwpmTransactionBegin0", rc);
            bool committed = false;
            try
            {
                var result = Run(engine, plan, a);
                rc = FwpmWrite.FwpmTransactionCommit0(engine);
                if (rc != 0) throw new WfpWriteException("FwpmTransactionCommit0", rc);
                committed = true;
                return result;
            }
            finally
            {
                if (!committed) FwpmWrite.FwpmTransactionAbort0(engine); // closing the handle would abort too
            }
        }
        finally
        {
            Fwpm.FwpmEngineClose0(engine);
        }
    }

    private static WfpWriteResult Run(nint engine, WfpWritePlan plan, NativeArena a)
    {
        uint rc;
        foreach (var key in plan.DeleteFilters)
        {
            var k = key;
            rc = FwpmWrite.FwpmFilterDeleteByKey0(engine, &k);
            if (rc != 0) throw new WfpWriteException($"delete filter {key}", rc);
        }
        foreach (var key in plan.DeleteSublayers)
        {
            var k = key;
            rc = FwpmWrite.FwpmSubLayerDeleteByKey0(engine, &k);
            if (rc != 0) throw new WfpWriteException($"delete sublayer {key}", rc);
        }
        if (plan.DeleteProvider)
        {
            var k = Ownership.ProviderKey;
            rc = FwpmWrite.FwpmProviderDeleteByKey0(engine, &k);
            if (rc != 0) throw new WfpWriteException("delete provider wfpu", rc);
        }

        var providerKey = a.Alloc<Guid>();
        *providerKey = Ownership.ProviderKey;
        if (plan.Provider is { } ps)
        {
            var p = Build(a, ps);
            rc = FwpmWrite.FwpmProviderAdd0(engine, p, null);
            if (rc != 0) throw new WfpWriteException($"add provider wfpu ({ps.Data.Length} bytes of data)", rc);
        }
        foreach (var s in plan.Sublayers)
        {
            rc = FwpmWrite.FwpmSubLayerAdd0(engine, Build(a, s, providerKey), null);
            if (rc != 0) throw new WfpWriteException($"add sublayer {s.Name}", rc);
        }
        foreach (var f in plan.Filters)
        {
            ulong id;
            rc = FwpmWrite.FwpmFilterAdd0(engine, Build(a, f, providerKey), null, &id);
            if (rc != 0) throw new WfpWriteException($"add filter \"{f.Name}\" ({f.Layer}, {f.Persistence})", rc);
        }
        return new WfpWriteResult(plan.DeleteFilters.Count, plan.DeleteSublayers.Count, plan.DeleteProvider, plan.Provider is not null,
            plan.Sublayers.Count, plan.Filters.Count);
    }

    // ------------------------------------------------------------------ marshalling (internal for tests)

    internal static FWPM_PROVIDER0* Build(NativeArena a, WfpProviderSpec s)
    {
        var p = a.Alloc<FWPM_PROVIDER0>();
        p->providerKey = Ownership.ProviderKey;
        p->displayData.name = a.Str("wfpu");
        p->displayData.description = a.Str("wfpu-managed network lockdown; providerData holds the applied-state record");
        p->flags = s.Persistent ? FwpmWrite.ProviderFlagPersistent : 0;
        if (s.Data.Length > 0)
        {
            var buf = a.Alloc<byte>(s.Data.Length);
            s.Data.CopyTo(new Span<byte>(buf, s.Data.Length));
            p->providerData.size = (uint)s.Data.Length;
            p->providerData.data = buf;
        }
        return p;
    }

    internal static FWPM_SUBLAYER0* Build(NativeArena a, WfpSublayerSpec s, Guid* providerKey)
    {
        var l = a.Alloc<FWPM_SUBLAYER0>();
        l->subLayerKey = s.Key;
        l->displayData.name = a.Str(s.Name);
        l->displayData.description = a.Str("wfpu-managed");
        l->flags = s.Persistent ? FwpmWrite.SublayerFlagPersistent : 0;
        l->providerKey = providerKey;
        l->weight = s.RequestedWeight;
        return l;
    }

    internal static FWPM_FILTER0* Build(NativeArena a, WfpFilterSpec s, Guid* providerKey)
    {
        var f = a.Alloc<FWPM_FILTER0>();
        f->filterKey = s.Key;
        f->displayData.name = a.Str(s.Name);
        f->displayData.description = a.Str(s.Description);
        f->flags = (uint)(s.Persistence switch
        {
            "persistent" => FwpmFilterFlags.Persistent,
            "boottime" => FwpmFilterFlags.BootTime,
            "volatile" => FwpmFilterFlags.None,
            var x => throw new InvalidOperationException($"unknown persistence '{x}'"),
        });
        f->providerKey = providerKey;
        f->layerKey = s.LayerKey;
        f->subLayerKey = s.SublayerKey;
        f->weight = new FWP_VALUE0 { type = FwpDataType.UInt8, value = s.Weight };
        f->action.type = s.Action switch
        {
            "PERMIT" => FwpActionType.Permit,
            "BLOCK" => FwpActionType.Block,
            var x => throw new InvalidOperationException($"unsupported action '{x}'"),
        };
        var conds = a.Alloc<FWPM_FILTER_CONDITION0>(Math.Max(1, s.Conditions.Count));
        for (int i = 0; i < s.Conditions.Count; i++) conds[i] = Condition(a, s.Conditions[i]);
        f->numFilterConditions = (uint)s.Conditions.Count;
        f->filterCondition = s.Conditions.Count == 0 ? null : conds;
        return f;
    }

    internal static FWPM_FILTER_CONDITION0 Condition(NativeArena a, WfpConditionSpec c)
    {
        var match = c.Match switch
        {
            "==" => FwpMatchType.Equal,
            "in" => FwpMatchType.Range,
            "has-none" => FwpMatchType.FlagsNoneSet,
            "has-all" => FwpMatchType.FlagsAllSet,
            "has-any" => FwpMatchType.FlagsAnySet,
            var x => throw new InvalidOperationException($"unsupported match '{x}' on {c.Field}"),
        };
        if (match == FwpMatchType.Range && c.Value is not WfpRange)
            throw new InvalidOperationException($"{c.Field}: 'in' needs a range value");
        return new FWPM_FILTER_CONDITION0 { fieldKey = c.FieldKey, matchType = match, conditionValue = Value(a, c.Value) };
    }

    private static FWP_VALUE0 Value(NativeArena a, WfpValue v)
    {
        switch (v)
        {
            case WfpUInt8 x: return new FWP_VALUE0 { type = FwpDataType.UInt8, value = x.Value };
            case WfpUInt16 x: return new FWP_VALUE0 { type = FwpDataType.UInt16, value = x.Value };
            case WfpUInt32 x: return new FWP_VALUE0 { type = FwpDataType.UInt32, value = x.Value };
            case WfpLuid x:
            {
                var p = a.Alloc<ulong>();
                *p = x.Luid;
                return new FWP_VALUE0 { type = FwpDataType.UInt64, value = (ulong)p };
            }
            case WfpV4AddrMask x:
            {
                var p = a.Alloc<FWP_V4_ADDR_AND_MASK>();
                p->addr = x.Address;
                p->mask = x.Mask;
                return new FWP_VALUE0 { type = FwpDataType.V4AddrMask, value = (ulong)p };
            }
            case WfpRange x:
            {
                if (x.Low is WfpRange || x.High is WfpRange) throw new InvalidOperationException("nested range");
                var p = a.Alloc<FWP_RANGE0>();
                p->valueLow = Value(a, x.Low);
                p->valueHigh = Value(a, x.High);
                return new FWP_VALUE0 { type = FwpDataType.Range, value = (ulong)p };
            }
            case WfpMac x:
            {
                var bytes = new Config.MacAddress(x.Canonical).Bytes();
                if (bytes.Length != 6) throw new InvalidOperationException($"bad MAC '{x.Canonical}'");
                var p = a.Alloc<byte>(6);
                bytes.CopyTo(new Span<byte>(p, 6));
                return new FWP_VALUE0 { type = FwpDataType.ByteArray6, value = (ulong)p };
            }
            default: throw new InvalidOperationException($"unsupported condition value {v.GetType().Name}");
        }
    }
}

/// <summary>Zeroed unmanaged allocations that live until dispose (WFP copies everything on Add).</summary>
internal sealed unsafe class NativeArena : IDisposable
{
    private readonly List<nint> _blocks = [];

    public T* Alloc<T>(int count = 1) where T : unmanaged
    {
        nint p = (nint)NativeMemory.AllocZeroed((nuint)(sizeof(T) * Math.Max(1, count)));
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
