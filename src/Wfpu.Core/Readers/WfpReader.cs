using System.Diagnostics;
using System.Security.Principal;
using Wfpu.Native;

namespace Wfpu.Readers;

public sealed record WfpCondition(string Field, string Match, string Value, string DataType);

public sealed record WfpFilter(
    ulong Id,
    Guid Key,
    string Name,
    string? Description,
    string Layer,
    string LayerKind,
    string Sublayer,
    Guid SublayerKey,
    int? SublayerWeight,
    string Weight,
    ulong? EffectiveWeight,
    string Action,
    string Persistence,
    string[] Flags,
    Guid? ProviderKey,
    string? Provider,
    bool Managed,
    uint? InterfaceIndex,
    IReadOnlyList<WfpCondition> Conditions);

public sealed record WfpSession(
    Guid Key,
    string? Name,
    string? Description,
    uint ProcessId,
    string? ProcessName,
    string? User,
    string? Sid,
    bool Dynamic,
    bool KernelMode);

public sealed record WfpSublayer(Guid Key, string Name, int Weight, bool Persistent, Guid? ProviderKey, string? Provider, bool Managed);

/// <summary>A WFP provider. <c>Data</c> is its providerData blob as UTF-8 text when it is text (wfpu stores its applied state there), else null.</summary>
public sealed record WfpProvider(Guid Key, string Name, bool Persistent, string? ServiceName, string? Data = null, int DataSize = 0);

public sealed class WfpException(string operation, uint code) : Exception($"{operation} failed: 0x{code:X8}{Describe(code)}")
{
    public uint Code { get; } = code;
    public bool AccessDenied => Code is Fwpm.ERROR_ACCESS_DENIED or Fwpm.FWP_E_ACCESS_DENIED_HRESULT;

    private static string Describe(uint code) => code switch
    {
        Fwpm.ERROR_ACCESS_DENIED or Fwpm.FWP_E_ACCESS_DENIED_HRESULT => " (access denied: run elevated)",
        0x800706D9 => " (EPT_S_NOT_REGISTERED: is the Base Filtering Engine running?)",
        _ when FwpErrors.Names.TryGetValue(code, out var n) => $" ({n})",
        _ => "",
    };
}

/// <summary>Read-only snapshot of WFP state. Requires elevation for enumeration.</summary>
internal sealed unsafe class WfpReader : IDisposable
{
    private nint _engine;

    private WfpReader(nint engine) => _engine = engine;

    public static WfpReader Open()
    {
        nint h;
        // No FWPM_SESSION0 => non-dynamic session. Nothing we do here can create or remove state.
        uint rc = Fwpm.FwpmEngineOpen0(null, Fwpm.RPC_C_AUTHN_WINNT, null, null, &h);
        if (rc != 0) throw new WfpException("FwpmEngineOpen0", rc);
        return new WfpReader(h);
    }

    public void Dispose()
    {
        if (_engine != 0)
        {
            Fwpm.FwpmEngineClose0(_engine);
            _engine = 0;
        }
    }

    public IReadOnlyList<WfpProvider> Providers()
    {
        var list = new List<WfpProvider>();
        nint e;
        Check("FwpmProviderCreateEnumHandle0", Fwpm.FwpmProviderCreateEnumHandle0(_engine, null, &e));
        try
        {
            while (true)
            {
                FWPM_PROVIDER0** items; uint n;
                Check("FwpmProviderEnum0", Fwpm.FwpmProviderEnum0(_engine, e, 256, &items, &n));
                try
                {
                    for (uint i = 0; i < n; i++)
                    {
                        var p = items[i];
                        list.Add(new WfpProvider(p->providerKey,
                            WfpFormat.Str(p->displayData.name) ?? WfpFormat.WellKnownProvider(p->providerKey) ?? p->providerKey.ToString(),
                            (p->flags & 1) != 0, WfpFormat.Str(p->serviceName), BlobText(p->providerData), (int)p->providerData.size));
                    }
                }
                finally { if (n > 0) Fwpm.FwpmFreeMemory0((void**)&items); }
                if (n < 256) break;
            }
        }
        finally { Fwpm.FwpmProviderDestroyEnumHandle0(_engine, e); }
        return list;
    }

    public IReadOnlyList<WfpSublayer> Sublayers(IReadOnlyDictionary<Guid, WfpProvider> providers)
    {
        var list = new List<WfpSublayer>();
        nint e;
        Check("FwpmSubLayerCreateEnumHandle0", Fwpm.FwpmSubLayerCreateEnumHandle0(_engine, null, &e));
        try
        {
            while (true)
            {
                FWPM_SUBLAYER0** items; uint n;
                Check("FwpmSubLayerEnum0", Fwpm.FwpmSubLayerEnum0(_engine, e, 256, &items, &n));
                try
                {
                    for (uint i = 0; i < n; i++)
                    {
                        var s = items[i];
                        Guid? prov = s->providerKey == null ? null : *s->providerKey;
                        list.Add(new WfpSublayer(s->subLayerKey,
                            WfpFormat.Str(s->displayData.name) ?? s->subLayerKey.ToString(),
                            s->weight, (s->flags & 1) != 0, prov,
                            prov is { } pk && providers.TryGetValue(pk, out var pv) ? pv.Name : null,
                            prov == Ownership.ProviderKey));
                    }
                }
                finally { if (n > 0) Fwpm.FwpmFreeMemory0((void**)&items); }
                if (n < 256) break;
            }
        }
        finally { Fwpm.FwpmSubLayerDestroyEnumHandle0(_engine, e); }
        return list;
    }

    public IReadOnlyList<WfpSession> Sessions()
    {
        var list = new List<WfpSession>();
        nint e;
        Check("FwpmSessionCreateEnumHandle0", Fwpm.FwpmSessionCreateEnumHandle0(_engine, null, &e));
        try
        {
            while (true)
            {
                FWPM_SESSION0** items; uint n;
                Check("FwpmSessionEnum0", Fwpm.FwpmSessionEnum0(_engine, e, 256, &items, &n));
                try
                {
                    for (uint i = 0; i < n; i++)
                    {
                        var s = items[i];
                        string? sid = null;
                        if (s->sid != null)
                        {
                            try { sid = new SecurityIdentifier((nint)s->sid).Value; } catch (ArgumentException) { }
                        }
                        list.Add(new WfpSession(s->sessionKey,
                            WfpFormat.Str(s->displayData.name), WfpFormat.Str(s->displayData.description),
                            s->processId, ProcessName(s->processId), WfpFormat.Str(s->username), sid,
                            (s->flags & FwpmSessionFlags.Dynamic) != 0, s->kernelMode != 0));
                    }
                }
                finally { if (n > 0) Fwpm.FwpmFreeMemory0((void**)&items); }
                if (n < 256) break;
            }
        }
        finally { Fwpm.FwpmSessionDestroyEnumHandle0(_engine, e); }
        return list;
    }

    public IReadOnlyList<WfpFilter> Filters(IReadOnlyDictionary<Guid, WfpProvider> providers, IReadOnlyDictionary<Guid, WfpSublayer> sublayers)
    {
        var list = new List<WfpFilter>();
        nint e;
        Check("FwpmFilterCreateEnumHandle0", Fwpm.FwpmFilterCreateEnumHandle0(_engine, null, &e));
        try
        {
            while (true)
            {
                FWPM_FILTER0** items; uint n;
                Check("FwpmFilterEnum0", Fwpm.FwpmFilterEnum0(_engine, e, 1024, &items, &n));
                try
                {
                    for (uint i = 0; i < n; i++) list.Add(Decode(items[i], providers, sublayers));
                }
                finally { if (n > 0) Fwpm.FwpmFreeMemory0((void**)&items); }
                if (n < 1024) break;
            }
        }
        finally { Fwpm.FwpmFilterDestroyEnumHandle0(_engine, e); }
        return list;
    }

    /// <summary>
    /// Boot-time filters, enumerated per layer with FWP_FILTER_ENUM_FLAG_BOOTTIME_ONLY. Returns the
    /// filters and, when no layer could be enumerated this way, the error (some builds reject the flag).
    /// </summary>
    public (IReadOnlyList<WfpFilter> Filters, string? Error) BootTimeFilters(IReadOnlyDictionary<Guid, WfpProvider> providers, IReadOnlyDictionary<Guid, WfpSublayer> sublayers)
    {
        var list = new List<WfpFilter>();
        var errors = new Dictionary<uint, int>();
        int ok = 0;
        foreach (var layerKey in WfpNames.Layers.Keys)
        {
            var t = new FWPM_FILTER_ENUM_TEMPLATE0
            {
                layerKey = layerKey,
                enumType = FWPM_FILTER_ENUM_TEMPLATE0.EnumOverlapping,
                flags = FWPM_FILTER_ENUM_TEMPLATE0.FlagBootTimeOnly,
                actionMask = 0xFFFFFFFF,
            };
            nint e;
            uint rc = Fwpm.FwpmFilterCreateEnumHandle0(_engine, &t, &e);
            if (rc != 0) { errors[rc] = errors.GetValueOrDefault(rc) + 1; continue; }
            ok++;
            try
            {
                while (true)
                {
                    FWPM_FILTER0** items; uint n;
                    rc = Fwpm.FwpmFilterEnum0(_engine, e, 1024, &items, &n);
                    if (rc != 0) { errors[rc] = errors.GetValueOrDefault(rc) + 1; break; }
                    try { for (uint i = 0; i < n; i++) list.Add(Decode(items[i], providers, sublayers)); }
                    finally { if (n > 0) Fwpm.FwpmFreeMemory0((void**)&items); }
                    if (n < 1024) break;
                }
            }
            finally { Fwpm.FwpmFilterDestroyEnumHandle0(_engine, e); }
        }
        string? error = ok == 0 && errors.Count > 0
            ? "boot-time enumeration rejected: " + string.Join(", ", errors.Select(kv => $"0x{kv.Key:X8} ×{kv.Value}"))
            : null;
        return (list.DistinctBy(f => f.Key).ToList(), error);
    }

    private static string? BlobText(FWP_BYTE_BLOB b)
    {
        if (b.data == null || b.size == 0) return null;
        try
        {
            var s = new System.Text.UTF8Encoding(false, throwOnInvalidBytes: true).GetString(b.data, checked((int)b.size)).TrimEnd('\0');
            return s.Any(ch => char.IsControl(ch) && ch is not ('\n' or '\r' or '\t')) ? null : s;
        }
        catch (System.Text.DecoderFallbackException) { return null; }
    }

    internal static WfpFilter Decode(FWPM_FILTER0* f, IReadOnlyDictionary<Guid, WfpProvider> providers, IReadOnlyDictionary<Guid, WfpSublayer> sublayers)
    {
        string layer = WfpFormat.LayerName(f->layerKey);
        var conds = new List<WfpCondition>((int)f->numFilterConditions);
        uint? ifIndex = null;
        for (uint c = 0; c < f->numFilterConditions; c++)
        {
            var cond = f->filterCondition[c];
            string field = WfpFormat.ConditionName(cond.fieldKey);
            if (field == "INTERFACE_INDEX" && cond.matchType == FwpMatchType.Equal && cond.conditionValue.type == FwpDataType.UInt32)
                ifIndex = (uint)cond.conditionValue.value;
            conds.Add(new WfpCondition(field, WfpFormat.MatchSymbol(cond.matchType),
                WfpFormat.Value(field, cond.conditionValue), cond.conditionValue.type.ToString()));
        }

        Guid? prov = f->providerKey == null ? null : *f->providerKey;
        string? provName = prov is { } pk
            ? providers.TryGetValue(pk, out var pv) ? pv.Name : WfpFormat.WellKnownProvider(pk) ?? pk.ToString()
            : null;

        sublayers.TryGetValue(f->subLayerKey, out var sl);
        string subName = sl?.Name ?? Ownership.SublayerName(f->subLayerKey) ?? WfpFormat.WellKnownSublayer(f->subLayerKey) ?? f->subLayerKey.ToString();

        return new WfpFilter(
            f->filterId,
            f->filterKey,
            WfpFormat.Str(f->displayData.name) ?? "",
            WfpFormat.Str(f->displayData.description),
            layer,
            WfpFormat.LayerKind(layer),
            subName,
            f->subLayerKey,
            sl?.Weight,
            WfpFormat.Weight(f->weight),
            WfpFormat.WeightNumber(f->effectiveWeight),
            FwpActionType.Name(f->action.type),
            WfpFormat.Persistence(f->flags),
            WfpFormat.FilterFlags(f->flags),
            prov,
            provName,
            prov == Ownership.ProviderKey,
            ifIndex,
            conds);
    }

    private static string? ProcessName(uint pid)
    {
        if (pid == 0) return null;
        try
        {
            using var p = Process.GetProcessById((int)pid);
            return p.ProcessName + ".exe";
        }
        catch (ArgumentException) { return "(exited)"; }
        catch (InvalidOperationException) { return null; }
    }

    private static void Check(string op, uint rc)
    {
        if (rc != 0) throw new WfpException(op, rc);
    }
}

/// <summary>Everything the WFP views need, read in one go.</summary>
public sealed record WfpSnapshot
{
    public required IReadOnlyList<WfpProvider> Providers { get; init; }
    public required IReadOnlyList<WfpSublayer> Sublayers { get; init; }
    public required IReadOnlyList<WfpFilter> Filters { get; init; }
    public required IReadOnlyList<WfpSession> Sessions { get; init; }
    /// <summary>
    /// Boot-time filters that the normal enumeration did NOT return (enumerated separately; see
    /// <see cref="BootTimeError"/>). Boot-time filters the normal enumeration returns are in
    /// <see cref="Filters"/>; <see cref="AllBootTimeFilters"/> is the complete set.
    /// </summary>
    public IReadOnlyList<WfpFilter> BootTimeFilters { get; init; } = [];

    /// <summary>Every boot-time filter: those in <see cref="Filters"/> plus <see cref="BootTimeFilters"/>.</summary>
    public IReadOnlyList<WfpFilter> AllBootTimeFilters =>
        Filters.Where(f => f.Persistence == "boottime").Concat(BootTimeFilters).ToList();
    /// <summary>Why boot-time filters could not be enumerated, or null.</summary>
    public string? BootTimeError { get; init; }

    public static WfpSnapshot Read()
    {
        using var r = WfpReader.Open();
        var providers = r.Providers();
        var pmap = providers.ToDictionary(p => p.Key);
        var sublayers = r.Sublayers(pmap);
        var smap = sublayers.ToDictionary(s => s.Key);
        var filters = r.Filters(pmap, smap);
        var (boot, bootError) = r.BootTimeFilters(pmap, smap);
        var normalKeys = filters.Select(f => f.Key).ToHashSet();
        return new WfpSnapshot
        {
            Providers = providers,
            Sublayers = sublayers,
            Filters = filters,
            Sessions = r.Sessions(),
            BootTimeFilters = boot.Where(f => !normalKeys.Contains(f.Key)).ToList(),
            BootTimeError = bootError,
        };
    }
}
