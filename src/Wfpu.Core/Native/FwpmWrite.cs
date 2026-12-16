using System.Runtime.InteropServices;

namespace Wfpu.Native;

// The ONLY WFP functions in wfpu that change state. Everything else in this assembly is read-only
// (Fwpm.cs). NativeSafetyTests pins this list: adding an import here is a reviewed decision.
//
// Used only by Wfpu.Apply.WfpWriter, which:
//   - adds and deletes only inside an explicit transaction (an Add outside one commits at once),
//   - deletes only objects that carry the wfpu provider key, or the wfpu sublayers themselves,
//   - opens a NON-dynamic session, so closing the handle does not remove what was committed, and
//     an uncommitted transaction is aborted when the handle closes or the process dies.

internal static unsafe class FwpmWrite
{
    private const string Dll = "fwpuclnt.dll";

    [DllImport(Dll, ExactSpelling = true)] public static extern uint FwpmTransactionBegin0(nint engine, uint flags);
    [DllImport(Dll, ExactSpelling = true)] public static extern uint FwpmTransactionCommit0(nint engine);
    [DllImport(Dll, ExactSpelling = true)] public static extern uint FwpmTransactionAbort0(nint engine);

    [DllImport(Dll, ExactSpelling = true)] public static extern uint FwpmProviderAdd0(nint engine, FWPM_PROVIDER0* provider, void* sd);
    [DllImport(Dll, ExactSpelling = true)] public static extern uint FwpmProviderDeleteByKey0(nint engine, Guid* key);

    [DllImport(Dll, ExactSpelling = true)] public static extern uint FwpmSubLayerAdd0(nint engine, FWPM_SUBLAYER0* subLayer, void* sd);
    [DllImport(Dll, ExactSpelling = true)] public static extern uint FwpmSubLayerDeleteByKey0(nint engine, Guid* key);

    [DllImport(Dll, ExactSpelling = true)] public static extern uint FwpmFilterAdd0(nint engine, FWPM_FILTER0* filter, void* sd, ulong* id);
    [DllImport(Dll, ExactSpelling = true)] public static extern uint FwpmFilterDeleteByKey0(nint engine, Guid* key);

    public const uint ProviderFlagPersistent = 0x1;  // FWPM_PROVIDER_FLAG_PERSISTENT (fwpmtypes.h)
    public const uint SublayerFlagPersistent = 0x1;  // FWPM_SUBLAYER_FLAG_PERSISTENT (fwpmtypes.h)
}
