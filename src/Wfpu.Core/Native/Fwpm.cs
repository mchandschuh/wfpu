using System.Runtime.InteropServices;

namespace Wfpu.Native;

// Read-only subset of the WFP management API (fwpuclnt.dll).
//
// SAFETY: this file deliberately declares NO function that can change WFP state
// (no FwpmFilterAdd0/FwpmFilterDeleteBy*/FwpmSubLayerAdd0/FwpmTransaction*/...).
// Opening an engine handle without FWPM_SESSION_FLAG_DYNAMIC owns nothing, and
// closing it removes nothing. A unit test enforces this: see NativeSafetyTests.
//
// Struct layouts mirror Windows SDK 10.0.26100 shared/fwpmtypes.h and fwptypes.h for
// 64-bit processes. LayoutTests pin the sizes and offsets. Pointer-sized unions
// (FWP_VALUE0, FWP_CONDITION_VALUE0) are modelled as a ulong.

internal static unsafe class Fwpm
{
    private const string Dll = "fwpuclnt.dll";

    public const uint RPC_C_AUTHN_WINNT = 10;
    public const uint ERROR_SUCCESS = 0;
    public const uint ERROR_ACCESS_DENIED = 5;
    public const uint FWP_E_ACCESS_DENIED_HRESULT = 0x80070005;

    [DllImport(Dll, ExactSpelling = true)]
    public static extern uint FwpmEngineOpen0(char* serverName, uint authnService, void* authIdentity, FWPM_SESSION0* session, nint* engineHandle);

    [DllImport(Dll, ExactSpelling = true)]
    public static extern uint FwpmEngineClose0(nint engineHandle);

    [DllImport(Dll, ExactSpelling = true)]
    public static extern void FwpmFreeMemory0(void** p);

    // Filters
    [DllImport(Dll, ExactSpelling = true)]
    public static extern uint FwpmFilterCreateEnumHandle0(nint engine, void* enumTemplate, nint* enumHandle);
    [DllImport(Dll, ExactSpelling = true)]
    public static extern uint FwpmFilterEnum0(nint engine, nint enumHandle, uint numEntriesRequested, FWPM_FILTER0*** entries, uint* numEntriesReturned);
    [DllImport(Dll, ExactSpelling = true)]
    public static extern uint FwpmFilterDestroyEnumHandle0(nint engine, nint enumHandle);

    // Sessions
    [DllImport(Dll, ExactSpelling = true)]
    public static extern uint FwpmSessionCreateEnumHandle0(nint engine, void* enumTemplate, nint* enumHandle);
    [DllImport(Dll, ExactSpelling = true)]
    public static extern uint FwpmSessionEnum0(nint engine, nint enumHandle, uint numEntriesRequested, FWPM_SESSION0*** entries, uint* numEntriesReturned);
    [DllImport(Dll, ExactSpelling = true)]
    public static extern uint FwpmSessionDestroyEnumHandle0(nint engine, nint enumHandle);

    // Sublayers
    [DllImport(Dll, ExactSpelling = true)]
    public static extern uint FwpmSubLayerCreateEnumHandle0(nint engine, void* enumTemplate, nint* enumHandle);
    [DllImport(Dll, ExactSpelling = true)]
    public static extern uint FwpmSubLayerEnum0(nint engine, nint enumHandle, uint numEntriesRequested, FWPM_SUBLAYER0*** entries, uint* numEntriesReturned);
    [DllImport(Dll, ExactSpelling = true)]
    public static extern uint FwpmSubLayerDestroyEnumHandle0(nint engine, nint enumHandle);

    // Providers
    [DllImport(Dll, ExactSpelling = true)]
    public static extern uint FwpmProviderCreateEnumHandle0(nint engine, void* enumTemplate, nint* enumHandle);
    [DllImport(Dll, ExactSpelling = true)]
    public static extern uint FwpmProviderEnum0(nint engine, nint enumHandle, uint numEntriesRequested, FWPM_PROVIDER0*** entries, uint* numEntriesReturned);
    [DllImport(Dll, ExactSpelling = true)]
    public static extern uint FwpmProviderDestroyEnumHandle0(nint engine, nint enumHandle);

    // Layers
    [DllImport(Dll, ExactSpelling = true)]
    public static extern uint FwpmLayerCreateEnumHandle0(nint engine, void* enumTemplate, nint* enumHandle);
    [DllImport(Dll, ExactSpelling = true)]
    public static extern uint FwpmLayerEnum0(nint engine, nint enumHandle, uint numEntriesRequested, FWPM_LAYER0*** entries, uint* numEntriesReturned);
    [DllImport(Dll, ExactSpelling = true)]
    public static extern uint FwpmLayerDestroyEnumHandle0(nint engine, nint enumHandle);
}

// ---- Constants -------------------------------------------------------------------------------

internal enum FwpDataType : uint
{
    Empty = 0, UInt8 = 1, UInt16 = 2, UInt32 = 3, UInt64 = 4,
    Int8 = 5, Int16 = 6, Int32 = 7, Int64 = 8, Float = 9, Double = 10,
    ByteArray16 = 11, ByteBlob = 12, Sid = 13, SecurityDescriptor = 14,
    TokenInformation = 15, TokenAccessInformation = 16, UnicodeString = 17, ByteArray6 = 18,
    V4AddrMask = 0x100, V6AddrMask = 0x101, Range = 0x102,
}

internal enum FwpMatchType : uint
{
    Equal = 0, Greater = 1, Less = 2, GreaterOrEqual = 3, LessOrEqual = 4, Range = 5,
    FlagsAllSet = 6, FlagsAnySet = 7, FlagsNoneSet = 8, EqualCaseInsensitive = 9,
    NotEqual = 10, Prefix = 11, NotPrefix = 12,
}

internal static class FwpActionType
{
    public const uint Block = 0x1001;
    public const uint Permit = 0x1002;
    public const uint CalloutTerminating = 0x5003;
    public const uint CalloutInspection = 0x6004;
    public const uint CalloutUnknown = 0x4005;
    public const uint Continue = 0x2006;
    public const uint None = 0x0007;
    public const uint NoneNoMatch = 0x0008;

    public static string Name(uint t) => t switch
    {
        Block => "BLOCK",
        Permit => "PERMIT",
        CalloutTerminating => "CALLOUT_TERMINATING",
        CalloutInspection => "CALLOUT_INSPECTION",
        CalloutUnknown => "CALLOUT_UNKNOWN",
        Continue => "CONTINUE",
        None => "NONE",
        NoneNoMatch => "NONE_NO_MATCH",
        _ => $"0x{t:X4}",
    };

    public static bool IsCallout(uint t) => (t & 0x4000) != 0;
}

[Flags]
internal enum FwpmFilterFlags : uint
{
    None = 0,
    Persistent = 0x1,
    BootTime = 0x2,
    HasProviderContext = 0x4,
    ClearActionRight = 0x8,
    PermitIfCalloutUnregistered = 0x10,
    Disabled = 0x20,
    Indexed = 0x40,
    HasSecurityRealmProviderContext = 0x80,
    SystemOsOnly = 0x100,
    GameOsOnly = 0x200,
    SilentMode = 0x400,
    IpsecNoAcquireInitiate = 0x800,
}

internal static class FwpmSessionFlags
{
    public const uint Dynamic = 0x1;
}

// ---- Structs (64-bit layout) -----------------------------------------------------------------

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct FWPM_DISPLAY_DATA0
{
    public char* name;
    public char* description;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct FWP_BYTE_BLOB
{
    public uint size;
    public byte* data;
}

/// <summary>FWPM_FILTER_ENUM_TEMPLATE0 (fwpmtypes.h). Used read-only, to enumerate boot-time filters.</summary>
internal unsafe struct FWPM_FILTER_ENUM_TEMPLATE0
{
    public Guid* providerKey;
    public Guid layerKey;
    public uint enumType;              // FWP_FILTER_ENUM_TYPE: 0 fully contained, 1 overlapping
    public uint flags;                 // FWP_FILTER_ENUM_FLAG_*
    public void* providerContextTemplate;
    public uint numFilterConditions;
    public void* filterCondition;
    public uint actionMask;
    public Guid* calloutKey;

    public const uint EnumOverlapping = 1;
    public const uint FlagBootTimeOnly = 0x4;      // FWP_FILTER_ENUM_FLAG_BOOTTIME_ONLY (fwptypes.h)
    public const uint FlagIncludeBootTime = 0x8;   // FWP_FILTER_ENUM_FLAG_INCLUDE_BOOTTIME
}

/// <summary>FWP_VALUE0 and FWP_CONDITION_VALUE0: a type tag plus a pointer-sized union.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct FWP_VALUE0
{
    public FwpDataType type;
    public ulong value;
}

[StructLayout(LayoutKind.Sequential)]
internal struct FWP_RANGE0
{
    public FWP_VALUE0 valueLow;
    public FWP_VALUE0 valueHigh;
}

[StructLayout(LayoutKind.Sequential)]
internal struct FWP_V4_ADDR_AND_MASK
{
    public uint addr;
    public uint mask;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct FWP_V6_ADDR_AND_MASK
{
    public fixed byte addr[16];
    public byte prefixLength;
}

[StructLayout(LayoutKind.Sequential)]
internal struct FWPM_FILTER_CONDITION0
{
    public Guid fieldKey;
    public FwpMatchType matchType;
    public FWP_VALUE0 conditionValue;
}

[StructLayout(LayoutKind.Sequential)]
internal struct FWPM_ACTION0
{
    public uint type;
    public Guid filterTypeOrCalloutKey;
}

[StructLayout(LayoutKind.Explicit, Size = 16)]
internal struct FWPM_FILTER_CONTEXT_UNION
{
    [FieldOffset(0)] public ulong rawContext;
    [FieldOffset(0)] public Guid providerContextKey;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct FWPM_FILTER0
{
    public Guid filterKey;
    public FWPM_DISPLAY_DATA0 displayData;
    public uint flags;
    public Guid* providerKey;
    public FWP_BYTE_BLOB providerData;
    public Guid layerKey;
    public Guid subLayerKey;
    public FWP_VALUE0 weight;
    public uint numFilterConditions;
    public FWPM_FILTER_CONDITION0* filterCondition;
    public FWPM_ACTION0 action;
    public FWPM_FILTER_CONTEXT_UNION context;
    public Guid* reserved;
    public ulong filterId;
    public FWP_VALUE0 effectiveWeight;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct FWPM_SESSION0
{
    public Guid sessionKey;
    public FWPM_DISPLAY_DATA0 displayData;
    public uint flags;
    public uint txnWaitTimeoutInMSec;
    public uint processId;
    public void* sid;
    public char* username;
    public int kernelMode;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct FWPM_SUBLAYER0
{
    public Guid subLayerKey;
    public FWPM_DISPLAY_DATA0 displayData;
    public uint flags;
    public Guid* providerKey;
    public FWP_BYTE_BLOB providerData;
    public ushort weight;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct FWPM_PROVIDER0
{
    public Guid providerKey;
    public FWPM_DISPLAY_DATA0 displayData;
    public uint flags;
    public FWP_BYTE_BLOB providerData;
    public char* serviceName;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct FWPM_LAYER0
{
    public Guid layerKey;
    public FWPM_DISPLAY_DATA0 displayData;
    public uint flags;
    public uint numFields;
    public void* field;
    public Guid defaultSubLayerKey;
    public ushort layerId;
}
