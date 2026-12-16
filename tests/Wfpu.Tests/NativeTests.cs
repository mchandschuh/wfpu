using System.Reflection;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using Wfpu.Native;
using Wfpu.Readers;

namespace Wfpu.Tests;

/// <summary>Struct sizes/offsets for 64-bit, hand-computed from Windows SDK 10.0.26100 fwpmtypes.h.</summary>
public class LayoutTests
{
    private static int Off<T>(string field) => (int)Marshal.OffsetOf<T>(field);

    [Fact]
    public unsafe void ValueAndCondition()
    {
        Assert.Equal(16, sizeof(FWP_VALUE0));
        Assert.Equal(32, sizeof(FWP_RANGE0));
        Assert.Equal(40, sizeof(FWPM_FILTER_CONDITION0));
        Assert.Equal(24, Off<FWPM_FILTER_CONDITION0>(nameof(FWPM_FILTER_CONDITION0.conditionValue)));
        Assert.Equal(20, sizeof(FWPM_ACTION0));
        Assert.Equal(16, sizeof(FWPM_DISPLAY_DATA0));
        Assert.Equal(16, sizeof(FWP_BYTE_BLOB));
    }

    [Fact]
    public unsafe void Filter()
    {
        Assert.Equal(200, sizeof(FWPM_FILTER0));
        Assert.Equal(16, Off<FWPM_FILTER0>(nameof(FWPM_FILTER0.displayData)));
        Assert.Equal(32, Off<FWPM_FILTER0>(nameof(FWPM_FILTER0.flags)));
        Assert.Equal(40, Off<FWPM_FILTER0>(nameof(FWPM_FILTER0.providerKey)));
        Assert.Equal(48, Off<FWPM_FILTER0>(nameof(FWPM_FILTER0.providerData)));
        Assert.Equal(64, Off<FWPM_FILTER0>(nameof(FWPM_FILTER0.layerKey)));
        Assert.Equal(80, Off<FWPM_FILTER0>(nameof(FWPM_FILTER0.subLayerKey)));
        Assert.Equal(96, Off<FWPM_FILTER0>(nameof(FWPM_FILTER0.weight)));
        Assert.Equal(112, Off<FWPM_FILTER0>(nameof(FWPM_FILTER0.numFilterConditions)));
        Assert.Equal(120, Off<FWPM_FILTER0>(nameof(FWPM_FILTER0.filterCondition)));
        Assert.Equal(128, Off<FWPM_FILTER0>(nameof(FWPM_FILTER0.action)));
        Assert.Equal(152, Off<FWPM_FILTER0>(nameof(FWPM_FILTER0.context)));
        Assert.Equal(168, Off<FWPM_FILTER0>(nameof(FWPM_FILTER0.reserved)));
        Assert.Equal(176, Off<FWPM_FILTER0>(nameof(FWPM_FILTER0.filterId)));
        Assert.Equal(184, Off<FWPM_FILTER0>(nameof(FWPM_FILTER0.effectiveWeight)));
    }

    [Fact]
    public unsafe void SessionSublayerProviderLayer()
    {
        Assert.Equal(72, sizeof(FWPM_SESSION0));
        Assert.Equal(40, Off<FWPM_SESSION0>(nameof(FWPM_SESSION0.processId)));
        Assert.Equal(48, Off<FWPM_SESSION0>(nameof(FWPM_SESSION0.sid)));
        Assert.Equal(56, Off<FWPM_SESSION0>(nameof(FWPM_SESSION0.username)));
        Assert.Equal(64, Off<FWPM_SESSION0>(nameof(FWPM_SESSION0.kernelMode)));

        Assert.Equal(72, sizeof(FWPM_SUBLAYER0));
        Assert.Equal(64, Off<FWPM_SUBLAYER0>(nameof(FWPM_SUBLAYER0.weight)));

        Assert.Equal(64, sizeof(FWPM_PROVIDER0));
        Assert.Equal(56, Off<FWPM_PROVIDER0>(nameof(FWPM_PROVIDER0.serviceName)));

        Assert.Equal(72, sizeof(FWPM_LAYER0));
        Assert.Equal(64, Off<FWPM_LAYER0>(nameof(FWPM_LAYER0.layerId)));
    }
}

/// <summary>
/// The query build must never be able to change WFP/network state. Every native import must be
/// on this allowlist of read/enumerate/free functions. Adding a state-changing import (for the
/// future apply command) must be a deliberate change to this test.
/// </summary>
public class NativeSafetyTests
{
    private static readonly Regex ReadOnly = new(
        "^(Fwpm(EngineOpen0|EngineClose0|FreeMemory0|(Filter|Session|SubLayer|Provider|Layer)(CreateEnumHandle0|Enum0|DestroyEnumHandle0))" +
        "|GetIpNetTable2|FreeMibTable|ConvertInterfaceGuidToLuid" +
        "|Wlan(OpenHandle|CloseHandle|FreeMemory|EnumInterfaces|QueryInterface|GetFilterList|GetProfileList)" +
        "|AuditQuerySystemPolicy|AuditFree)$");

    private static List<(Type Type, string Name)> Imports(Assembly asm) => asm.GetTypes()
        .SelectMany(t => t.GetMethods(BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly))
        .Where(m => m.GetCustomAttribute<DllImportAttribute>() is not null || m.GetCustomAttribute<LibraryImportAttribute>() is not null)
        .Select(m => (m.DeclaringType!, m.Name))
        .ToList();

    [Fact]
    public void EverythingOutsideFwpmWriteIsReadOnly()
    {
        var imports = Imports(typeof(Fwpm).Assembly).Where(i => i.Type != typeof(FwpmWrite)).ToList();
        Assert.NotEmpty(imports);
        Assert.All(imports, i => Assert.Matches(ReadOnly, i.Name));
    }

    // The complete set of WFP state changes wfpu can make. Adding to it is a reviewed decision.
    private static readonly string[] WriteImports =
    [
        "FwpmTransactionBegin0", "FwpmTransactionCommit0", "FwpmTransactionAbort0",
        "FwpmProviderAdd0", "FwpmProviderDeleteByKey0",
        "FwpmSubLayerAdd0", "FwpmSubLayerDeleteByKey0",
        "FwpmFilterAdd0", "FwpmFilterDeleteByKey0",
    ];

    [Fact]
    public void FwpmWriteHasExactlyTheReviewedImports()
    {
        var imports = Imports(typeof(Fwpm).Assembly).Where(i => i.Type == typeof(FwpmWrite)).Select(i => i.Name).Order(StringComparer.Ordinal);
        Assert.Equal(WriteImports.Order(StringComparer.Ordinal), imports);
    }

    [Fact]
    public void TheCliHasNoNativeImports() => Assert.Empty(Imports(typeof(Wfpu.Cli.Program).Assembly));

    // The boot-readiness probe adds objects, but only inside a transaction it always aborts. It must
    // not be able to commit, delete or change anything, so it has no such imports.
    private static readonly Regex ProbeAllowed = new(
        "^Fwpm(Transaction(Begin0|Abort0)|(Provider|SubLayer|Filter)(Add0|GetByKey0))$");

    [Fact]
    public void BootProbeCanOnlyAddInsideAnAbortedTransaction()
    {
        var imports = Assembly.Load("wfpu-bootprobe").GetTypes()
            .SelectMany(t => t.GetMethods(BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly))
            .Where(m => m.GetCustomAttribute<DllImportAttribute>() is not null || m.GetCustomAttribute<LibraryImportAttribute>() is not null)
            .Select(m => m.Name)
            .ToList();
        Assert.Contains("FwpmTransactionAbort0", imports);
        Assert.All(imports, name => Assert.Matches(ProbeAllowed, name));
    }

    [Fact]
    public void HyperVScriptUsesOnlyGetCmdlets()
    {
        var script = (string)typeof(HyperVReader).GetField("Script", BindingFlags.NonPublic | BindingFlags.Static)!.GetValue(null)!;
        var verbs = Regex.Matches(script, @"\b([A-Z][a-z]+)-NetFirewall\w+").Select(m => m.Groups[1].Value).Distinct();
        Assert.All(verbs, v => Assert.Equal("Get", v));
    }
}

public class WfpNamesTests
{
    [Theory]
    [InlineData("d4220bd3-62ce-4f08-ae88-b56e8526df50", "INBOUND_MAC_FRAME_NATIVE")]
    [InlineData("94c44912-9d6f-4ebf-b995-05ab8a088d1b", "OUTBOUND_MAC_FRAME_NATIVE")]
    [InlineData("effb7edb-0055-4f9a-a231-4ff8131ad191", "INBOUND_MAC_FRAME_ETHERNET")]
    [InlineData("694673bc-d6db-4870-adee-0acdbdb7f4b2", "OUTBOUND_MAC_FRAME_ETHERNET")]
    [InlineData("c86fd1bf-21cd-497e-a0bb-17425c885c58", "INBOUND_IPPACKET_V4")]
    [InlineData("1e5c9fae-8a84-4135-a331-950b54229ecd", "OUTBOUND_IPPACKET_V4")]
    [InlineData("5926dfc8-e3cf-4426-a283-dc393f5d0f9d", "INBOUND_TRANSPORT_V4")]
    [InlineData("09e61aea-d214-46e2-9b21-b26b0b2f28c8", "OUTBOUND_TRANSPORT_V4")]
    public void Layers(string guid, string name) => Assert.Equal(name, WfpFormat.LayerName(new Guid(guid)));

    [Theory]
    [InlineData("667fd755-d695-434a-8af5-d3835a1259bc", "INTERFACE_INDEX")]
    [InlineData("fd08948d-a219-4d52-bb98-1a5540ee7b4e", "ETHER_TYPE")]
    [InlineData("b235ae9a-1d64-49b8-a44c-5ff3d9095045", "IP_REMOTE_ADDRESS")]
    [InlineData("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7", "IP_PROTOCOL")]
    [InlineData("0c1ba1af-5765-453f-af22-a8f791ac775b", "IP_LOCAL_PORT")]
    [InlineData("c35a604d-d22b-4e1a-91b4-68f674ee674b", "IP_REMOTE_PORT")]
    public void Conditions(string guid, string name) => Assert.Equal(name, WfpFormat.ConditionName(new Guid(guid)));

    [Fact]
    public void UnknownGuidFallsBackToGuidText()
    {
        var g = Guid.NewGuid();
        Assert.Equal(g.ToString(), WfpFormat.LayerName(g));
    }
}
