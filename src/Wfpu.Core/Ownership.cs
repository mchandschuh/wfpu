namespace Wfpu;

/// <summary>
/// Fixed identities for objects wfpu owns (.docs/cli/04-implementation-notes.md, "Ownership markers").
/// Chosen once on 2026-12-15. NEVER change these: they are how wfpu recognises its own objects
/// after a reboot, and how it avoids touching anything it doesn't own.
/// </summary>
public static class Ownership
{
    /// <summary>Namespace for deterministic UUIDv5 filter keys.</summary>
    public static readonly Guid NsWfpu = new("59d40abd-dc17-43d4-8d3e-32ec19938397");

    public static readonly Guid ProviderKey = new("d3542f5d-0573-4f7c-b7b1-0e34be7c89d3");
    public static readonly Guid SublayerLink = new("d3bb48d3-482a-44bf-a66f-dc7c7259e043");
    public static readonly Guid SublayerGuard = new("04c61390-f4c5-4892-981c-1e79dae1d6f1");
    public static readonly Guid SublayerDeny = new("026dce6a-ea17-4bcb-a1d5-7e52326a698b");

    /// <summary>
    /// Requested sublayer weights. BFE moves a sublayer to the next free weight when the requested one
    /// is taken (F#24), so plan and test never compare weights; query reports the actual one. Block
    /// arbitration does not depend on them (no permit uses CLEAR_ACTION_RIGHT).
    /// </summary>
    public static ushort RequestedSublayerWeight(Guid key) =>
        key == SublayerLink ? (ushort)0x8100 : key == SublayerGuard ? (ushort)0x8101 : key == SublayerDeny ? (ushort)0x8102 : (ushort)0;

    public const string FirewallGroup = "wfpu";
    public const string RulePrefix = "NA-";
    public const string HostsTag = "# wfpu";

    public static string? SublayerName(Guid key) =>
        key == SublayerLink ? "wfpu-link"
        : key == SublayerGuard ? "wfpu-guard"
        : key == SublayerDeny ? "wfpu-deny"
        : null;
}
