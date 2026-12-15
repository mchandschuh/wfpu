using Wfpu.Native;

namespace Wfpu.Readers;

public sealed record WlanInterface(Guid Guid, string Description, string State, string? Ssid, string? Bssid, string? Profile, uint? SignalQuality);

/// <summary>One WLAN filter entry. <c>List</c> is gp-permit, gp-deny, user-permit or user-deny. An empty SSID on a deny list means deny-all.</summary>
public sealed record WlanFilter(string List, string Ssid, string BssType);

public sealed record WlanProfile(Guid InterfaceGuid, string Name, uint Flags);

public sealed record WlanSnapshot(IReadOnlyList<WlanInterface> Interfaces, IReadOnlyList<WlanFilter> Filters, IReadOnlyList<WlanProfile> Profiles, string? Error);

/// <summary>Reads WLAN state through wlanapi.dll (no elevation needed).</summary>
public static class WlanReader
{
    public static WlanSnapshot Read() => Wlan.Read();
}
