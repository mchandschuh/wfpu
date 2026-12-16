using System.Text.Json;
using Wfpu.Config;

namespace Wfpu.Tests;

/// <summary>ConfigJson (what apply stores) must agree with ConfigOps (what plan computes).</summary>
public sealed class ComposeTests
{
    private const string Base = """
        { "schemaVersion": 1,
          "addressSets": { "a": ["10.0.0.1"] },
          "programs": { "p": { "service": "Dhcp" } },
          "rules": [ { "id": "one", "action": "allow", "direction": "outbound", "interface": "*", "protocol": "tcp", "remote": "@a", "remotePort": 443 } ],
          "wsl": { "hyperv": { "outbound": "block" } },
          "wlan": { "allow": ["Home"], "denyAllOthers": true },
          "hosts": [ { "address": "10.0.0.1", "names": ["a.example", "b.example"] } ],
          "host": { "bindings": { "wifi": { "disable": ["ms_lldp", "ms_server"] } },
                    "registry": [ { "id": "r1", "path": "HKLM:\\SOFTWARE\\x", "name": "n", "type": "dword", "value": 1 } ] } }
        """;

    private const string Overlay = """
        { "schemaVersion": 1, "name": "x",
          "addressSets": { "a": ["10.0.0.2"], "b": ["10.0.0.3"] },
          "defaults": { "wfp": { "interfaces": ["*physical"] } },
          "rules": [ { "id": "one", "action": "deny", "direction": "outbound", "interface": "*", "protocol": "any", "remote": "@a" },
                     { "id": "two", "action": "allow", "direction": "outbound", "interface": "*", "protocol": "udp", "remote": "@b", "remotePort": 53 } ],
          "wlan": { "allow": ["Home", "Phone"], "block": ["Cafe"] },
          "hosts": [ { "address": "10.0.0.2", "names": ["B.example", "c.example"] } ],
          "host": { "bindings": { "wifi": { "enable": ["ms_server"] } },
                    "registry": [ { "id": "r1", "path": "HKLM:\\SOFTWARE\\x", "name": "n", "type": "dword", "value": 0 } ] } }
        """;

    private static WfpuConfig Parse(string json)
    {
        var p = ConfigParser.Parse(json, removeProfile: false);
        Assert.True(p.Ok, string.Join("; ", p.Diagnostics));
        return p.Config!;
    }

    /// <summary>Order-insensitive view of a config (records holding collections have no value equality).</summary>
    private static string Shape(WfpuConfig c)
    {
        static SortedDictionary<string, T> S<T>(IEnumerable<KeyValuePair<string, T>> d) =>
            new(d.ToDictionary(kv => kv.Key.ToLowerInvariant(), kv => kv.Value), StringComparer.Ordinal);
        return JsonSerializer.Serialize(new
        {
            c.Name, c.Description, c.Persistence, Interfaces = S(c.Interfaces), AddressSets = S(c.AddressSets), MacSets = S(c.MacSets),
            Programs = S(c.Programs), Link = S(c.Link), c.DefaultsWfp, c.DefaultsFirewall, c.Rules, c.Firewall, c.WslVmCreatorId,
            c.WslHyperV, c.WslConfig, c.WlanAllow, c.WlanBlock, c.WlanDenyAllOthers, Hosts = S(c.Hosts),
            Bindings = c.Bindings.Select(kv => $"{kv.Key}={kv.Value}").Order(StringComparer.Ordinal), Registry = S(c.Registry),
            c.Audit, c.Capture,
        });
    }

    [Fact]
    public void MergeAgreesWithConfigOpsAndIsIdempotent()
    {
        string once = ConfigJson.Merge(Base, Overlay);
        Assert.Equal(Shape(ConfigOps.Merge(Parse(Base), Parse(Overlay))), Shape(Parse(once)));
        Assert.Equal(once, ConfigJson.Merge(once, Overlay));
    }

    [Theory]
    [InlineData("""{ "schemaVersion": 1, "rules": [ { "id": "two" } ], "addressSets": { "b": null }, "wlan": { "allow": ["Phone"] } }""")]
    [InlineData("""{ "schemaVersion": 1, "hosts": [ { "names": ["A.EXAMPLE", "b.example", "c.example"] } ], "wsl": { "hyperv": null } }""")]
    [InlineData("""{ "schemaVersion": 1, "host": { "bindings": { "wifi": { "disable": ["ms_lldp"] } }, "registry": [ { "id": "r1" } ] } }""")]
    [InlineData("""{ "schemaVersion": 1, "host": { "bindings": { "wifi": null } }, "programs": { "p": null }, "defaults": { "wfp": null } }""")]
    public void RemoveAgreesWithConfigOps(string removeJson)
    {
        string merged = ConfigJson.Merge(Base, Overlay);
        var spec = ConfigParser.Parse(removeJson, removeProfile: true).Remove!;
        Assert.Equal(Shape(ConfigOps.Remove(Parse(merged), spec)), Shape(Parse(ConfigJson.Remove(merged, spec))));
    }

    [Fact]
    public void CommentsAreAcceptedAndNotRecorded()
    {
        string file = "// header\n{ \"schemaVersion\": 1, /* where @x is defined */ \"rules\": [] }";
        Assert.DoesNotContain("@x", Wfpu.Config.ConfigJson.Merge(file, file));
        Assert.DoesNotContain("header", Wfpu.Apply.AppliedRecord.Canonical(file));
    }
}
