using System.Text.Json.Nodes;

namespace Wfpu.Config;

/// <summary>
/// <see cref="ConfigOps"/> on the JSON documents themselves, for apply: merge and remove must store the
/// effective config, and editing the stored JSON keeps every value as it was written. Both inputs must
/// already have passed <see cref="ConfigParser"/>. ComposeTests holds the two implementations equal.
/// <para>Composing is idempotent: merging a file twice, or removing absent items, leaves the text alone.</para>
/// </summary>
public static class ConfigJson
{
    /// <summary>merge: base ⊕ file. Items are replaced as a whole.</summary>
    private static JsonObject Parse(string json) =>
        JsonNode.Parse(json, documentOptions: new() { CommentHandling = System.Text.Json.JsonCommentHandling.Skip })!.AsObject();

    public static string Merge(string baseJson, string fileJson)
    {
        var b = Parse(baseJson);
        var f = Parse(fileJson);

        foreach (var key in new[] { "name", "description", "persistence", "firewall", "audit", "capture" })
            Set(b, f, key);
        foreach (var key in new[] { "interfaces", "addressSets", "macSets", "programs", "link" })
            if (f[key] is JsonObject map)
                foreach (var (name, _) in map) Set(Child(b, key), map, name);
        if (f["defaults"] is JsonObject defaults)
            foreach (var key in new[] { "wfp", "firewall" }) Set(() => Child(b, "defaults"), defaults, key);
        if (f["wsl"] is JsonObject wsl)
            foreach (var key in new[] { "vmCreatorId", "hyperv", "wslconfig" }) Set(() => Child(b, "wsl"), wsl, key);
        if (f["wlan"] is JsonObject wlan)
        {
            Set(() => Child(b, "wlan"), wlan, "denyAllOthers");
            foreach (var key in new[] { "allow", "block" })
                if (wlan[key] is JsonArray add)
                {
                    var list = List(Child(b, "wlan"), key);
                    foreach (var s in add.Select(x => (string)x!).Where(s => list.All(x => (string)x! != s)))
                        list.Add((JsonNode)s);
                }
        }
        if (f["rules"] is JsonArray rules) MergeById(List(b, "rules"), rules);
        if (f["hosts"] is JsonArray hosts) MergeHosts(List(b, "hosts"), hosts);
        if (f["host"] is JsonObject host)
        {
            if (host["registry"] is JsonArray registry) MergeById(List(Child(b, "host"), "registry"), registry);
            if (host["bindings"] is JsonObject bindings)
                foreach (var (iface, lists) in bindings)
                    foreach (var (key, other) in new[] { ("disable", "enable"), ("enable", "disable") })
                        foreach (var comp in Strings(lists?[key]))
                        {
                            var target = Child(Child(Child(b, "host"), "bindings"), iface);
                            RemoveStrings(target[other] as JsonArray, s => s == comp);
                            var list = List(target, key);
                            if (list.All(x => (string)x! != comp)) list.Add((JsonNode)comp);
                        }
        }
        // "apply" says how the file is applied; it is not part of what is applied, so it is never copied.
        return b.ToJsonString();
    }

    /// <summary>remove: base ∖ keys(file).</summary>
    public static string Remove(string baseJson, RemoveSpec r)
    {
        var b = Parse(baseJson);

        foreach (var path in r.Singletons)
        {
            var parts = path.Split('.');
            if (parts.Length == 1) b.Remove(parts[0]);
            else (b[parts[0]] as JsonObject)?.Remove(parts[1]);
        }
        foreach (var (section, keys) in new[]
                 {
                     ("interfaces", r.Interfaces), ("addressSets", r.AddressSets), ("macSets", r.MacSets),
                     ("programs", r.Programs), ("link", r.Link),
                 })
            foreach (var k in keys) (b[section] as JsonObject)?.Remove(k);

        RemoveById(b["rules"] as JsonArray, r.Rules);
        RemoveStrings(b["wlan"]?["allow"] as JsonArray, r.WlanAllow.Contains);
        RemoveStrings(b["wlan"]?["block"] as JsonArray, r.WlanBlock.Contains);
        if (b["hosts"] is JsonArray hosts)
        {
            var gone = r.Hosts.ToHashSet(StringComparer.OrdinalIgnoreCase);
            foreach (var entry in hosts.ToList())
            {
                var names = entry!["names"]!.AsArray();
                RemoveStrings(names, gone.Contains);
                if (names.Count == 0) hosts.Remove(entry);
            }
        }
        RemoveById(b["host"]?["registry"] as JsonArray, r.Registry);
        if (b["host"]?["bindings"] is JsonObject bindings)
            foreach (var key in r.Bindings)
                if (key.Component == "*") bindings.Remove(key.Interface);
                else
                    foreach (var list in new[] { "disable", "enable" })
                        RemoveStrings(bindings[key.Interface]?[list] as JsonArray, s => s == key.Component);
        return b.ToJsonString();
    }

    private static void Set(JsonObject target, JsonObject from, string key) => Set(() => target, from, key);

    private static void Set(Func<JsonObject> target, JsonObject from, string key)
    {
        if (from[key] is { } v) target()[key] = v.DeepClone();
    }

    private static JsonObject Child(JsonObject parent, string key)
    {
        if (parent[key] is not JsonObject o) parent[key] = o = [];
        return o;
    }

    private static JsonArray List(JsonObject parent, string key)
    {
        if (parent[key] is not JsonArray a) parent[key] = a = [];
        return a;
    }

    private static IEnumerable<string> Strings(JsonNode? array) => (array as JsonArray)?.Select(x => (string)x!) ?? [];

    private static void RemoveStrings(JsonArray? array, Func<string, bool> match)
    {
        if (array is null) return;
        for (int i = array.Count - 1; i >= 0; i--)
            if (match((string)array[i]!)) array.RemoveAt(i);
    }

    private static void MergeById(JsonArray target, JsonArray from)
    {
        foreach (var item in from)
        {
            string id = (string)item!["id"]!;
            int i = 0;
            while (i < target.Count && (string)target[i]!["id"]! != id) i++;
            if (i < target.Count) target[i] = item.DeepClone();
            else target.Add(item.DeepClone());
        }
    }

    private static void RemoveById(JsonArray? array, IReadOnlySet<string> ids)
    {
        if (array is null) return;
        for (int i = array.Count - 1; i >= 0; i--)
            if (ids.Contains((string)array[i]!["id"]!)) array.RemoveAt(i);
    }

    /// <summary>Pins are keyed by name: a name already pinned to the same address is left where it is.</summary>
    private static void MergeHosts(JsonArray target, JsonArray from)
    {
        foreach (var entry in from)
        {
            string address = (string)entry!["address"]!;
            foreach (var name in Strings(entry["names"]))
            {
                bool Is(string s) => string.Equals(s, name, StringComparison.OrdinalIgnoreCase);
                var current = target.FirstOrDefault(e => Strings(e!["names"]).Any(Is));
                if (current is not null)
                {
                    if ((string)current["address"]! == address) continue;
                    RemoveStrings(current["names"]!.AsArray(), Is);
                    if (current["names"]!.AsArray().Count == 0) target.Remove(current);
                }
                var home = target.FirstOrDefault(e => (string)e!["address"]! == address);
                if (home is null) target.Add((JsonNode)new JsonObject { ["address"] = address, ["names"] = new JsonArray((JsonNode)name) });
                else home["names"]!.AsArray().Add((JsonNode)name);
            }
        }
    }
}
