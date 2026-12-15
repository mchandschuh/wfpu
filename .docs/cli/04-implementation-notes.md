# 04: Implementation notes

Guidance for whoever builds `wfpu`. It isn't user-facing.

## Platform

- **Language: C# (decided 2026-12-15).** Target Windows 11 **ARM64** (also x64). The machine has the
  **.NET SDK 10.0.401 (win-arm64)**; the projects target `net10.0-windows`.
- **Packaging (verified 2026-12-15):** offline, only a **framework-dependent** build works
  (`dotnet publish src\Wfpu.Cli -c Release -o out\wfpu`, using the installed .NET 10 runtime).
  `dotnet pack src\Wfpu.Core` also works offline (library `.nupkg` for other applications).
  Self-contained and single-file publishing need runtime packs (`Microsoft.NETCore.App.Runtime.win-arm64`,
  plus the AspNetCore/WindowsDesktop ones the SDK pulls in for a RID-specific restore) that are not in
  the cache. Sideload them if a self-contained build is ever needed.
- **Repository build setup:** `global.json` (SDK 10.0.401, latestFeature), `nuget.config` (`<clear/>`,
  local cache only). Two assemblies: `Wfpu.Core` (library, no third-party dependencies) and
  `Wfpu.Cli` (`wfpu.exe`, System.CommandLine), see [07-library-and-json.md](07-library-and-json.md).
  `Directory.Build.props` (nullable, warnings as errors, unsafe allowed,
  `RestorePackagesWithLockFile`), committed `packages.lock.json` files (exact versions and hashes).
- **Offline build constraint:** NuGet restore can only use `%USERPROFILE%\.nuget\packages`. Already
  cached: `System.CommandLine` 2.0.10, xUnit (+ VS runner), NUnit, `Microsoft.NET.Test.Sdk`,
  `Newtonsoft.Json`. **Not** cached: `JsonSchema.Net` (only its `Json.More.Net`/`JsonPointer.Net`
  dependencies). So either stage that package by hand, or hand-write validation with
  `System.Text.Json` (BCL), which is preferred. Treat every new dependency as something to
  sideload deliberately.
- The P/Invoke layouts are compiled once into the library (no `Add-Type` in long-lived shells, F#14),
  and checked by size/offset unit tests against the SDK headers.
- Needs UINT64/pointer-backed `FWP_VALUE0` support (which a minimal hand-written helper typically omits) for:
  `FWP_V4_ADDR_MASK` (CIDR), `FWP_UINT64` weights, `IP_LOCAL_INTERFACE` (LUID), and
  `FWP_BYTE_BLOB` (app IDs, later), `FWP_BYTE_ARRAY6` (MAC addresses for `remoteMac`), and
  `FWP_RANGE0` (address ranges).

## Ownership markers

| Surface | Marker | Notes |
|---|---|---|
| WFP | Provider `wfpu` with a **fixed GUID** (persistent provider), sublayers `wfpu-link`, `wfpu-guard` and `wfpu-deny` (deny rules) with fixed GUIDs, every filter's `providerKey` = wfpu, names prefixed `wfpu ` | Owned = `providerKey == wfpu`. Persistent filters can be found again after a reboot |
| Firewall | `Group = "wfpu"` (configurable), `Name = "NA-<rule id>"` | Fixes the naming mismatch in F#11 |
| Hyper-V firewall rules | `Name = "NA-<rule id>"`, recorded in the ledger (Hyper-V rules have no group) | Only `NA-*` rules that are also in the ledger count as owned |
| `.wslconfig` | Managed keys recorded in the ledger, with their previous values | Other keys and sections are never touched |
| hosts | Trailing comment `# wfpu` on each line | Untagged lines are foreign |
| WLAN, bindings, registry, audit, capture task | Can't be tagged → **ledger** | The task is named `wfpu-capture` |

**Fixed identities (chosen 2026-12-15, in `src/Wfpu.Core/Ownership.cs`; never change them):**

| Constant | GUID |
|---|---|
| `NS_WFPU` (UUIDv5 namespace for filter keys) | `59d40abd-dc17-43d4-8d3e-32ec19938397` |
| Provider `wfpu` | `d3542f5d-0573-4f7c-b7b1-0e34be7c89d3` |
| Sublayer `wfpu-link` | `d3bb48d3-482a-44bf-a66f-dc7c7259e043` |
| Sublayer `wfpu-guard` | `04c61390-f4c5-4892-981c-1e79dae1d6f1` |
| Sublayer `wfpu-deny` | `026dce6a-ea17-4bcb-a1d5-7e52326a698b` |

## Deterministic keys

`filterKey = UUIDv5(NS_WFPU, "<scope>/<section>/<item-key>/<component>")`, where component is,
for example, `ip-out`, `tp-in#2` (the index within the expanded address set), or `link-in-permit-0x0806`.

Consequences:
- Re-applying an unchanged config is a no-op. The keys match, so the plan reports "unchanged".
- An update is detected by comparing the compiled filter content (layer, conditions, action,
  weight) against the live filter with the same key.
- The access-matrix `SOURCE` column comes from decoding the key back to the item, via the ledger's
  key→item map.

`NS_WFPU`, the provider GUID and the sublayer GUIDs are fixed constants. Choose them once in v1
and never change them.

Requested sublayer weights (`Ownership.RequestedSublayerWeight`): `wfpu-link` 0x8100, `wfpu-guard` 0x8101,
`wfpu-deny` 0x8102. Block arbitration doesn't depend on them, because no permit uses `CLEAR_ACTION_RIGHT`.
Filter names and descriptions carry the item and component (`wfpu rules.claude-https ip-out/160.79.104.10`). The compiler's
exact output is documented in [08-validate-plan-test.md](08-validate-plan-test.md#what-compiles-to-what).

**Sublayer weights aren't fixed.** BFE moves a new sublayer to the next free weight when the requested one is
taken (F#24). `plan` and `test` compare the *requested* weight from config, and `query` reports the actual one.
Before adding filters, `apply` must also check that the transaction actually opened (F#23).

## Reproducible identity

Everything `wfpu` creates must come out the same on every apply, every reboot and every machine
that has the same adapters. Nothing in a key, a name or a compared property may depend on a
number the system hands out at run time:

| Volatile identifier | Why it changes | What `wfpu` uses instead |
|---|---|---|
| ifIndex | Re-assigned when an adapter is disabled/re-enabled, a driver is reinstalled, or adapters enumerate in another order at boot | **Adapter LUID** (`FWPM_CONDITION_IP_LOCAL_INTERFACE`, which `FWPM_CONDITION_INTERFACE` aliases in fwpmu.h). The LUID is derived from the adapter GUID with `ConvertInterfaceGuidToLuid` (pure conversion, no state) and is persistent. In props and signatures an interface condition is written `INTERFACE=={adapter-guid}` |
| Filter ID | Assigned by BFE per add; differs after every re-apply | The filter **key**, UUIDv5 of scope/section/item/component |
| Position in a list (`#1`, `#2`) | Changes when a set is reordered or extended | **Content-based components**: `ip-out/160.79.104.10`, `tp-in/192.168.50.0/24` |
| Sublayer weight | BFE bumps it on collision (F#24) | Never compared; only the requested weight is recorded |

When reading the machine, a live condition on `INTERFACE_INDEX` (ifIndex) or `IP_LOCAL_INTERFACE`
(LUID) is translated to `INTERFACE=={guid}` through the current adapter list (`InterfaceMap`). So
a hand-made filter that names Wi-Fi by ifIndex and a `wfpu` filter that names it by LUID compare equal,
and an ifIndex reshuffle after reboot is not drift.

**Matching by function.** If a desired object's key is not on the machine, `plan` looks for a
*managed* object of the same kind with the same content (signature and every compared property).
If one exists (an older key scheme, or a filter someone added by hand under the wfpu provider), it
is reported `unchanged` with `matched by function: live …`, and it is not deleted. Foreign objects
with the same content are reported as `replaces` on the create, as before.

## Applied state: what is applied, read back from the machine

`apply` records what it applied in **two** places. Both hold the same JSON document:

1. **The `providerData` blob of the persistent `wfpu` WFP provider** (`FWPM_PROVIDER0.providerData`).
   This is the primary copy. It lives in BFE's own store next to the filters it describes, survives
   reboots, needs no file system ACL design, and disappears with the provider. So the record of
   "what is applied" can't outlive the objects, and `wfpu query applied` reads it with the same
   API call that lists the providers.
2. `%ProgramData%\wfpu\ledger.json` (ACL: SYSTEM + Administrators). This is the fallback: it covers
   configs with no WFP objects and reads without elevation.

`plan --mode merge|remove` takes its base from the provider data first, then the file, then
`--base`. `query applied` shows the source, time, mode, tool version, config name and hash (and
whether the hash still matches the stored config), plus a count of the wfpu-marked objects actually
present (WFP filters by persistence, sublayers, firewall rules in the rule group, managed hosts pins).

### Document format

```json
{
  "format": 1,
  "applied": { "at": "2026-01-01T12:00:00Z", "mode": "replace", "tool": "wfpu 1.0.0", "sha256": "…", "config": { "schemaVersion": 1, "name": "claude-only", "…": "…" } },
  "objects": { "<filterKey or object id>": { "kind": "wfp-filter", "scope": "wfp", "item": "rules.claude-https", "component": "ip-out/160.79.104.0/23" } },
  "previous": {
    "registry": { "wcm-bad-state-tracking-off": { "existed": false } },
    "bindings": { "wifi/ms_lldp": true },
    "firewall": { "disabledForeignRules": ["<rule Name>", "…"], "profiles": { "public": { "in": "NotConfigured", "out": "NotConfigured" } } },
    "wlan": { "preexisting": [] }
  },
  "interfaces": { "wifi": { "guid": "0a1b2c3d-…" } }
}
```

`interfaces` records the adapter GUID only: the LUID is derived from it, and the ifIndex is
deliberately not stored (see Reproducible identity).

The plan reader ([08](08-validate-plan-test.md#applied-state-format-read-here-written-by-apply)) reads `applied.config` (the base
for merge/remove), `applied.at/mode/tool/sha256`, and the `kind` of every `objects` entry.

The file is a cache of the provider copy. **The live system is the source of truth** for anything
with a marker. If the record and the markers disagree, `query applied` and `query summary` warn, and
`wfpu ledger rebuild` reconciles from the markers.

## API mapping

| Concern | API |
|---|---|
| WFP names | `tools/gen-wfp-names.mjs` generates `WfpNames.g.cs` (97 layers, 138 conditions, 18 sublayers, 11 providers, 51 callouts) from SDK 10.0.26100 `fwpmu.h`. Never type WFP GUIDs by hand: one typed from memory in a test came out as `MAC_LOCAL_ADDRESS` instead of `MAC_REMOTE_ADDRESS` |
| Engine, transactions, filters, sublayers, provider | `FwpmEngineOpen0`, `FwpmTransactionBegin0/Commit0/Abort0`, `FwpmProviderAdd0`, `FwpmSubLayerAdd0`, `FwpmFilterAdd0/DeleteByKey0`, `FwpmFilterCreateEnumHandle0`/`FwpmFilterEnum0` |
| Sessions owning dynamic filters (`query sessions`) | `FwpmSessionCreateEnumHandle0`/`FwpmSessionEnum0` (PID, user). **Implemented.** `FWPM_FILTER0` has no session field and no enum template filters by session, so filters can't be joined to sessions. The view lists dynamic sessions as candidate owners |
| Firewall | `INetFwPolicy2` COM (works without PowerShell) or the `MSFT_NetFirewallRule` CIM classes. **Implemented (read)** with late-bound IDispatch on `HNetCfg.FwPolicy2` (no package, no elevation, about 0.1 s for 525 rules). It reads the local store; COM exposes the display name, not the rule's unique `Name` |
| Hyper-V firewall (**read/write, v1**) | `MSFT_NetFirewallHyperVVMSetting` / `MSFT_NetFirewallHyperVRule` CIM classes (same as `Set-NetFirewallHyperVVMSetting`, `New-NetFirewallHyperVRule`). **Read implemented** by running the in-box `Get-NetFirewallHyperV*` cmdlets in `powershell.exe` (`-EncodedCommand`, JSON out). No CIM/WMI NuGet package is cached, and late-bound `WbemScripting` returns empty properties for these CDXML classes. Side effect: the PowerShell transcription policy writes a transcript for each run. A unit test asserts that the script uses only `Get-` cmdlets |
| MAC pinning | `FWPM_LAYER_{IN,OUT}BOUND_MAC_FRAME_ETHERNET` with `FWPM_CONDITION_MAC_REMOTE_ADDRESS` (`FWP_BYTE_ARRAY6_TYPE`, matched against the frame's source MAC inbound and destination MAC outbound) plus `FWPM_CONDITION_ETHER_TYPE` |
| Gateway MAC discovery (`query interfaces`) | `GetIpNetTable2` for the default gateway. **Implemented** |
| WSL config | `%USERPROFILE%\\.wslconfig` INI edit (of the interactive user, not SYSTEM); `wsl.exe --shutdown` only with `--restart-wsl` |
| Deny rules (WFP) | Block filters in sublayer `wfpu-deny`. Because no permit uses `CLEAR_ACTION_RIGHT`, they override `wfpu-guard` permits regardless of weight |
| WLAN filters | `WlanSetFilterList` / `WlanGetFilterList` (wlanapi.dll). **Read implemented**, with `WlanQueryInterface` (SSID/BSSID) and `WlanGetProfileList` |
| Bindings | `MSFT_NetAdapterBindingSettingData` CIM |
| Audit | `AuditQuerySystemPolicy` / `AuditSetSystemPolicy` (advapi32). **Read implemented** (needs elevation: error 1314 without it). The capture task is read through `Schedule.Service` COM |
| Drops | Security log query (5152/5157/5156/5158) via `EvtQuery` |
| Route lookup (`check` default interface) | `GetBestInterfaceEx` |

## Migrating from a hand-built dynamic session

A common starting point is a lockdown built by hand in a PowerShell session that opened a
*dynamic* WFP session: its filters vanish when that window closes. `wfpu` **can't delete them**,
because only the owning session can, and they are foreign to it (no provider key).

1. Write your config (start from [examples/home-lockdown.json](examples/home-lockdown.json) or [../../profiles/](../../profiles/)) and run `wfpu plan --mode replace`. Every hand-made filter with an equivalent shows up as `replaces`.
2. `wfpu apply <config> --mode replace --confirm-timeout 300`. The persistent wfpu
   filters are added **alongside** the dynamic ones. Both sets block by default, so arbitration
   gives the intersection, and nothing opens up.
3. `wfpu query sessions` shows the PowerShell process as the candidate owner of the provider-less filters. `wfpu query access` should show the same matrix.
4. Close the old PowerShell window, so BFE removes the dynamic filters.
   `wfpu test <config>` should exit 0. Then run `wfpu confirm`.
5. Hand-made firewall rules (GUID names, no group) are **foreign**. Under `firewall.builtinAllowRules: "disabled"`, step 2 *disables* them in safe-order
   step 1, then creates the `NA-<id>` rules in step 3.
   Claude and DHCP are blocked briefly between those steps. That fails closed, but expect an
   in-flight Claude request to fail. The disabled old rules are recorded in the ledger as
   "disabled foreign", so `remove-all` would re-enable them. Delete them by hand after step 4
   (and drop them from the ledger). An `adopt` command is out of scope for v1 (decision 2).

## Decisions

| # | Question | Decision |
|---|---|---|
| 1 | Program identity in WFP? | **One unified rule object** (`rules[]`: port / protocol / program / address, subnet or range → `allow` \| `deny`) is compiled into **every** layer that has to open or close (link, wfp, firewall, hyperv). Program identity stays enforced by the host firewall / Hyper-V firewall. The WFP packet and transport layers carry the address/port part. See [02-config-format.md](02-config-format.md#rules-unified-allowdeny-rules-the-core) |
| 2 | `adopt` command | **Skipped.** Not in v1. Migration disables and replaces the old hand-made rules |
| 3 | DHCP strategy | **No special DHCP mode.** DHCP flows are ordinary rules. **New:** rules can carry `remoteMac`, which additionally applies an Ethernet-layer MAC filter (anti-spoofing / rogue-AP defence) |
| 4 | IPv6 | **Tabled.** IPv6 stays blocked at L2 |
| 5 | WSL | **In v1.** New scopes `hyperv` and `wsl`; VM principals in `programs`; first end-to-end test is Claude Code inside WSL. See [05-wsl.md](05-wsl.md) |
| 6 | Language / distribution | **C#** (.NET 10, win-arm64), see Platform above. *Still open:* how signed builds get onto the offline machine and how they're updated |

## Open questions

1. **Distribution and updates** of the signed `wfpu.exe` on an offline machine (Decision 6).
2. **WSL unknowns W1–W6** ([05-wsl.md](05-wsl.md)), especially which WFP layers see NAT'd WSL egress.
3. **Deny rules with `remoteMac`** ("never talk to this MAC") are excluded from v1. Add a link-layer deny later?
4. **BSSID pinning:** WLAN filters are SSID-only, so an evil twin with the same SSID and key can still
   associate (MAC pinning of the gateway then blocks its IP traffic). Should `wfpu` also verify the
   connected BSSID against an allowlist and disconnect on mismatch? That would be a monitor, not a filter.
5. **Hyper-V write path for `apply`:** call the in-box `New-/Set-/Remove-NetFirewallHyperV*` cmdlets
   through PowerShell (as the read path does), or sideload `Microsoft.Management.Infrastructure` and use CIM directly?
6. **Boot-time filters:** see [../research/boot-time-filtering.md](../research/boot-time-filtering.md). The compiler emits four
   global blocks (IPv4/IPv6, in/out, loopback exempt). `plan`/`test` read them back with a boot-time enumeration;
   if BFE rejects that, they are `unknown` (not counted as partial) until the apply spike answers the open questions.
7. **Adapter bindings reader:** `Get-NetAdapterBinding` is CDXML-only (like the Hyper-V cmdlets), so `plan` reports
   bindings as `unknown`. Options: one more Get-only PowerShell read, or INetCfg COM.
