# 02: Configuration file format

One JSON document (UTF-8; `//` and `/* */` comments are allowed, and are not kept in the applied record) describes the desired managed state. The formal schema is
[schema/wfpu.schema.json](schema/wfpu.schema.json). The full example
[examples/home-lockdown.json](examples/home-lockdown.json) uses every section; [../../profiles/](../../profiles/) has ready-to-use configs.

`wfpu validate <file>` checks the schema first, then the semantic rules listed
[at the end of this page](#semantic-validation).

## Top level

```jsonc
{
  "$schema": "./schema/wfpu.schema.json",
  "schemaVersion": 1,                 // required; the CLI refuses unknown major versions
  "name": "claude-only-offline",      // policy name, shown in query summary
  "description": "…",
  "persistence": { … },               // how WFP objects are stored
  "interfaces":  { … },               // named interface selectors
  "addressSets": { … },               // named IPv4 address / subnet / range sets
  "macSets":     { … },               // named MAC address sets (for MAC pinning)
  "programs":    { … },               // named principals: program path, service, or WSL VM
  "link":        { … },               // scope link: L2 EtherType policy per interface
  "defaults":    { … },               // scopes wfp + firewall: the deny baseline
  "rules":       [ … ],               // THE CORE: unified allow/deny rules (all scopes)
  "firewall":    { … },               // scope firewall: built-in-rule handling
  "wsl":         { … },               // scopes hyperv + wsl: WSL VM firewall and .wslconfig
  "wlan":        { … },               // scope wlan
  "hosts":       [ … ],               // scope hosts
  "host":        { … },               // scope host: bindings, registry
  "audit":       { … },               // scope audit
  "capture":     { … },               // scope capture
  "apply":       { … }                // how this file must be applied (not part of the state)
}
```

Every section is optional. A file may contain only a fragment, which is how merge and remove
files are written. Absent sections are **untouched** in `merge` and `remove`. In `replace`, absent
sections are emptied **only within the scopes being applied** (see [03-apply.md](03-apply.md)).

Paths may use `%ENV%` expansion (e.g. `%SystemRoot%`). References to named objects use `@name`,
e.g. `"remote": "@anthropic-api"`.

---

## `persistence`

```json
"persistence": { "mode": "persistent", "bootTimeBlock": true }
```

| Field | Values | Meaning |
|---|---|---|
| `mode` | `persistent` (default) \| `dynamic` | `persistent` = `FWPM_FILTER_FLAG_PERSISTENT` under the wfpu provider, survives reboot. `dynamic` = owned by the `wfpu` process (for experiments only; `apply` keeps running until Ctrl-C) |
| `bootTimeBlock` | bool, default `true` | Also install four global `FWPM_FILTER_FLAG_BOOTTIME` blocks (IPv4/IPv6, in/out, loopback exempt) when `defaults.wfp` blocks. They enforce from early boot until BFE loads the persistent filters ([research](../research/boot-time-filtering.md)) |

## `interfaces`

Named selectors, resolved to an adapter (GUID first, then alias, then description). Filters name the
adapter by its **LUID** (derived from the GUID), never the ifIndex, so re-enumeration and reboots don't
change them (F#4). Prefer `guid` for stability: aliases can be renamed. `"*physical"` in a rule or
`defaults.wfp` means every physical adapter, including disconnected ones.

```json
"interfaces": {
  "wifi": { "guid": "0a1b2c3d-0000-4000-8000-00000000f1f1", "alias": "Wi-Fi" }
}
```

| Field | Meaning |
|---|---|
| `guid` | Preferred, stable identity (`InterfaceGuid`) |
| `alias` | Fallback if `guid` is absent or not found. When both are present, a mismatch is a validation **warning** |
| `description` | Optional match on `InterfaceDescription` (wildcards allowed) |

Special names: `"*"` means any interface, and `"*physical"` means every physical adapter (F#5).

## `addressSets`

```json
"addressSets": {
  "anthropic-api":  ["160.79.104.10"],
  "dhcp-broadcast": ["255.255.255.255"],
  "dhcp-home":  ["192.168.1.1"],
  "dhcp-phone":     ["192.168.43.1"],
  "lab-subnet":     ["192.168.50.0/24"],
  "lab-printers":   ["192.168.50.200-192.168.50.210"]
}
```

| Form | Example | Compiles to (WFP) | Firewall |
|---|---|---|---|
| Single address | `160.79.104.10` | `FWP_UINT32` equal | address |
| Subnet (CIDR) | `192.168.50.0/24` | `FWP_V4_ADDR_MASK` | subnet |
| Range (inclusive) | `192.168.50.200-192.168.50.210` | `FWP_MATCH_RANGE` with `FWP_RANGE0` | range |

Sets are referenced as `@name`. Literal values can also be used inline.

> **Modelling tip:** use one set and one rule **per network** (`dhcp-home` /
> `dhcp-reply-home`, `dhcp-phone` / `dhcp-reply-phone`) rather than one shared set. Then
> retiring a network is a pure `remove` of its keys, with no need to rewrite a shared set.

## `macSets`

```json
"macSets": {
  "home-gateway": ["02-11-22-33-44-55"]
}
```

MAC addresses use `-` or `:` separators and are case-insensitive. They're used by a rule's
`remoteMac` (see [MAC pinning](#mac-pinning-remotemac)).

## `programs`: principals

```json
"programs": {
  "claude": { "path": "C:\\Program Files\\claude\\claude.exe", "requireSignature": "Anthropic" },
  "dhcp":   { "path": "%SystemRoot%\\System32\\svchost.exe", "service": "Dhcp" },
  "wsl":    { "vmCreatorId": "40E0AC32-46A5-438A-A0B2-2B479E8F2E90" }
}
```

| Field | Meaning |
|---|---|
| `path` | Executable path. Validation **fails** if the file doesn't exist (F#9) |
| `service` | Service short name. Compiles to the firewall `-Service` value |
| `requireSignature` | Optional. Apply refuses unless the binary's Authenticode signer subject contains this string |
| `vmCreatorId` | A **Hyper-V VM creator**: the WSL VM, not a single Linux process. Rules whose `program` is a VM principal compile to **Hyper-V firewall** rules instead of host firewall rules. It can't be combined with `path`, `service` or `requireSignature` |

## `rules`: unified allow/deny rules (the core)

Each rule says **"this traffic → allow | deny"** in one place, and `wfpu` compiles it into every
enforcement layer that has to agree. That is necessary because every layer is default-deny: an
allow at only one layer opens nothing, so a flow needs a matching hole in the filters **and** the
firewall.

```json
"rules": [
  {
    "id": "claude-https",
    "description": "Claude Code to the Anthropic API",
    "action": "allow",
    "direction": "outbound",
    "interface": "wifi",
    "program": "@claude",
    "protocol": "tcp",
    "remote": "@anthropic-api",
    "remotePort": 443,
    "remoteMac": "@home-gateway"
  },
  {
    "id": "no-lab-printers",
    "description": "Never talk to the lab printers, even if a broader allow covers them",
    "action": "deny",
    "direction": "outbound",
    "interface": "*",
    "protocol": "any",
    "remote": "@lab-printers"
  }
]
```

| Field | Required | Meaning |
|---|---|---|
| `id` | yes | Stable identifier, `^[a-z0-9][a-z0-9-]{0,62}$`, unique within `rules`. It identifies the rule for merge and remove |
| `action` | yes | `allow` \| `deny` |
| `direction` | yes | `outbound` \| `inbound` (who initiates). For UDP request/response pairs with different peers (e.g. DHCP broadcast out, unicast reply in), write two rules |
| `interface` | yes | Interface name, `"*"` or `"*physical"`. For WSL rules this is the **egress** interface (e.g. `wifi`) |
| `program` | no | `@program` reference or a literal path. If absent, the rule applies to any program |
| `protocol` | yes | `tcp` \| `udp` \| `icmp` \| `any` \| a number 0–255 |
| `remote` | yes | `@set`, a literal address / subnet / range, a list of these, or `"any"` |
| `remotePort`, `localPort` | no | Number, `"a-b"` range, or a list. Only valid for tcp/udp |
| `icmp` | no | `{ "type": 3, "code": 4 }`, only valid when `protocol` is `icmp` |
| `remoteMac` | no | `@macSet`, a MAC, or a list. **Allow rules only.** Adds an L2 MAC filter, see below |
| `returnTraffic` | no | Allow rules only. Default `true` for `outbound` TCP/UDP. Also generates the inbound WFP permits for replies, which the stateless packet and transport layers need. These are today's "Claude In" / "Claude HTTPS In". Firewalls are stateful and need no return rule |
| `enforce` | no | Override which layers the rule compiles to: a subset of `link`, `wfp`, `firewall`, `hyperv`. Default: every applicable layer (table below). Narrowing it is for debugging only; `validate` warns |
| `allowBroad` | no | Acknowledges a deliberately broad allow (see validation rule 7) |

### What a rule compiles to

| Layer | Allow rule | Deny rule |
|---|---|---|
| **link** (Ethernet MAC frames) | Only if `remoteMac` is set: adds the MACs to the interface's **L2 peer allowlist** | — (v1) |
| **wfp** (IPv4 packet + transport) | Permit filters in sublayer `wfpu-guard`, weight 15, on address/protocol/ports. Adds return-path permits if `returnTraffic` | Block filters in sublayer **`wfpu-deny`**, only if the rule has **no `program`** (see below) |
| **firewall** (host, per program) | Allow rule `NA-<id>`, group `wfpu`, with program/service/protocol/ports/addresses/interface | Block rule `NA-<id>` |
| **hyperv** (WSL VM) | Only when `program` is a VM principal: Hyper-V firewall allow rule `NA-<id>` for that VM creator, **instead of** a host firewall rule | Hyper-V block rule |

Program identity is enforced where Windows can see it: the host firewall (an ALE-layer WFP
filter, so per-process) and the Hyper-V firewall (per VM). The packet and transport filters see
addresses and ports but no process. That's why:

- an **allow** with a `program` opens the address/port hole at the WFP layer for everyone, and
  the firewall narrows it to the program;
- a **deny** with a `program` compiles **only** to the firewall or Hyper-V layer. Emitting a WFP
  block would block every program, not just the named one.

### Precedence: deny always wins

- **Default:** everything is blocked (`defaults`, `link`).
- **Allow** rules open holes. Every applicable layer must allow a flow.
- **Deny** rules close holes, **regardless of order or specificity**. WFP: a block in any sublayer
  overrides permits in others (no `CLEAR_ACTION_RIGHT` is ever used). Windows Firewall and the
  Hyper-V firewall: block rules override allow rules.

So "allow 192.168.50.0/24, deny 192.168.50.200-210" means the subnet is reachable except that
range. There is no rule ordering to get wrong.

### MAC pinning (`remoteMac`)

`remoteMac` lists the **on-link peer** the traffic must be exchanged with. For an off-subnet
destination such as the Anthropic API, that is the **gateway's** MAC. For a DHCP server on the
same subnet, it's the server's MAC. When set, wfpu *additionally* applies a MAC filter, which
defends against rogue access points, evil twins, and ARP/gateway spoofing. Another device
answering for the gateway IP has a different MAC, so its frames are dropped.

How it compiles:

- The Ethernet MAC-frame layers see MACs and EtherTypes, **but not IP addresses**. MAC pinning
  is therefore applied **per interface**. The union of `remoteMac` values from all allow rules
  on that interface becomes its **L2 peer allowlist**.
- On an interface with a peer allowlist, the `link` permits for the EtherTypes in
  `link.<if>.macPinEtherTypes` (default `arp`, `ipv4`) gain a condition: inbound **source** MAC ∈
  allowlist, outbound **destination** MAC ∈ allowlist ∪ {`ff:ff:ff:ff:ff:ff`}. Broadcast is always
  allowed out, for ARP requests and DHCP discovery.
- Combined with the IP-layer filters, the effective policy is: the IP rule matches **and** the
  frame is exchanged with a listed peer. Validation warns if an interface has a peer allowlist
  but some allow rule on it has no `remoteMac`, because that rule's traffic will also be limited
  to the listed peers.
- EAPOL (the Wi-Fi handshake, which comes from the AP's BSSID, not the gateway) isn't pinned
  unless you add `eapol` to `macPinEtherTypes` **and** list the BSSIDs.

Caveats:

- **Phone hotspots often use a randomised MAC** that can change between sessions. Pin only
  networks whose gateway MAC is stable, or plan to update the set.
- A MAC can be spoofed by a determined attacker on the same link. Pinning raises the bar; it
  isn't authentication. WPA2/3 with a strong key remains the primary control.
- `query interfaces` shows each interface's current gateway and its MAC (from the neighbour
  table), which you can copy into a `macSet`. For example `02-11-22-33-44-55`.

## `link` (scope `link`)

L2 policy per interface. It compiles to Ethernet MAC-frame filters in a `wfpu-link` sublayer:
a default block (weight 0) plus one permit per EtherType (weight 15), in both directions,
MAC-conditioned as described above when the interface has a peer allowlist.

```json
"link": {
  "wifi": { "default": "block", "allowEtherTypes": ["eapol", "arp", "ipv4"], "macPinEtherTypes": ["arp", "ipv4"] }
}
```

`allowEtherTypes` accepts `eapol` (0x888E), `arp` (0x0806), `ipv4` (0x0800), `ipv6` (0x86DD),
or a hex literal such as `"0x88CC"`. `default` is `block` or `permit`; `permit` means no link policy.

## `defaults` (scopes `wfp`, `firewall`)

The deny baseline that allow rules punch holes through.

```json
"defaults": {
  "wfp":      { "interfaces": ["wifi"], "inbound": "block", "outbound": "block", "layers": ["ip", "transport"] },
  "firewall": { "profiles": ["domain", "private", "public"], "enabled": true, "inbound": "block", "outbound": "block" }
}
```

`defaults.wfp` creates the weight-0 blocks in `wfpu-guard` for each listed interface.
`defaults.firewall` sets the profile state (F1).

## `firewall` (scope `firewall`)

```json
"firewall": { "builtinAllowRules": "disabled", "ruleGroup": "wfpu" }
```

| Field | Values | Meaning |
|---|---|---|
| `builtinAllowRules` | `disabled` \| `unmanaged` | `disabled` = every enabled allow rule **not** owned by wfpu is disabled (F2), and recorded in the ledger so `remove` can re-enable exactly those. `unmanaged` = leave foreign rules alone |
| `ruleGroup` | string, default `wfpu` | Firewall `Group` used as the ownership marker |

## `wsl` (scopes `hyperv`, `wsl`)

WSL is supported in v1. WSL traffic is governed by the **Hyper-V firewall** for the WSL VM creator,
not by host firewall rules. In NAT mode, it then egresses through a physical interface, where
the `link` and `wfp` filters apply.

```json
"wsl": {
  "vmCreatorId": "40E0AC32-46A5-438A-A0B2-2B479E8F2E90",
  "hyperv": {
    "enabled": true, "inbound": "block", "outbound": "block",
    "allowHostPolicyMerge": false, "loopbackEnabled": true,
    "builtinAllowRules": "unmanaged"
  },
  "wslconfig": { "networkingMode": "nat", "firewall": true, "dnsTunneling": false, "autoProxy": false }
}
```

| Field | Scope | Meaning |
|---|---|---|
| `vmCreatorId` | — | Defaults to the WSL creator id. Rules reach WSL via a `programs` entry with this `vmCreatorId` |
| `hyperv.enabled/inbound/outbound/loopbackEnabled` | `hyperv` | `Set-NetFirewallHyperVVMSetting` for the creator |
| `hyperv.allowHostPolicyMerge` | `hyperv` | Set to `false` so host firewall rules **don't** leak into WSL. The Windows default is `true` (F#12) |
| `hyperv.builtinAllowRules` | `hyperv` | `disabled` would disable foreign Hyper-V allow rules such as `WslCore-Allow-Inbound-*` (ICMP, mDNS), recording them in the ledger |
| `wslconfig.*` | `wsl` | Keys in the `[wsl2]` section of `%USERPROFILE%\.wslconfig` (by default the file doesn't exist). wfpu manages only these keys. Changes take effect after `wsl --shutdown`; apply prints a notice and never shuts WSL down unless `--restart-wsl` is given |

Name resolution inside WSL: with `dnsTunneling: false` and no DNS permitted, Linux resolves only
what is in `/etc/hosts`. WSL generates that file from the Windows hosts file by default
(`generateHosts=true` in the distro's `/etc/wsl.conf`), so the `hosts` pins flow into WSL. This
must be verified in testing (see [05-wsl.md](05-wsl.md)).

## `wlan` (scope `wlan`)

```json
"wlan": { "allow": ["HomeWiFi", "Phone Hotspot"], "denyAllOthers": true, "block": [] }
```

Each `allow` or `block` entry is an SSID, keyed by SSID. `denyAllOthers` adds the
`permission=denyall networktype=infrastructure` filter.

## `hosts` (scope `hosts`)

```json
"hosts": [
  { "address": "160.79.104.10", "names": ["api.anthropic.com", "platform.claude.com", "claude.ai", "claude.com"] }
]
```

Keyed by **name**: each name maps to exactly one address. wfpu writes one tagged line per name,
`160.79.104.10 api.anthropic.com # wfpu`, and never touches untagged lines.

## `host` (scope `host`)

```json
"host": {
  "bindings": { "wifi": { "disable": ["ms_lldp", "ms_lltdio", "ms_rspndr", "ms_server", "ms_msclient", "ms_netbt", "ms_netbios"] } },
  "registry": [
    { "id": "ncsi-active-probing-off", "path": "HKLM:\\SYSTEM\\CurrentControlSet\\Services\\NlaSvc\\Parameters\\Internet", "name": "EnableActiveProbing", "type": "dword", "value": 0 }
  ]
}
```

Bindings are keyed by (interface, componentId), and registry items by `id`. Before the first
change, the previous state is saved in the ledger, so `remove` restores it.

## `audit` and `capture`

```json
"audit": {
  "subcategories": { "Filtering Platform Connection": "success,failure", "Filtering Platform Packet Drop": "success,failure" },
  "securityLogMaxSizeMB": 256
},
"capture": {
  "bootTask": { "enabled": true, "components": "nics", "packetSize": 0, "fileSizeMB": 512, "directory": "C:\\Captures", "rotate": 5 }
}
```

`capture.bootTask.rotate` keeps N timestamped `boot-*.etl` files instead of overwriting `boot.etl` (F#19).

## `apply`: how the file must be applied

```json
"apply": {
  "requireConfirmTimeout": true,
  "monitor": true,
  "reportOutput": "C:\\Reports",
  "defaults": { "mode": "merge", "confirmTimeout": "1h", "yes": true }
}
```

| Field | Meaning |
|---|---|
| `requireConfirmTimeout` | `apply` refuses this file without `--confirm-timeout` (exit 2) |
| `monitor` | `apply` captures packets, as `wfpu monitor` does, from just before the change until it is reverted. Needs `requireConfirmTimeout`; `--confirm-timeout` is then at most `1h` ([details](03-apply.md#monitored-applies)) |

| `reportOutput` | With `monitor`: where the traffic report goes, a `.json` file or a folder (`%ENV%` allowed). Default: `<capture>.report.json` beside the capture. `apply --report-output` overrides it |
| `defaults.mode` | `merge` or `replace`: used when `--mode` is not given. Without it `--mode` stays required |
| `defaults.confirmTimeout` | `90s`, `10m`, `1h` or a number of seconds: used when `--confirm-timeout` is not given, except with `--mode remove`, so that taking the file out again stays out |
| `defaults.yes` | `true` applies without the prompt, as `--yes` does |

With the defaults above, `wfpu apply file.json` is `wfpu apply file.json --mode merge --confirm-timeout 1h --yes`.
What is typed wins, the defaults taken are printed first, and the result goes through the same checks either way.
`plan`, `validate` and `test` don't read them.

It describes the file, not the machine: it is not an item, merge never copies it into the applied config, and
`--mode remove` and `--dry-run` ignore it. It is a guard against applying a broad opening the wrong way, not
a control: whoever can edit the file can delete it, and `wfpu confirm` still keeps the change.

---

## Item identity (keys) per section

Merge and remove match items by these keys:

| Section | Item | Key |
|---|---|---|
| `interfaces`, `addressSets`, `macSets`, `programs` | named object | the map key |
| `link` | per-interface policy | interface name |
| `defaults.wfp`, `defaults.firewall`, `persistence`, `firewall`, `wsl.hyperv`, `wsl.wslconfig`, `audit`, `capture`, `wlan.denyAllOthers` | singleton | the section path |
| `rules` | rule | `id` |
| `wlan.allow`, `wlan.block` | filter | SSID |
| `hosts` | pin | each name |
| `host.bindings` | binding | (interface, componentId) |
| `host.registry` | value | `id` |

In **remove** files, map-keyed items are written with a `null` value (`"addressSets": { "dhcp-phone": null }`),
list items need only their key (`{ "id": "dhcp-reply-phone" }`, or the SSID string), and singletons
are written as `null`. This "remove profile" is the schema with nulls allowed for map values and
non-key `required` constraints relaxed.

Named objects and singletons are replaced **as a whole** on merge. There's no deep merge: to add
one address to a set, supply the full set (`wfpu export` gives you the current one).

## Semantic validation

`validate` (and every `plan`/`apply`) fails with exit 2 on:

1. Duplicate keys within a section (e.g. two rules with the same `id`).
2. An `@reference` that isn't defined in the file **or** in the live managed state (merge and
   remove resolve references against the result), or that has the wrong kind (`remote` must
   reference an addressSet, `remoteMac` a macSet, `program` a program).
3. A `remove` that would leave a dangling reference (e.g. removing `addressSets.dhcp-phone`
   while `rules.dhcp-reply-phone` still uses it, and the same file doesn't remove that rule too).
4. Ports given with a protocol other than tcp/udp; `icmp` given without protocol `icmp`.
5. A program `path` that doesn't exist, or a failed `requireSignature`.
6. An interface selector that doesn't resolve (a warning instead with `--allow-missing-interfaces`).
7. An **allow** with `remote: "any"` and protocol `any`, or no port restriction, unless the rule
   has `"allowBroad": true`.
8. `remoteMac` or `returnTraffic` on a **deny** rule.
9. A VM principal (`vmCreatorId`) used with `enforce` containing `firewall`, or a host program
   used with `enforce` containing `hyperv`.
10. A range whose start address is greater than its end; a CIDR with host bits set (e.g. `10.0.0.1/8`).
11. `remoteMac` on a rule whose interface is `*` / `*physical`, or whose interface has no `link` policy with
    `"default": "block"` (there would be no L2 permit to pin). Also `enforce: ["link"]` without `remoteMac`.

For `--mode merge` and `--mode remove`, validation runs on the **effective** config (base ⊕ file, or base ∖ keys),
where the base is `--base <file>` or the ledger's applied config ([08](08-validate-plan-test.md#pipeline)). A remove
key that isn't in the base is a warning (`not-present`).

Warnings (exit 0, printed):

- hosts pins whose address no allow rule reaches;
- physical interfaces with no `link` or `defaults.wfp` coverage;
- allow rules **without** `remoteMac` on an interface that has a MAC peer allowlist;
- a deny rule with a `program`, which is firewall/Hyper-V only and has no WFP backstop;
- `enforce` narrowed below the default;
- DHCP-style rules pinned to a specific server IP (F#2).
- a `guid` + `alias` interface selector whose GUID matches an adapter with a different alias.

Outbound-only broadcast rules (e.g. `dhcp-discover`) don't trigger the "no `remoteMac`" warning: pinning always
lets broadcast frames out.
