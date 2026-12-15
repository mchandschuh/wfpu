# 08: `validate`, `plan` and `test` (implemented, read-only)

Step 1 of the roadmap: the config pipeline, without `apply`. Everything here **reads only**. No
WFP, firewall, WLAN, hosts, registry or other state is changed, and `NativeSafetyTests` still
allows only the read-only native imports.

```
wfpu validate <file.json> [--mode merge|remove|replace] [--base <file>] [--allow-missing-interfaces] [--json]
wfpu plan     <file.json>  --mode merge|remove|replace  [--scope a,b] [--base <file>] [--exit-code] [--all]
                           [--allow-missing-interfaces] [--json]
wfpu test     <file.json> [--scope a,b] [--allow-missing-interfaces] [--all] [--json]
```

## Pipeline

```
parse (structural schema) ─► effective config ─► semantic validation ─► compile ─► read live ─► diff
          │                       │                                         │            │
  remove profile for       merge:   base ⊕ file                        desired objects   live objects
  --mode remove            remove:  base ∖ keys(file)                  (Wfpu.Compile)    (Wfpu.Plan)
                           replace: file
```

- **Parse** (`ConfigParser`) is a hand-written walker over `System.Text.Json` that enforces
  [schema/wfpu.schema.json](schema/wfpu.schema.json) with precise paths (`$.rules[2].remotePort`).
  It rejects comments, trailing commas, duplicate JSON keys and unknown properties. With
  `--mode remove` it uses the **remove profile**: null map values, key-only list items, null
  singletons.
- **Effective config** (`ConfigOps`). Merge and remove are operations on *configs*, not on objects.
  The base is the config already applied: `--base <file>` if given, otherwise `applied.config` from the
  applied state (the wfpu provider's data, else the ledger file; see [04](04-implementation-notes.md#applied-state-what-is-applied-read-back-from-the-machine)).
  Nothing is recorded until the first `apply`, so until then merge and remove plans need
  `--base <config>`. Without a base, references resolve against the file alone, and a warning (`no-base`) says so.
- **Semantic validation** (`ConfigValidator`) runs on the effective config: rules 2–10 and the warnings
  from [02-config-format.md](02-config-format.md#semantic-validation). Interfaces resolve against the
  live adapter list. Program paths must exist. `requireSignature` checks the embedded signer
  subject; full chain verification is left to `apply`.
- **Compile** (`Compiler`, pure) produces `DesiredObject`s. Each one has a kind, an id, the config item
  it came from, canonical `props` and, for apply, a typed spec (`WfpFilterSpec`: layer GUID,
  sublayer, weight, action, flags, typed condition values).
- **Read live** (`MachineLiveSource`) uses the existing readers, limited to the selected scopes.
  The Hyper-V reader, which starts PowerShell and so leaves a transcript, runs only when the plan
  contains Hyper-V objects.
- **Diff** (`Planner`, pure). For each desired object: `create`, `update` (with
  `key: live → desired`), `unchanged`, or `unknown` (that kind could not be read). Live
  **managed** objects that are no longer desired become `delete`. Foreign objects are never deleted.

## What compiles to what

| Kind | Id | From | Compared props |
|---|---|---|---|
| `wfp-provider` | provider GUID | any WFP object | name, persistent |
| `wfp-sublayer` | `wfpu-link` / `wfpu-guard` / `wfpu-deny` GUID | used sublayers | name, persistent (requested weight is **not** compared, F#24) |
| `wfp-filter` | UUIDv5 key | `link.*`, `defaults.wfp`, `rules[*]` | layer, sublayer, weight, action, persistence, conditions |
| `firewall-profile` | domain / private / public | `defaults.firewall` | enabled, inbound, outbound |
| `firewall-foreign-allow` | `host` | `firewall.builtinAllowRules: disabled` | number of enabled allow rules outside the wfpu group (must be 0) |
| `firewall-rule` | `NA-<id>` | rules with a host program, or none | group, direction, action, program, service, protocol, ports, addresses, ICMP, interfaces, profiles |
| `hyperv-vm-setting` | creator id | `wsl.hyperv` | the fields given |
| `hyperv-rule` | `NA-<id>` | rules whose program is a VM principal | direction, action, creator, protocol, ports, addresses |
| `wslconfig-key` | `wsl2.<key>` | `wsl.wslconfig` | value |
| `wlan-filter` | `allow/<ssid>`, `block/<ssid>`, `denyall` | `wlan` | list |
| `hosts-pin` | host name | `hosts` | address |
| `adapter-binding` | `<alias>/<component>` | `host.bindings` | **not read yet**, so always `unknown` |
| `registry-value` | `<path>\<name>` | `host.registry` | type, value |
| `audit-subcategory`, `eventlog-size` | name | `audit` | setting / size |
| `scheduled-task` | `\wfpu-capture` | `capture.bootTask` | enabled (the action line isn't read back yet) |

WFP filter details:

- **Name** `wfpu <item> <component>`, e.g. `wfpu rules.claude-https ip-out/160.79.104.10`. **Description**
  `wfpu-managed; item=…; component=…`. The planner recovers the item from the name, so deletes
  can be attributed without the ledger.
- **Key** `UUIDv5(NS_WFPU, "<scope>/<section>/<item-key>/<component>")`. Components are content-based:
  `/<address>` names the address the filter is for (`ip-out/160.79.104.10`, `tp-in/192.168.50.0/24`), so
  reordering or extending a set keeps every existing key. `@<name>` marks the interface for `defaults.wfp`,
  and `@<guid>` marks `*physical` expansion.
- **Interface condition** `FWPM_CONDITION_IP_LOCAL_INTERFACE` (UINT64, the adapter **LUID**, derived from
  the adapter GUID). Never the ifIndex, which can change across reboots and adapter re-enables. In props,
  signatures and plan output the condition reads `INTERFACE=={adapter-guid}`; live filters that name the
  adapter by ifIndex or LUID are translated to the same text ([04, Reproducible identity](04-implementation-notes.md#reproducible-identity)).
  An adapter without a LUID is skipped with a warning.
- **link**: a block at weight 0, plus one permit per EtherType at weight 15, in both directions, on
  `*_MAC_FRAME_ETHERNET`. With MAC pinning, the permits for `macPinEtherTypes` add one
  `MAC_REMOTE_ADDRESS` condition per peer. WFP ORs conditions on the same field, and outbound
  adds `FF-FF-FF-FF-FF-FF`.
- **defaults.wfp**: blocks at weight 0 on IP and transport, in and out, per interface.
- **persistence.bootTimeBlock** (when any `defaults.wfp` direction blocks): four **global**
  `FWPM_FILTER_FLAG_BOOTTIME` blocks on `{IN,OUT}BOUND_IPPACKET_V4/V6`, item `persistence.bootTimeBlock`,
  with `FLAGS has-none IS_LOOPBACK` so loopback keeps working. No interface condition: they cover
  the window before BFE starts, when adapters are still coming up
  ([../research/boot-time-filtering.md](../research/boot-time-filtering.md)). `plan`/`test` read them back
  with a boot-time enumeration. If BFE rejects that enumeration they are `unknown` and, being marked
  not verifiable, don't make the run partial.
- **allow rules**: an IP-layer permit (address only) plus a transport permit (address, protocol,
  ports, ICMP type/code via `IP_LOCAL_PORT`/`IP_REMOTE_PORT`, the aliases in `fwpmu.h`). These go
  per address and per direction. A return direction is added when `returnTraffic` applies.
- **deny rules** (no program): a block in `wfpu-deny` at the IP layer if the rule has no protocol
  or port restriction, otherwise at the transport layer. A deny **with** a program compiles only to
  a firewall (or Hyper-V) block rule.

## Foreign equivalents (migration view)

Every desired WFP filter, firewall rule and hosts pin also has a **signature**: its content without
ownership markers (layer, action, weight and conditions for filters). When a desired object is
missing but a foreign object has the same signature, the plan says `replaces foreign …`. The
**foreign** section lists every foreign object on the same traffic, and what it is equivalent to.
This is the checklist for retiring the hand-built lockdown after `apply` (04, "Migrating").

Hand-made filters usually name the adapter by ifIndex; wfpu's use the LUID. Both canonicalise to
`INTERFACE=={guid}`, so they are recognised as equivalent. The unit test
`ReplacePlanAgainstAHandBuiltLockdown` plans `examples/home-lockdown.json --mode replace` against a
synthetic hand-built lockdown (volatile, provider-less, ifIndex-based filters plus one orphan duplicate):

| What | Result |
|---|---|
| WFP | 26 filter creates. 22 replace a hand-made filter; 4 are the new global boot-time blocks. Provider and 2 sublayers created |
| Foreign WFP | 23 filters: 22 matched; the orphan duplicate (F#23) is left over. 1 foreign sublayer |
| Firewall | 4 `NA-*` creates, each replacing its hand-made equivalent |
| hosts | 4 tagged creates, each replacing the matching untagged line |
| Unchanged | firewall profiles, WLAN filters, registry values, audit subcategories |
| Unknown | adapter bindings (no reader yet), so exit **7** |
| Deletes | none |

**Matching by function.** A *managed* object that does the same thing under a different key (an
older key scheme, for example) is reported `unchanged` with `matched by function: live …` instead
of a delete plus a create. The unit test `AppliedWfpStateSurvivesAnIfIndexChange` checks that a
wfpu-applied state stays in sync (`test` exit 0) after the adapter's ifIndex changes.

## Exit codes and JSON

| Command | 0 | 2 | 3 | 7 |
|---|---|---|---|---|
| `validate` | valid (warnings allowed) | invalid | — | — |
| `plan` | planned | invalid config, bad mode or scope | changes, with `--exit-code` | some objects `unknown` |
| `test` | in sync | invalid config | drift (any create/update/delete) | no drift found, but some verifiable objects `unknown` |

An invalid config is still `ok: true` in the JSON envelope (the command ran). `data.valid` is false
and `data.diagnostics` lists each finding as `{ severity, code, path, message }`, with exit code 2.
Usage errors (missing `--mode`, unknown option value) remain `ok: false`, `error.code: "usage"`.

## Applied-state format (read here, written by apply)

The wfpu provider's `providerData` (primary) or `%ProgramData%\wfpu\ledger.json` (fallback); same JSON
([04](04-implementation-notes.md#applied-state-what-is-applied-read-back-from-the-machine)). `wfpu query applied` shows it.
- `applied.config`: the full effective config last applied. This is the base for merge and remove.
- `applied.at`, `applied.mode`, `applied.tool`, `applied.sha256` (of the stored config text; `query applied`
  recomputes it and warns on mismatch).
- `objects`: `{ "<id>": { "kind", "scope", "item", "component" } }`. Ownership for kinds that carry
  no marker on the object (WLAN filters, registry values, bindings, audit). Without a ledger entry,
  such an object is never deleted.

## Limitations of this build

- `adapter-binding` is always `unknown`. `Get-NetAdapterBinding` is CDXML-only; a reader is pending.
- The capture task's action line and the Security log retention aren't compared.
- Hyper-V rule ownership is by `NA-` name only, until the ledger exists.
- `--scope` filters the plan. It doesn't yet narrow `replace` to "manage nothing else in other scopes"
  beyond that.
- Diagnostics for merge and remove point into the **effective** config (base order first), and name the rule id.
