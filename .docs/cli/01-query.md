# 01: `wfpu query`, read-only views

Every view is read-only and supports `--json`. Table output is the default. Examples use the
lockdown in [examples/home-lockdown.json](examples/home-lockdown.json); addresses and names are placeholders.

Common filters (where they make sense):

| Option | Meaning |
|---|---|
| `--interface <alias\|guid\|index>` | Limit to one interface |
| `--direction in\|out` | Limit by direction |
| `--protocol tcp\|udp\|icmp\|any\|<number>` | Limit by IP protocol |
| `--program <path>` / `--service <name>` | Limit to rows that apply to that program or service |
| `--remote <ip\|cidr\|name>` | Limit by remote endpoint (names are resolved through the hosts file) |
| `--port <n>` | Limit by local or remote port |
| `--managed` / `--foreign` | Only `wfpu`-owned items, or only items `wfpu` doesn't own |
| `--include-blocked` | Also list permits that some other layer blocks (they're hidden by default) |

---

## `query summary`

A one-screen health view. This is the first thing to run after a reboot.

```
wfpu query summary

Policy          claude-only-offline   (config hash 3f9c…, applied 2026-12-20 10:02 by wfpu 1.0.0)
Drift           none                  (last test 2026-12-20 10:15)
Persistence     persistent filters: 22   boot-time blocks: 2   dynamic sessions owning lockdown filters: 0
Interfaces      Wi-Fi (idx 5, {0a1b2c3d…}) connected "Phone Hotspot" 192.168.43.50/24
                vEthernet (WSL) (idx 24)   up, no wfpu link/wfp policy (firewall + Hyper-V only)
Firewall        Domain/Private/Public: on, in=Block, out=Block; enabled allow rules: 3 managed, 0 foreign
WLAN            allow: HomeWiFi, Phone Hotspot; deny-all: yes
Name resolution DNS: none permitted; hosts pins: 4 names → 1 address
Effective access 3 flows allowed (+ ARP, + EAPOL)    → wfpu query access
Warnings        ! DHCP server 192.168.43.1 is pinned; a new hotspot subnet will need a config change (F#2)
```

If the WFP state can't be read (non-elevated), the affected lines show `unknown (needs elevation)`,
and the command exits with 7.

---

## `query access`: the effective access matrix

This answers **who can reach where, over what, and through which layers**. Each row is one
*effective* flow: a combination of direction, principal, protocol, ports, remote endpoint and
interface that **every** enforcement layer permits.

```
wfpu query access

DIR  WHO                                   PROTO  LPORT  REMOTE                                  RPORT  IF     LAYERS         SOURCE
out  C:\Program Files\claude\claude.exe    tcp    *      160.79.104.10 (api.anthropic.com +3)    443    Wi-Fi  L2 IP TP FW    claude-https
in   ↳ return traffic                      tcp    *      160.79.104.10                           443    Wi-Fi  L2 IP TP FW    claude-https
out  svchost.exe [Dhcp]                    udp    68     255.255.255.255                         67     Wi-Fi  L2 IP TP FW    dhcp-discover
in   svchost.exe [Dhcp]                    udp    68     192.168.1.1                             67     Wi-Fi  L2 IP TP FW    dhcp-reply-home
in   svchost.exe [Dhcp]                    udp    68     192.168.43.1                          67     Wi-Fi  L2 IP TP FW    dhcp-reply-phone
—    (link layer) any                      arp    —      —                                       —      Wi-Fi  L2             link.wifi
—    (link layer) any                      eapol  —      —                                       —      Wi-Fi  L2             link.wifi
out  WSL VM {40E0AC32…} (all processes)     tcp    *      160.79.104.10 (api.anthropic.com +3)    443    Wi-Fi  HV L2 IP TP    claude-https-wsl     (after merge-wsl-claude.json)
any  any                                   any    *      loopback                                *      lo     FW             foreign: MPSSVC_LOOPBACK_RULE_*

Default for everything else: BLOCK (L2: EtherType ≠ 888E/0806/0800 · IP: no matching permit · FW: profile default Block)
```

Column meanings:

| Column | Meaning |
|---|---|
| `WHO` | Program path, `[Service]` (service SID), `WSL VM` (all Linux processes), `any`, or `↳ return traffic` for the inbound half of an outbound rule |
| `REMOTE` | Address, CIDR or set. Names come from hosts pins: "+3" means three more names pin to the same address |
| `LAYERS` | The layers that permit the flow. **L2** = Ethernet EtherType, **MAC** = MAC peer pinning (`remoteMac`), **IP** = IPv4 packet, **TP** = IPv4 transport, **FW** = Windows Firewall, **HV** = Hyper-V firewall (WSL). A deny rule that removes part of a flow is listed under `SOURCE` as `−<id>` |
| `SOURCE` | The config item `id` that produced it, or `foreign: <name>` for objects `wfpu` doesn't own |

### `--include-blocked`: permits that don't take effect

```
wfpu query access --include-blocked
…
out  any                                   tcp    *      160.79.104.10                           443    Wi-Fi  L2 IP TP ✗FW   claude-https   INEFFECTIVE for non-claude programs (FW)
in   any                                   any    *      192.168.1.1                             *      Wi-Fi  L2 IP ✗TP FW   dhcp-reply-home  INEFFECTIVE except udp 67→68 (TP)
```

This view is how you spot rules that are too broad at one layer but saved by another. For
example, the IP-layer permit for 192.168.1.1 is protocol-agnostic, and only the transport layer
narrows it.

### Algorithm (normative)

1. **Enumerate** every layer for each interface:
   - L2: `FWPM_LAYER_{IN,OUT}BOUND_MAC_FRAME_{ETHERNET,NATIVE}`
   - IP: `FWPM_LAYER_{IN,OUT}BOUND_IPPACKET_V4`
   - TP: `FWPM_LAYER_{IN,OUT}BOUND_TRANSPORT_V4`
   - FW: active-store firewall rules and profile defaults. MPSSVC rules are themselves ALE-layer WFP filters, but `wfpu` reads them through the firewall API to keep rule names
   - HV: Hyper-V firewall settings and rules, for VM creators
2. **Normalize** each filter into a *match region*: the set of (direction, interface, protocol,
   local port, remote address, remote port, principal) values it matches, plus action, weight
   and sublayer.
3. **Arbitrate per layer, following WFP semantics:**
   - Inside a sublayer, the highest-weight matching filter decides.
   - Across sublayers, a block wins unless a permit has `CLEAR_ACTION_RIGHT`. A **hard permit**
     (`CLEAR_ACTION_RIGHT`) or a **callout** is reported as `?` (not modelled) with a warning.
   - The result is a partition of the space into permit and block regions.
4. **Intersect** the permit regions of all layers that apply to the interface. Firewall and
   transport add program and service identity; L2 and IP don't constrain identity.
5. **Coalesce** adjacent regions and pair outbound rows with their return path.
6. **Label** each region with the config `id` from the ownership markers of the filters that
   bound it (see [04-implementation-notes.md](04-implementation-notes.md#ownership-markers)).

> **Limitation:** this is a *static model* of enumerated filters. It doesn't run the real engine.
> Callouts, IPsec, ALE re-authorisation, and filters added by other providers with unusual
> conditions are reported as `?` and listed by `query foreign`. To see live evidence, use
> `query drops`.

---

## `query check`: can X reach Y? (explain)

Evaluates one hypothetical flow against the model and prints the decision at every layer.
Exits **0 if allowed, 1 if blocked**, so it can be used in scripts.

```
wfpu query check --program "C:\Program Files\claude\claude.exe" --remote api.anthropic.com --port 443 --protocol tcp

flow     out tcp  claude.exe → 160.79.104.10:443 (api.anthropic.com via hosts) on Wi-Fi (idx 5)
L2       PERMIT   70431  "wfpu link wifi permit 0x0800"            sublayer wfpu-link (w=0x8000)
IP       PERMIT   70412  "wfpu claude-https ip-out"                sublayer wfpu-guard (w=65534), weight 15 > block 0
TP       PERMIT   70418  "wfpu claude-https tp-out"                sublayer wfpu-guard
FW       PERMIT   NA-claude-https  (program, tcp/443, 160.79.104.10, Wi-Fi)
return   PERMIT   L2 70427 · IP 70414 · TP 70420 · FW stateful
RESULT   ALLOWED                                                     exit 0
```

```
wfpu query check --program "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" --remote 160.79.104.10 --port 443 --protocol tcp

L2  PERMIT · IP PERMIT · TP PERMIT
FW       BLOCK    profile Public default outbound Block (no matching allow rule)
RESULT   BLOCKED at FW                                               exit 1
```

Inputs: `--direction` (default `out`), `--program` or `--service`, `--remote <ip|name>`,
`--port`, `--protocol`, `--local-port`, `--interface` (default: the interface the route table
picks for `--remote`). A name that has no hosts pin produces `RESULT BLOCKED at DNS (unresolvable)`.

---

## Inventory views

Implemented: `applied`, `interfaces`, `filters`, `sublayers`, `sessions`, `firewall`, `wlan`,
`names`, `wsl`, `audit` (and `summary`). Not yet: `host`, `foreign`, `access`, `check`, `drops`
(they exit 2 with a "not implemented" message). See [06-testing-query.md](06-testing-query.md).

| View | Shows | Example columns |
|---|---|---|
| `query interfaces` | Every adapter, with its stable identity, and whether a link/wfp policy covers it. Uncovered physical adapters get a ⚠ (F#5). Also shows the **current gateway IP and MAC** (for `macSets`) and connected BSSID | alias, ifIndex, GUID, LUID, type, status, SSID, BSSID, IPv4, gateway (IP/MAC), MAC peer allowlist, policy coverage |
| `query applied` | **What `wfpu` last applied**, read back from the machine: the applied-state record in the `wfpu` provider's `providerData` (else the ledger file), with time, mode, tool version, config name and hash (and whether the hash still matches), plus counts of the wfpu-marked objects actually present. `--json` includes the full applied config ([04](04-implementation-notes.md#applied-state-what-is-applied-read-back-from-the-machine)) | source, applied at, mode, config, sha256; managed objects by kind |
| `query filters` | Raw WFP filters on the layers we care about (L2/IP/TP/FWD by default; `--all-layers` adds ALE and the rest). `--managed`/`--foreign`, `--layer`, `--sublayer`, `--interface` (alias, GUID or ifIndex; matches filters that name the adapter by ifIndex **or** LUID), `--persistence`, `--action`, `--boot-time` (list the boot-time policy instead; [research](../research/boot-time-filtering.md)) | id, key, name, layer, sublayer, weight, action, conditions, persistence (`persistent` / `boottime` / `volatile` = lost on reboot or BFE restart; dynamic-session filters are volatile), flags, provider, owning config `id` |
| `query sublayers` | WFP sublayers by weight, with filter counts | key, weight, persistent, #filters, provider, name |
| `query firewall` | Profiles, **enabled** allow rules (managed and foreign), count of disabled built-ins vs baseline | profile defaults; rule name, group, dir, program, service, proto, ports, addresses, interface |
| `query wlan` | WLAN allow and block filters, saved profiles, and which saved profiles are unreachable because of deny-all | ssid, permission, source (user/GP), managed |
| `query names` | Name resolution: hosts pins (managed or foreign), DNS servers configured, whether any DNS flow is permitted (normally none) | name, address, source line, resolvable? |
| `query host` | Adapter bindings and registry tweaks vs config | component/key, desired, actual |
| `query audit` | WFP audit subcategories, Security log size/retention, pktmon status and boot task | subcategory, setting; log max size; task state, last result |
| `query sessions` | WFP sessions (PID, process, user, dynamic?) plus the volatile provider-less filters grouped by sublayer. **WFP does not record which session owns a filter**, so dynamic user-mode sessions are reported as *candidate* owners. | session key, PID, process, user, dynamic; per sublayer: #filters, layers, names sample |
| `query foreign` | Everything that affects access but isn't owned by `wfpu`: other providers' filters, built-in allow rules that are enabled, Hyper-V rules (`WslCore-*`), merged host rules when `AllowHostPolicyMerge` is true, unknown hosts lines, callouts | type, name/id, effect, layer |
| `query wsl` | WSL view: Hyper-V VM settings, managed and foreign Hyper-V rules, `.wslconfig` managed keys vs actual, whether WSL is running | setting, desired, actual |

## `query drops`: live evidence

Reads Security events 5152/5157 (and 5156/5158 with `--allowed`), and maps `FilterRTID` back to
filter names and config `id`s.

```
wfpu query drops --since 10m --top 10

COUNT  DIR  APPLICATION                         REMOTE                 PROTO/PORT   LAYER        FILTER                       SOURCE
  12   out  \device\…\svchost.exe               192.168.1.1            udp/67       transport    wfpu default tp-out block    default   ← unicast DHCP renew (F#6)
   7   out  \device\…\msedge.exe                160.79.104.10          tcp/443      ale-connect  FW profile default block     firewall
   3   in   System                              192.168.43.1         icmp         ip           wfpu default ip-in block     default
```

Unresolvable names never become packets, so they don't show up as drops. Use `query names`
or `query check --remote <name>` for those.

`--follow` streams new events. `--json` emits one object per event.
