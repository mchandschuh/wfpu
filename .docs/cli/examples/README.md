# Examples

Worked examples for the config format ([../02-config-format.md](../02-config-format.md)). For
ready-to-use starting points, see [../../../profiles/](../../../profiles/).

Every machine-specific value here is a placeholder: the adapter alias (`Wi-Fi`), the SSIDs
(`HomeWiFi`, `Phone Hotspot`), the DHCP server addresses, the gateway MAC
(`02-11-22-33-44-55`, a locally administered address) and the paths. Run
`wfpu query interfaces` and `Get-NetNeighbor` to find yours, then `wfpu validate` before you plan.

| File | Mode | Purpose |
|---|---|---|
| [home-lockdown.json](home-lockdown.json) | `replace` | A full config: offline except `claude.exe` → Anthropic API over Wi-Fi, on two known networks (home router and phone hotspot). Every section of the format is used |
| [merge-add-dhcp-server.json](merge-add-dhcp-server.json) | `merge` | Additive: allow DHCP replies from a second phone-hotspot server |
| [remove-phone-hotspot.json](remove-phone-hotspot.json) | `remove` | Subtractive: retire the phone hotspot (DHCP rule, address set, SSID) |
| [merge-pin-gateway-mac.json](merge-pin-gateway-mac.json) | `merge` | MAC pinning: Claude and home DHCP traffic only via the real gateway MAC (blocks phone traffic until its gateway MAC is added) |
| [merge-wsl-claude.json](merge-wsl-claude.json) | `merge` | WSL: Hyper-V default-deny with host merge off, `.wslconfig` NAT without DNS tunnelling, allow WSL → Anthropic API |

## What `home-lockdown.json` builds

| Section | Result |
|---|---|
| `link.wifi` | L2 (MAC frame) default block on the Wi-Fi adapter, permitting only EAPOL, ARP and IPv4 frames |
| `defaults.wfp` | IP-packet and transport default blocks on the Wi-Fi adapter, plus global boot-time blocks ([../../research/boot-time-filtering.md](../../research/boot-time-filtering.md)) |
| `defaults.firewall` | All three firewall profiles on, default block in and out |
| `firewall.builtinAllowRules: "disabled"` | Every enabled built-in allow rule is turned off |
| `rules.*` | Firewall rule + WFP permits per rule: Claude HTTPS, DHCP discover, DHCP replies from two known servers |
| `wlan` | Only the two listed SSIDs are visible; all others are denied |
| `hosts` | Anthropic names pinned to the API address (no DNS needed) |
| `host.bindings` | File sharing, NetBIOS, LLDP and LLTD unbound from the Wi-Fi adapter |
| `host.registry` | NCSI active probing off, WCM bad-state tracking off, PowerShell transcription on |
| `audit`, `capture` | WFP drop/connection auditing, and a boot-time packet capture task |
| `wsl.hyperv` | Hyper-V firewall default block for WSL (host policy merged) |

Filter keys are derived from content (`wfpu rules.claude-https ip-out/160.79.104.10`), and interfaces
are matched by adapter identity (LUID from the adapter GUID), never by ifIndex. That way the same
config gives the same objects after a reboot or a re-apply.
