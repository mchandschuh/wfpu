# 05: WSL support (v1) and test plan

**Decision: WSL is in scope for v1.** WSL is a main development environment, and the first
end-to-end test of wfpu's WSL support is **Claude Code running inside WSL**.

## Typical starting state

| Item | State (a locked-down host before wfpu manages WSL) |
|---|---|
| `.wslconfig` | doesn't exist (WSL defaults: NAT networking) |
| Hyper-V firewall, WSL creator `{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}` | Enabled, inbound **Block**, outbound **Block**, LoopbackEnabled True, **AllowHostPolicyMerge True** |
| Hyper-V allow rules | MPSSVC constrained-interface/loopback, `WslCore-Allow-Inbound-{ICMPv4,ICMPv6,mDNS-IPv4,mDNS-IPv6}` (foreign) |
| WSL vEthernet | `vEthernet (WSL (Hyper-V firewall))`, a 172.16.0.0/12 NAT subnet |
| Result | WSL has **no outbound network** |

## Traffic path (NAT mode)

```
Linux process ─► eth0 (VM) ─► Hyper-V vSwitch ─► Hyper-V firewall (per VM creator)  ◄─ scope hyperv
                                                       │
                                     vEthernet (WSL) ─► host NAT (WinNAT)
                                                       │
                                                       ▼
                                  Wi-Fi egress: link (L2/MAC) + wfp (IPv4 guard)  ◄─ scopes link, wfp
```

- Host Windows Firewall rules (`NA-*`) **don't** govern WSL traffic while the Hyper-V firewall is
  enabled, **unless** `AllowHostPolicyMerge` is true. We set it to `false`, so WSL access is
  exactly the Hyper-V rules.
- Hyper-V rules apply to **the whole VM**: every Linux process, every distro. Per-process
  restriction inside Linux (a proxy, or a cgroup/uid firewall) is out of scope for v1.
- After NAT, WSL packets leave Wi-Fi with the host's IP, so the existing Wi-Fi WFP guard and MAC
  pinning apply to them as well. A WSL rule compiles to **a Hyper-V rule plus WFP egress permits
  on the named interface**.

## Unknowns that testing must settle (before writing the compiler)

| # | Question | Why it matters | How to find out |
|---|---|---|---|
| W1 | Does NAT'd WSL egress traverse `FWPM_LAYER_OUTBOUND_IPPACKET_V4` / `OUTBOUND_TRANSPORT_V4` on Wi-Fi, or only `FWPM_LAYER_IPFORWARD_V4`? | Decides which layers WSL rules compile to. Today's guard may silently not apply, or may block WSL | `netsh wfp capture` / audit 5152 with filter IDs while curling from WSL; compare with forward-layer test filters |
| W2 | Does the WSL `/etc/hosts` contain the Windows hosts pins (`generateHosts`)? | No DNS, so names resolve only through hosts | `cat /etc/hosts`, `getent hosts api.anthropic.com` |
| W3 | Are `New-NetFirewallHyperVRule` `-RemoteAddresses`/`-RemotePorts` enforced as expected with outbound default Block? | Core enforcement | Positive and negative curl tests below |
| W4 | With `AllowHostPolicyMerge False`, do host `NA-*` rules stop applying to WSL? | Prevents host rules leaking into WSL | A host-only allow rule for a test IP; confirm WSL can't reach it |
| W5 | Does the host's L2 MAC pinning on Wi-Fi interact with the NAT path? | NAT egress frames are sent to the gateway MAC, so this should be fine. Verify | Run after `merge-pin-gateway-mac.json` |
| W6 | `mirrored` networking mode: is it an alternative worth supporting (WFP sees traffic directly on Wi-Fi)? | Simpler path, possibly different layers | Repeat W1 and W3 with `networkingMode=mirrored` |

## Test plan: Claude Code in WSL

### Phase A: manual spike (before wfpu exists; run by hand, elevated, Wi-Fi connected)

These are **future** steps. Nothing has been applied.

```powershell
# A1. Hyper-V setting: stop host rules merging into WSL
Set-NetFirewallHyperVVMSetting -Name '{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}' -AllowHostPolicyMerge False

# A2. One Hyper-V allow rule: WSL -> Anthropic API
New-NetFirewallHyperVRule -Name 'NA-claude-https-wsl' -DisplayName 'NA-claude-https-wsl' `
  -VMCreatorId '{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}' -Direction Outbound -Action Allow `
  -Protocol TCP -RemoteAddresses 160.79.104.10 -RemotePorts 443

# A3. %USERPROFILE%\.wslconfig   (then: wsl --shutdown)
#   [wsl2]
#   networkingMode=nat
#   firewall=true
#   dnsTunneling=false
#   autoProxy=false
```

Then run these inside WSL:

```bash
cat /etc/hosts | grep -E 'anthropic|claude'          # W2: expect the 4 pins
ip -4 addr; ip -4 route                                # note the NAT gateway
curl -sS -o /dev/null -w '%{http_code}\n' https://api.anthropic.com/   # W3+: any HTTP code = connectivity
curl -m 5 https://1.1.1.1/            # expect failure (Hyper-V outbound default block)
curl -m 5 http://160.79.104.10/       # expect failure (port 80 not allowed)
getent hosts example.com              # expect nothing (no DNS)
export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1
claude                                 # first real test: sign in, ask a question
```

Host-side evidence: Security log drop events 5152/5157 (`wfpu query drops` once implemented) or
`pktmon`, to answer W1.

> Claude Code must be installed in WSL **offline**, because `downloads.claude.ai` is blocked.
> Copy the Linux binary from another machine.

### Phase B: with wfpu

1. `wfpu apply examples/merge-wsl-claude.json --mode merge --restart-wsl --confirm-timeout 300`
2. `wfpu query access --program @wsl` shows `out tcp 160.79.104.10:443 via Wi-Fi, LAYERS HV L2 IP TP`.
3. `wfpu query check --program @wsl --remote api.anthropic.com --port 443 --protocol tcp` → exit 0;
   with `--remote 1.1.1.1` → exit 1, `BLOCKED at HV`.
4. Re-run the WSL commands from Phase A, then `wfpu confirm`.
5. `wfpu apply examples/merge-pin-gateway-mac.json --mode merge` (on the home network) → repeat (W5).
6. Remove: `wfpu apply <file with rules:[{id:"claude-https-wsl"}]> --mode remove` → WSL loses access,
   host Claude is unaffected.

**Exit criteria for v1 WSL support:** W1–W5 answered and written into
[04-implementation-notes.md](04-implementation-notes.md); Phase B steps 1–6 pass; `wfpu test` reports
no drift after a reboot.

## What `query` shows for WSL

- `WHO` = `WSL VM {40E0AC32…} (all Linux processes)`
- `LAYERS` includes `HV`. When `AllowHostPolicyMerge` is true, merged host rules are listed as
  `foreign: host-merge` with a warning.
- `query foreign` lists `WslCore-Allow-Inbound-*` and other Hyper-V rules not owned by wfpu.
