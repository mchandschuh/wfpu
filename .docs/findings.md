# Findings: lessons from hand-building a WFP lockdown

`wfpu` exists because a lockdown built by hand (PowerShell plus a small C# helper calling the WFP
API, Windows Firewall cmdlets and `netsh wlan`) worked, but turned out fragile. These are the
lessons from reviewing it. The code and docs cite them as **F#n**. Each is labelled **Fact**
(observed) or **Likely** (inferred, worth testing), and says how `wfpu` addresses it.

## Fragility

1. **Fact: dynamic WFP filters depend on one process.** Filters added from a session opened with
   `FWPM_SESSION_FLAG_DYNAMIC` belong to that session. A reboot (including a Windows Update restart),
   closing the window, a crash, or a BFE restart silently removes them, and nothing alerts or
   re-applies. → `wfpu` uses persistent objects under its own provider, `query summary` warns about
   volatile lockdown-style filters, and `query sessions` lists candidate owners.
2. **Fact: pinned DHCP server addresses break on new networks.** A phone hotspot can hand out a new
   subnet (and a new server address) between connections. → `validate` warns (`dhcp-pinned`); the
   profiles accept DHCP replies by port pair from any server.
3. **Fact: an API address pinned in several places is hard to change.** hosts, firewall rule and WFP
   filters each held the same address with no DNS. → one `addressSets` entry, referenced everywhere.
4. **Fact: filters keyed by ifIndex can silently stop matching.** A driver reinstall, adapter
   re-enable or re-enumeration can change the index. → `wfpu` uses the adapter **LUID** (derived
   from the adapter GUID) and compares interface conditions by adapter identity
   ([cli/04](cli/04-implementation-notes.md#reproducible-identity)).
5. **Fact: a guard on one interface leaves the others open.** USB Ethernet or phone tethering,
   Bluetooth PAN, Wi-Fi Direct virtual adapters and the WSL vEthernet were covered only by Windows
   Firewall, and WLAN filters don't apply to wired links. → `*physical` targets every physical
   adapter; `query interfaces` warns about uncovered ones.

## Likely functional gaps

6. **Likely: unicast DHCP renewal is blocked** when only broadcast DHCP is permitted outbound. At T1
   (50 % of the lease) Windows unicasts REQUEST to the server, so renewal falls back to broadcast
   rebinding at T2 (87.5 %).
7. **Likely: PMTU black-hole risk.** With all ICMP blocked, "fragmentation needed" messages are
   dropped, which can stall large TLS transfers.
8. **Likely: hosts pins for web front ends may not work.** Pinning `claude.ai` / `claude.com` to the
   API address may break browser or OAuth sign-in (different front ends, SNI). Test sign-in flows.
9. **Fact: Claude Code can't self-update offline.** Download hosts are unreachable by design, and a
   firewall rule bound to the program path must be updated when the binary moves. Set
   `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1` and update by hand ([profiles/README.md](../profiles/README.md)).
10. **Open: Wi-Fi instability under lockdown.** A link dropped repeatedly "by the driver". NCSI
    active probing and WCM bad-state tracking were turned off as mitigations, with no clear effect.
    Capture WLAN traces before more tweaks.

## Tooling

11. **Fact: firewall rules created with `-DisplayName` only get GUID names**, so scripts that find
    rules by name miss them (and create duplicates). → `wfpu` sets `Name = NA-<id>` and a rule group.
12. **Fact: WSL policy needs its own decisions.** With `AllowHostPolicyMerge` on, host rules flow
    into the WSL VM; a WSL allowlist needs it off. → [cli/05-wsl.md](cli/05-wsl.md).
13. **Fact: docs drift from what ran.** A README claimed a package had never been run while it was
    the live policy. → the config file is the documentation; `query applied` shows what ran.
14. **Fact: source files changed after they were loaded** into the live session, so the files on
    disk no longer described the running policy. → `query applied` records a hash of the applied config.
15. **Fact: copy-paste naming errors** (an inbound filter named "outbound") mislead later readers.
    → names are generated (`wfpu <item> <component>`).
16. **Fact: failed attempts leave empty sublayers behind.** Harmless, but confusing. → `plan` reports
    empty foreign sublayers.
17. **Fact: `SetTcpipNetbios(2)` can fail (84)** even though NetBIOS is off because `ms_netbt` is
    unbound. → `host.bindings` manages the binding, not the WMI call.
18. **Fact: filter IDs that were never printed are hard to find later.** → `query filters`
    decodes every filter; keys, not IDs, identify `wfpu` objects.

## Observability

19. **Fact: a single pktmon session is overwritten** by every boot capture or manual `pktmon start`.
    → `capture.bootTask.rotate`.
20. **Fact: full-packet captures grow fast** (hundreds of MB for a short WLAN trace). Budget the disk.
21. **Likely: WFP auditing churns the Security log.** Connection and drop auditing is high-volume;
    the default log size rolls over quickly. → `audit.securityLogMaxSizeMB`.
22. **Fact: nothing verified the WFP state.** A firewall-profile check said nothing about the filters.
    → `wfpu test` (exit 0/3/7) is a drift check over every object.

## Found by the first `wfpu` build

23. **Fact: a failed `Begin` leaves non-atomic adds.** A batch whose transaction failed to open still
    ran its `Add` calls, leaving an orphan duplicate filter (an identical permit, so harmless). The
    try/catch pattern did not guarantee atomicity. → `wfpu apply` must check that the transaction
    actually opened before it adds anything; `plan` reports unmatched foreign filters.
24. **Fact: BFE moves a sublayer to the next free weight on a collision.** A requested `0x8000` became
    `0x8003`/`0x8004` (Universal and IPxlat hold `0x8000`–`0x8002`), and a requested 65534 became 65535
    because an empty leftover sublayer held 65534. → weights in configs are *requested*; `plan` and
    `test` never compare them, and `query` reports the actual one.
