# Research: locking the network down during boot

**Status: research. Nothing here has been applied to a machine.** The read-only parts
(enumerating the boot-time policy) are implemented; everything that changes boot policy needs an
explicit, approved experiment on a machine you can recover (see [Experiment plan](#experiment-plan)).

## The question

Persistent WFP filters are re-applied by the Base Filtering Engine (BFE) when it starts. Between
the TCP/IP stack coming up and BFE applying policy, what is enforced? Can we make that window
deny-by-default, so a machine is never briefly open during boot?

## What the platform provides

| Object | Lifetime | Enforced |
|---|---|---|
| Dynamic filter (`FWPM_SESSION_FLAG_DYNAMIC`) | Until the owning session closes | While BFE runs and the session is open |
| Persistent filter (`FWPM_FILTER_FLAG_PERSISTENT`, 0x1) | Until deleted; stored by BFE | From BFE start, every boot |
| Boot-time filter (`FWPM_FILTER_FLAG_BOOTTIME`, 0x2) | Until deleted; stored for the TCP/IP driver | From TCP/IP driver start **until BFE starts**; BFE then replaces the whole boot-time policy with the persistent policy |

So the deny-by-default chain for a boot is: **boot-time filters → (BFE starts) → persistent
filters**. With both in place there is no unfiltered window from the WFP point of view.

Windows Firewall already installs its own boot-time policy when the firewall is enabled (shown by
`netsh wfp show boottimepolicy`). That is the baseline `wfpu` adds to, not replaces.

### From the SDK headers (Windows SDK 10.0.26100)

- `fwpmtypes.h`: `FWPM_FILTER_FLAG_PERSISTENT` 0x1, `FWPM_FILTER_FLAG_BOOTTIME` 0x2. Persistent and
  boot-time are separate objects; one filter can't be both, so a lockdown that covers boot has two
  sets of filters.
- `fwptypes.h`: `FWP_FILTER_ENUM_FLAG_BOOTTIME_ONLY` (0x4) and `FWP_FILTER_ENUM_FLAG_INCLUDE_BOOTTIME`
  (0x8) exist for `FWPM_FILTER_ENUM_TEMPLATE0.flags`. But `FWP_FILTER_ENUM_VALID_FLAGS` lists only
  `BEST_TERMINATING_MATCH | SORTED`, so BFE may reject them. **Open: does enumeration of boot-time
  filters work after BFE has started?** `wfpu query filters --boot-time` tries it per layer and
  reports the HRESULT if BFE rejects it.
- `fwpmu.h`: `FWPM_CONDITION_INTERFACE` is `FWPM_CONDITION_IP_LOCAL_INTERFACE` (the adapter LUID).
  `FWP_CONDITION_FLAG_IS_LOOPBACK` is 0x1 on the `FLAGS` condition, which the IP-packet layers carry.

## What `wfpu` compiles today

With `persistence.bootTimeBlock: true` (the default for persistent configs) and a blocking
`defaults.wfp`:

| Filter | Layer | Conditions | Weight |
|---|---|---|---|
| `wfpu persistence.bootTimeBlock ip-in-boot-block` | `INBOUND_IPPACKET_V4` | `FLAGS has-none IS_LOOPBACK` | 0, BLOCK |
| `… ip-out-boot-block` | `OUTBOUND_IPPACKET_V4` | same | 0, BLOCK |
| `… ip6-in-boot-block` | `INBOUND_IPPACKET_V6` | same | 0, BLOCK |
| `… ip6-out-boot-block` | `OUTBOUND_IPPACKET_V6` | same | 0, BLOCK |

Design choices, each an assumption to verify:

- **Global, not per interface.** At boot-time adapters are still arriving; a LUID condition would
  only cover adapters that exist and match. Global blocks fail closed for every adapter, including
  ones plugged in while the machine was off.
- **Loopback exempt.** Services that talk to themselves over 127.0.0.1/::1 during boot keep working.
- **IPv6 included.** IPv6 is tabled for allow rules, but nothing should leave over IPv6 during boot either.
- **No permits.** DHCP and everything else wait until BFE applies the persistent policy (DHCP
  retries, so a few seconds' delay is harmless).
- **Sublayer `wfpu-guard`.** **Open:** whether a boot-time filter may reference a custom sublayer
  and a non-built-in provider. If not, the fallback is the Universal sublayer and no provider (then
  ownership is by key only).

`plan` and `test` compare these against the boot-time enumeration. If BFE rejects the enumeration,
they are reported `unknown` (and don't make the run partial).

## Open questions

1. Is boot-time enumeration supported after BFE starts (flags 0x4/0x8)? If not, is
   `netsh wfp show boottimepolicy` (which writes an XML file) the only read-back?
2. Does `FwpmFilterAdd0` accept `FWPM_FILTER_FLAG_BOOTTIME` with a `providerKey` and a custom
   `subLayerKey`? Does the custom sublayer itself need to be boot-time or persistent?
3. Which conditions are honoured at boot-time (`FLAGS` on IP-packet layers; LUID conditions)?
4. Where does BFE store boot-time policy, and does a BFE restart (not a reboot) re-enter boot-time
   enforcement? (Expected: no; BFE applies persistent policy directly.)
5. How does the wfpu boot policy interact with Windows Firewall's own boot-time filters (MPSSVC)?
   Block wins across sublayers, so it should only add restrictions.
6. How long is the window in practice? A pktmon boot capture (`capture.bootTask`) shows the first
   packets and when DHCP succeeds.
7. Do WSL and Hyper-V start before BFE? (Expected: no; both depend on BFE.)

## Read-only checks (safe today)

```powershell
# elevated, read-only
wfpu query filters --boot-time --all-layers           # boot-time policy, or why it can't be read
netsh wfp show boottimepolicy file=$env:TEMP\boottime.xml   # independent view (writes only the file)
wfpu query filters --persistence boottime             # boot-time filters visible in the normal enumeration, if any
```

`Test-Wfpu.ps1` runs the first one and reports what it found.

## Experiment plan

**Changes boot policy and needs a reboot: run only with explicit approval, on a machine with
console access and a tested way back.** Do it on a VM or spare machine first.

1. Baseline: save the outputs of the read-only checks above, and a pktmon boot capture of one
   normal boot.
2. Add **one** boot-time block (outbound IPv4, loopback exempt) with the wfpu provider in
   `wfpu-guard`, in a transaction. Record the HRESULT. If it is rejected, retry with the
   Universal sublayer and no provider, and record which combination works (question 2).
3. Read it back with `wfpu query filters --boot-time` and with `netsh wfp show boottimepolicy`
   (question 1).
4. Reboot with the boot capture on. Confirm no outbound IPv4 before BFE starts, and that DHCP
   succeeds once persistent policy is in place (questions 3, 6).
5. Remove the filter by key (`FwpmFilterDeleteByKey0`), reboot, and confirm the baseline again.
6. Only then enable `bootTimeBlock` in `apply`, with the four filters above.

Rollback: boot-time filters don't block BFE from starting, so a bad boot-time filter is removed
after boot by key, from an elevated prompt. Keep local console access (no remote session depends
on the network during the test).

## Other ways to shrink the boot window

- **Keep Windows Firewall enabled**: its boot-time policy covers the window even without wfpu's.
- **WLAN**: SSID allow/deny filters live in the WLAN service; with `denyAllOthers`, only known
  networks are joinable, and only after the service starts.
- **Adapter gating** (idea): keep physical adapters disabled at boot and enable them only after
  `wfpu test` passes. This is a stronger guarantee, but it needs a SYSTEM service or task, and a
  failure leaves the machine offline (fail closed).
- **Bindings**: unbinding file sharing and NetBIOS (`host.bindings`) removes listeners that would
  otherwise be reachable as soon as an adapter comes up.
