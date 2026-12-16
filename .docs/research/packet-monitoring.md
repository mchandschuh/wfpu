# Packet monitoring: proposal

Status: **phase 1 implemented** (`src/Wfpu.Core/Monitor`), phases 2 and 3 proposed. `--stream` has been run on a real machine; the timed capture
has only been tested against a fake `pktmon`. wfpu recognises the English `pktmon status` and `filter list` answers and refuses
otherwise. Goal: make it easy to capture packets now, stream filtered
packet metadata in real time next, and feed a network monitoring / threat detection tool later.

## What Windows offers

| Source | Gives | Does not give | Use |
|---|---|---|---|
| `pktmon.exe` | In-box capture to ETL, conversion to pcapng/text | Process identity; a stable machine-readable live output | Timed captures (phase 1) |
| Packet Monitor API (`PktMonApi.dll`) | Live sessions, capture constraints, a per-packet callback | Process identity | Live streaming (phase 2) |
| WFP net events (`FwpmNetEventSubscribe`) | Drops (and allows) with filter id, layer, application id, user | Packet bytes | Attribution and detection (phase 3) |
| ETW `Microsoft-Windows-Kernel-Network` | Connections with process id | Packet bytes, drop reasons | Optional attribution for allowed traffic |

Checked on build 28000: the `pktmon` help text, and `PktMonApi.dll` exporting `PacketMonitorInitialize`,
`CreateLiveSession`, `AddCaptureConstraint`, `CreateRealtimeStream`, `AttachOutputToSession`,
`SetSessionActive`, `EnumDataSources` and `AddSingleDataSourceToSession`.

## Facts that shape the design

- `pktmon` filters and its session are machine-wide. A second `pktmon start`, or the boot capture task,
  overwrites a running capture ([findings](../findings.md) #19).
- At most 32 filters. Two `-i` or `-p` values mean "both", not "either", and direction is not distinguished.
- A packet is logged once per component it passes, so capture `--comp nics` by default to avoid duplicates.
- `etl2pcap` leaves dropped packets out; `--drop-only` writes only them.
- Packets are cut to 128 bytes by default.
- Everything needs elevation.

## Phase 1: `wfpu monitor` (timed capture)

```
wfpu monitor --for 60s [-o|--output <file.pcapng>] [--ip <addr|cidr>] [--port <n>] [--proto tcp|udp|icmp]
             [--full] [--all-components] [--keep-etl]        (--for defaults to 60s, 5s to 1h)
wfpu monitor --stream      (pktmon real-time text on stdout; no files)
wfpu monitor stop
wfpu monitor --reset-pktmon
```

1. Check elevation. **Refuse** if a capture is running or any `pktmon` filter exists: `filter remove`
   deletes all filters, not only ours.
2. Add filters, then `pktmon start --capture --comp nics --file-size 512` into a new ETL file.
3. Wait for `--for` or Ctrl+C. Stop and remove the filters in `finally`.
4. Convert: `<name>.pcapng`, and `<name>.drops.pcapng` for drops. Print both paths.

- Run `%SystemRoot%\System32\pktmon.exe` by full path.
- Default output is `%ProgramData%\wfpu-captures`, limited to administrators and the user who captured. Captures hold
  addresses and, with `--full`, payloads.
- A killed process cannot clean up (PowerShell can terminate a piped command on Ctrl+C). A SYSTEM task,
  started with the capture and outside its process tree, watches the owner and stops the capture when it
  goes. The same task has a deadline trigger for reboots. `monitor stop` and `--reset-pktmon` are manual.
- `--json` returns the usual single envelope with the file paths.

## Phase 2: `wfpu monitor --live` (streaming metadata)

Use the Packet Monitor API. Do not parse `pktmon -m real-time` console text.

- A new library, `Wfpu.Monitor`, exposing `IAsyncEnumerable<PacketRecord>`, so the CLI and the later
  monitoring tool share it.
- `PacketRecord`: time, direction, interface, MACs, IPs, protocol, ports, TCP flags, length, component,
  drop reason. No payload unless asked.
- The callback only copies the header bytes into a bounded queue; parsing happens on another thread.
  Count and report both queue drops and the API's missed-packet counters. A detector must know when it
  was blind.
- Coarse filtering in capture constraints; anything richer in user mode.
- Output: a table, or with `--json` one JSON object per line. This is a deliberate exception to the
  "one envelope" CLI contract and needs documenting.

## Phase 3: attribution and detection

- Subscribe to WFP net events and join them to packets on the 5-tuple and time. On a default-deny machine,
  "which program tried to reach where, and which filter stopped it" is the strongest signal, and `wfpu`
  can name its own filters. This needs no packet capture, so it could also implement `query drops`.
- Turning on net event collection changes engine-wide settings, so it must be explicit and restored.
- Detection rules (new destination for a program, blocked beaconing, port scans) belong in the monitoring
  tool, consuming this stream. They do not belong in `wfpu`.

## Fit with the repository

- `NativeSafetyTests` allows only read-only imports outside `FwpmWrite`. Put the capture imports in
  `Wfpu.Monitor` with its own pinned list, as `FwpmWrite` has.
- No new NuGet packages are needed (offline build).

## Verify before phase 2

A throwaway probe, like `tools/Wfpu.BootProbe`:

1. Struct layouts and signatures. SDK 10.0.26100 here has no `packetmonitor` header, and the official pages
   could not be fetched from this machine.
2. Minimum Windows version. A third-party write-up says Windows 11 24H2 and Server 2025.
3. Whether an API session coexists with a running `pktmon.exe` capture.
4. Whether WFP blocks show up as Packet Monitor drops at all (reported as not visible in 2021).
5. Loss rate under load.

## Sources

- [Packet Monitor overview](https://learn.microsoft.com/en-us/windows-server/networking/technologies/pktmon/pktmon)
- [Packet Monitor API reference](https://learn.microsoft.com/en-us/windows/win32/pktmon/pktmon-reference)
- [PacketMonitorCreateRealtimeStream](https://learn.microsoft.com/en-us/windows/win32/pktmon/packetmonitor/nf-packetmonitor-packetmonitorcreaterealtimestream)
- [In Detail: PktMon](https://gary-nebbett.blogspot.com/2021/05/pktmon.html) (third party)
- [FwpmNetEventSubscribe2](https://learn.microsoft.com/en-us/windows/desktop/api/fwpmu/nf-fwpmu-fwpmneteventsubscribe2)

Microsoft pages were read only as search excerpts.
