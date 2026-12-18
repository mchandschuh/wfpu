# wfpu

Lock down a Windows machine's network from one JSON file: block everything, then allow only what you
name. `wfpu` (Windows Filtering Platform Utility) shows what it would change before it changes it,
and can undo it automatically if you lose your connection.

## Quick start

You need 64-bit Windows, the [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0)
(10.0.401 or later), and an administrator account. Have console access: a lockdown can cut off a
remote session.

**1. Build** (normal PowerShell):

```powershell
git clone https://github.com/mchandschuh/wfpu.git
cd wfpu
dotnet restore wfpu.slnx -s https://api.nuget.org/v3/index.json   # first time only: downloads packages
dotnet publish src\Wfpu.Cli -c Release -o out\wfpu
```

**2. Pick a profile.**

| Profile | Leaves open |
|---|---|
| [`block-all.json`](profiles/block-all.json) | Loopback only |
| [`claude-only.json`](profiles/claude-only.json) | Claude Code to the Anthropic API, and DHCP |

For `claude-only`, set `programs.claude.path` in the file to your `claude.exe` (`where.exe claude`), and
see the [Claude Code settings](profiles/README.md#claude-code-settings).

**3. Preview, apply, confirm** (elevated PowerShell, in the `wfpu` folder):

```powershell
.\out\wfpu\wfpu.exe plan  profiles\claude-only.json --mode replace     # changes nothing
.\out\wfpu\wfpu.exe apply profiles\claude-only.json --mode replace --confirm-timeout 300
.\out\wfpu\wfpu.exe confirm    # keep it; without this it reverts after 300 seconds
```

The lockdown survives reboots.

**Undo:**

```powershell
.\out\wfpu\wfpu.exe revert                      # back to the state before the last apply
.\out\wfpu\wfpu.exe remove-all --yes-i-am-sure  # remove everything wfpu applied
```

## Everyday commands

Run these elevated, as `.\out\wfpu\wfpu.exe <command>`. Add `--help` to any command for its options.

| Command | What it does |
|---|---|
| `query summary` | What is enforced right now |
| `query applied` | What wfpu last applied |
| `history` | Which file was applied and when, with confirms, reverts and removals. Needs no elevation |
| `test <file>` | Has the machine drifted from the file? (exit 0 no, 3 yes) |
| `apply profiles\sets\github.json --mode merge` | Add a [rule set](profiles/README.md#rule-sets) |
| `apply profiles\sets\github.json --mode remove` | Take it out again |
| `allow example.com --for 30m` | Open one site temporarily |
| `disallow example.com` | Close it early |

## Capturing packets

```powershell
.\out\wfpu\wfpu.exe monitor --for 30s -o C:\Captures\web.pcapng --port 443   # elevated
```

`monitor` runs `pktmon`, converts the result and prints the paths: `web.pcapng`, and `web.drops.pcapng` for
dropped packets. Open them in Wireshark.
It also writes `web.activity.json`: the names each program looked up with the addresses returned, and each
program's outbound connections, allowed and blocked. It turns the DNS Client log on for the capture and
back off after. Connections need WFP connection auditing. A program with its own DNS resolver (Chrome by
default) shows up only as traffic to port 53, without names. Without `-o` they go to `%ProgramData%\wfpu-captures`.

It also writes `web.report.json`, the traffic sorted for review: every remote address and port with who
talked to it (a Windows program, WSL, or WSL after NAT), bytes each way, the names it goes by (TLS, HTTP,
DNS, hosts pins), whether the applied config lists it, and flags such as `unlisted`, `no-name`,
`upload-heavy` and `unanswered`. It also lists the connections Windows blocked. The file starts with a
`guide` that explains each field, so it can be handed to a person or a model as it is.

- `--report-output <path>` puts the report elsewhere: a `.json` file, or a folder.
- `monitor report <capture.pcapng>` builds the report again from an earlier capture. It needs no elevation.
- Windows cannot see which Linux process sent WSL traffic, so `wsl` sources have no program.
- Server names are often past the first 128 bytes. Use `--full` when the names matter; a file applied with
  `apply.monitor` keeps 768 bytes of each packet.
- `monitor --stream` prints packets to stdout as they arrive instead, until Ctrl+C, and writes no files.
  It is `pktmon`'s own text, so it can be piped but not used with `--json`.
- `--ip`, `--port` and `--proto` narrow the capture. Packets are cut to 128 bytes unless you pass `--full`.
- Ctrl+C stops early. If `wfpu` is killed or its window closed, a scheduled task notices and stops the capture.
- `monitor --reset-pktmon` stops **any** `pktmon` capture and removes **all** its filters. Use it when
  `monitor` refuses to start because something is left over.
- It refuses to start if `pktmon` is already capturing or has filters, so it never replaces yours.
- Captures contain addresses and, with `--full`, payloads. Don't share or commit them.

## Temporary changes and elevated access

`--confirm-timeout <time>` is also an auto-revert. Apply a change that opens more than usual, **don't
confirm it**, and it stays live for that long (`90s`, `10m`, `1h` or a number of seconds; 30s to 24h) before wfpu puts the previous state
back. It works with any `apply`, and still happens if the machine reboots in between.

```powershell
# web access for 10 minutes
.\out\wfpu\wfpu.exe apply profiles\sets\outbound-http-and-https.json --mode merge --confirm-timeout 10m
.\out\wfpu\wfpu.exe revert --if-pending   # only to close it early; does nothing after the timer fires
```

- **Don't run `confirm`** unless you want to keep the change.
- **One at a time.** Until the change is reverted or confirmed, every other `apply` is refused, including
  `--mode remove`. Use `revert --if-pending` to close it early.
- **Close it with `revert --if-pending`, not plain `revert`.** If the timer has already fired, plain
  `revert` still goes back to the most recent snapshot, which may undo more than you meant.
- **It only covers what the apply changes.** If the machine already matches, nothing is applied, no timer
  starts, and what was open stays open.

A file can insist on being applied this way, and on being captured while it is open:

```json
"apply": { "requireConfirmTimeout": true, "monitor": true }
```

`apply` then refuses the file without `--confirm-timeout` (at most `1h` with `monitor`), starts a
[capture](#capturing-packets) just before the change, and keeps running. Ctrl+C, `revert --if-pending` from
another prompt, or the timer ends it: the change is reverted, then the capture is finished and its files are
printed. `--mode remove` ignores the setting ([details](.docs/cli/03-apply.md#monitored-applies)).

The file can also supply the options, so that `wfpu apply file.json` is enough:

```json
"apply": { "requireConfirmTimeout": true, "monitor": true, "defaults": { "mode": "merge", "confirmTimeout": "1h", "yes": true } }
```

Anything typed on the command line wins. The default timeout is not used with `--mode remove`.
`"reportOutput": "C:\\Reports"` in the same section (or `apply --report-output`) says where the traffic report goes.

To open a single site for a while, `allow example.com --for 30m` does it without a config file.

## What it covers

The Windows Filtering Platform (WFP) at the Ethernet (MAC frame), IP-packet and transport layers,
Windows Firewall, the Hyper-V firewall for WSL, WLAN SSID filters, hosts-file pins and host
hardening. For WSL, add [`claude-wsl.json`](profiles/claude-wsl.json). For a worked example of every
section, with two known networks and MAC pinning, see [`.docs/cli/examples/`](.docs/cli/examples/README.md).

## Status

Implemented: `query` views (what is enforced right now, including what `wfpu` last applied and
the boot-time policy), `validate` / `plan` / `test` for configs, and `apply` (replace, merge, remove),
`confirm`, `revert`, `remove-all`, `allow` and `disallow` for the **wfp, link, firewall, hosts and hyperv scopes**
(persistent filters plus boot-time blocks in one WFP transaction, then firewall rules, hosts pins
and the WSL firewall, verified, with an optional dead-man revert). WLAN, `.wslconfig` and the other
scopes are still plan-only. All WFP writes go through nine reviewed functions in one class, and a
unit test pins that list.

Design principles:

- **Persistent, owned objects.** Filters live under a fixed `wfpu` provider and sublayers, are
  persistent (they survive reboots), and are found by deterministic keys, not session-specific IDs.
- **Reproducible.** Keys and compared properties never depend on run-time numbers: interfaces are
  matched by adapter identity (LUID from the adapter GUID), never ifIndex; filter keys are derived
  from content, not list positions. The same config gives the same objects after every reboot.
- **The machine is the source of truth.** What was applied is recorded in the `wfpu` WFP provider's
  own data, so `wfpu query applied` reads it back from BFE.
- **Boot covered.** Global boot-time blocks cover the window before BFE starts
  ([research](.docs/research/boot-time-filtering.md)).

Start here: [`.docs/README.md`](.docs/README.md).

## Build

`nuget.config` restores from the local package cache only, so after the first restore (see
[Quick start](#quick-start)) no network access is needed.

```powershell
dotnet test wfpu.slnx -c Release                      # build + unit tests
dotnet publish src\Wfpu.Cli -c Release -o out\wfpu    # framework-dependent build -> out\wfpu\wfpu.exe
dotnet pack src\Wfpu.Core -c Release -o out\pkg       # optional: library package for other applications
```

Layout: `src/Wfpu.Core` (reusable library: readers, `IQueryService`, config parser/validator,
compiler, planner, JSON envelope), `src/Wfpu.Cli` (`wfpu.exe`), `tests/Wfpu.Tests` (xUnit, synthetic
data only), `profiles/` (ready-to-use configs), `tools/gen-wfp-names.mjs` (regenerates the WFP GUID
name table from the Windows SDK headers). Every command supports `--json`
([library and JSON contract](.docs/cli/07-library-and-json.md)). Live test set: `.\Test-Wfpu.ps1`
([guide](.docs/cli/06-testing-query.md)).

> `out\test-results\` (written by `Test-Wfpu.ps1`) contains details of your machine: adapters,
> addresses, filters. It is gitignored; don't publish it.
