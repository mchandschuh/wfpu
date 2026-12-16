# windows-wpf-util: `wfpu`

`wfpu` (Windows Filtering Platform Utility) declares a Windows network lockdown in one JSON file
and keeps the machine in sync with it. It covers the Windows Filtering Platform (WFP) at the
Ethernet (MAC frame), IP-packet and transport layers, Windows Firewall, the Hyper-V firewall for
WSL, WLAN SSID filters, hosts-file pins and host hardening.

Typical uses:

- **Block everything**: [`profiles/block-all.json`](profiles/block-all.json).
- **Block everything except Claude Code → Anthropic API**: [`profiles/claude-only.json`](profiles/claude-only.json)
  (with `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`; see [`profiles/README.md`](profiles/README.md)),
  optionally plus WSL: [`profiles/claude-wsl.json`](profiles/claude-wsl.json).
- A worked, every-section example with two known networks and MAC pinning:
  [`.docs/cli/examples/`](.docs/cli/examples/README.md).

> Naming note: the platform is **WFP** (Windows Filtering Platform). The repository name keeps
> the `wpf` spelling.

## Status

Implemented: `query` views (what is enforced right now, including what `wfpu` last applied and
the boot-time policy), `validate` / `plan` / `test` for configs, and `apply --mode replace`,
`confirm`, `revert` and `remove-all` for the **wfp, link, firewall, hosts and hyperv scopes**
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

Needs the .NET 10 SDK (`global.json`). `nuget.config` restores from the local package cache only,
so once the packages are cached no network access is needed.

```powershell
dotnet test wfpu.slnx -c Release                      # build + unit tests
dotnet publish src\Wfpu.Cli -c Release -o out\wfpu    # framework-dependent build -> out\wfpu\wfpu.exe
dotnet pack src\Wfpu.Core -c Release -o out\pkg       # optional: library package for other applications
```

Try (elevated for the WFP part):

```powershell
out\wfpu\wfpu.exe query summary
out\wfpu\wfpu.exe plan profiles\claude-only.json --mode replace
```

Layout: `src/Wfpu.Core` (reusable library: readers, `IQueryService`, config parser/validator,
compiler, planner, JSON envelope), `src/Wfpu.Cli` (`wfpu.exe`), `tests/Wfpu.Tests` (xUnit, synthetic
data only), `profiles/` (ready-to-use configs), `tools/gen-wfp-names.mjs` (regenerates the WFP GUID
name table from the Windows SDK headers). Every command supports `--json`
([library and JSON contract](.docs/cli/07-library-and-json.md)). Live test set: `.\Test-Wfpu.ps1`
([guide](.docs/cli/06-testing-query.md)).

> `out\test-results\` (written by `Test-Wfpu.ps1`) contains details of your machine: adapters,
> addresses, filters. It is gitignored; don't publish it.
