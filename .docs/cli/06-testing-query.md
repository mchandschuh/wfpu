# 06: Testing a build (read-only `query`, `validate`, `plan`, `test`)

This build only has **read-only** commands. It can't add, change or delete WFP filters,
firewall rules, WLAN filters or anything else:

- The WFP interop declares only open/enumerate/free functions (plus the pure
  `ConvertInterfaceGuidToLuid`). `NativeSafetyTests` fails the build if any other native import appears.
- The WFP engine handle is opened **without** `FWPM_SESSION_FLAG_DYNAMIC`, so it owns nothing, and
  closing it removes nothing.
- The Hyper-V reader runs only `Get-NetFirewallHyperV*` cmdlets (also enforced by a test).

Side effects: each view that reads the Hyper-V firewall (`summary`, `wsl`, a `plan` that includes
the `hyperv` scope) starts `powershell.exe` once. If PowerShell transcription is enabled by policy,
that writes a transcript. Nothing else is written.

> **If your current lockdown lives in a dynamic WFP session** (filters added from a PowerShell
> window with `FWPM_SESSION_FLAG_DYNAMIC`), don't run anything in that window, and don't close it:
> closing it removes the filters. Use a new window for everything below.

## Automated run

[`Test-Wfpu.ps1`](../../Test-Wfpu.ps1) at the repository root builds, runs the unit tests, publishes,
and checks machine-independent invariants of every view, printing PASS/FAIL/INFO per check. Run it
from an **elevated** prompt for the full set (non-elevated runs skip the elevated checks):

```powershell
cd <repo>
Set-ExecutionPolicy -Scope Process Bypass   # only if script execution is restricted
.\Test-Wfpu.ps1                              # -SkipBuild to reuse out\wfpu\wfpu.exe
.\Test-Wfpu.ps1 -Config my-lockdown.json     # also validate/plan/test your own config
```

Exit 0 = all checks passed. Every output (text and JSON per view, `report.txt`) is saved under
`out\test-results\<timestamp>\` (gitignored; it contains your machine's details, so don't commit it).

What it checks:

- Every view returns a valid JSON envelope with a documented exit code.
- Every filter on every layer decodes (no raw GUIDs), and filter IDs match `netsh wfp show filters`.
- `query filters --boot-time` either lists the boot-time policy or reports why it can't.
- `query applied` returns a view (with or without anything applied).
- Every example in `.docs/cli/examples` and every profile in `profiles/` validates.
- With `-Config`: `validate` passes, `plan --mode replace` runs, and `plan` without `--mode` is a usage error.

## 1. Build (normal, non-elevated prompt)

```powershell
dotnet test wfpu.slnx -c Release                    # expect: Passed! Failed: 0
dotnet publish src\Wfpu.Cli -c Release -o out\wfpu  # expect: no errors; out\wfpu\wfpu.exe exists
.\out\wfpu\wfpu.exe version                         # wfpu 0.1.0+<git commit> (.NET 10…); JSON schema v1
.\out\wfpu\wfpu.exe query --help
```

Restore uses only the local package cache (`nuget.config`), so this works offline once the
packages are cached.

## 2. Non-elevated run

```powershell
.\out\wfpu\wfpu.exe query summary; "exit=$LASTEXITCODE"
```

Expect `WFP  unknown (needs elevation)`, audit settings shown as `?`, `unavailable:` lines for WFP
and audit, and **exit=7** (partial view). Firewall, WLAN, names and WSL lines are filled in.

`.\out\wfpu\wfpu.exe query filters; "exit=$LASTEXITCODE"` should print "needs elevation" and give **exit=6**.

## 3. Elevated run

```powershell
$w = '.\out\wfpu\wfpu.exe'
& $w query summary; "exit=$LASTEXITCODE"            # exit 0, no unavailable: lines
& $w query applied                                  # what wfpu last applied (nothing yet on a fresh machine)
& $w query interfaces                               # adapters with ifIndex, GUID, gateway IP + MAC, SSID
& $w query filters --interface Wi-Fi                # filters naming that adapter, by ifIndex or LUID
& $w query filters --boot-time                      # the boot-time policy (enforced until BFE starts)
& $w query sublayers
& $w query sessions                                 # dynamic sessions = candidate owners of volatile filters
& $w query firewall; & $w query wlan; & $w query names; & $w query wsl; & $w query audit
```

What to look for:

- `summary` warns about **volatile** lockdown-style filters (F#1) if your lockdown is a dynamic session.
  Those filters vanish on reboot; `query sessions` lists the process that may own them.
- `interfaces` warns about any **physical adapter that is up with no link-layer filters** (F#5).
  Plug in USB Ethernet or tether a phone to see it appear.
- `filters --interface` accepts an alias, a GUID or an ifIndex. It matches by adapter identity, so
  filters that name the adapter by LUID (as `wfpu` creates them) and by ifIndex (as hand-made
  filters usually do) both show up.

Other filter options: `--layer L2`, `--sublayer <name>`, `--action BLOCK`, `--persistence persistent`,
`--managed`, `--foreign`, `--all-layers` (adds ALE and MPSSVC filters; much longer), `--json`.

### JSON and exit codes

Every command accepts `--json` and writes exactly one envelope ([07-library-and-json.md](07-library-and-json.md)).

```powershell
$s = & $w query summary --json | ConvertFrom-Json
$s.exitCode; $s.elevated; $s.data.wfp
(& $w query applied --json | ConvertFrom-Json).data.managedObjects
& $w query access --json                    # ok=false, error.code=not_implemented, exit 2
& $w query filters --persistence x --json   # ok=false, error.code=usage, exit 2
```

## 4. Config pipeline

```powershell
& $w validate profiles\claude-only.json
& $w plan profiles\claude-only.json --mode replace     # what apply would do, against this machine
& $w test profiles\claude-only.json --scope wlan       # 0 = in sync, 3 = drift, 7 = partial
```

See [08-validate-plan-test.md](08-validate-plan-test.md) for reading the output.

## Known limitations of this build

- `access`, `check`, `drops`, `foreign` and `host` aren't implemented. Neither is `apply`.
- `plan`/`test` can't read adapter bindings yet: they are always `unknown`, so a full plan exits 7.
- `firewall` reads the local policy store through COM. It shows display names, not the unique rule `Name`.
- WFP enumeration, audit policy, and the capture task need elevation.
- Struct layouts are for 64-bit only. The binary refuses to run as a 32-bit process.
