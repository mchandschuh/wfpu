# `wfpu`: CLI design specification

> **Status: wfp/link apply build.** Implemented: the `query` views `summary`, `applied`, `interfaces`,
> `filters` (incl. `--boot-time`), `sublayers`, `sessions`, `firewall`, `wlan`, `names`, `wsl` and `audit`, the config
> pipeline `validate`, `plan` and `test` ([08-validate-plan-test.md](08-validate-plan-test.md)), and
> `apply` / `confirm` / `revert` / `remove-all` for the **wfp, link, firewall, hosts and hyperv scopes**
> ([03-apply.md](03-apply.md#implemented-in-this-build)).
> Code: `src/Wfpu.Core` library + `src/Wfpu.Cli`; every command supports `--json`. Still design only:
> apply for other scopes, `query access/check/drops/foreign/host`, `export`, full snapshots.
> Testing: [06-testing-query.md](06-testing-query.md).
> `wfpu` (Windows Filtering Platform Utility) is a
> working name. This spec turns a hand-built lockdown procedure into a tool, and addresses the
> lessons in [../findings.md](../findings.md) (cited below as "F#n").

## Goals

1. **Query:** answer "what can talk to what, right now?" Who (program/service) can reach where
   (address, port, protocol), on which interface, and which layer allows or blocks it. Read-only.
2. **Declare:** describe the whole lockdown in **one JSON file**: firewall baseline, WFP filters,
   WLAN allowlist, hosts pins, host hardening, WSL, auditing and capture. The core is a list of
   **unified rules**, each "port / protocol / program / address, subnet or range (+ optional
   MAC) → allow | deny". Each rule compiles into every layer that has to agree: L2/MAC filter,
   WFP filter, Windows Firewall or Hyper-V (WSL) firewall rule.
3. **Apply** a JSON file in three modes:
   - **merge** (additive): add or update the items in the file; leave everything else alone.
   - **remove** (subtractive): remove the items named in the file; leave everything else alone.
   - **replace** (complete): make the managed state equal to the file. The result is the same as
     "delete all, then apply", but it never passes through a more-open state.
4. **Verify:** detect drift between a file and the live machine, with exit codes suitable for a
   scheduled check.

## Non-goals (v1)

- Managing objects that `wfpu` doesn't own (Windows built-in firewall rules, built-in
  `WslCore-*` Hyper-V rules, third-party WFP providers). It **reports** them, but never edits or deletes them.
  The one deliberate exception is the built-in-rule baseline (see the [config format](02-config-format.md), `firewall.builtinAllowRules`).
- IPv6 allow rules (tabled). v1 assumes IPv6 is blocked at L2, as it is today.
- Per-process control *inside* WSL. Hyper-V rules apply to the whole WSL VM.
- Hostname-based enforcement (SNI or DNS filtering). Names resolve only through hosts pins.

## Design principles

| Principle | Consequence |
|---|---|
| **Fail closed** | Every operation is ordered so the machine is never more open mid-apply than at the start or end. WFP changes are a single transaction. See [03-apply.md](03-apply.md#safe-ordering) |
| **Own what you touch** | Every object `wfpu` creates carries an ownership marker: WFP provider key, firewall rule group, hosts-line tag. Untaggable state goes in a ledger. Nothing unmarked is ever deleted |
| **Stable identity** | Each config item has an `id`, and object keys are derived from it deterministically. That is what makes merge, remove and replace well-defined, and makes re-applying idempotent |
| **Persistent by default** | Filters are `FWPM_FILTER_FLAG_PERSISTENT`, with optional boot-time blocks. No policy depends on a process staying alive (F#1) |
| **Library first** | All logic lives in `Wfpu.Core` (a plain .NET library). The CLI is a thin front end, so larger applications can compose the same queries |
| **Plan before change** | `apply` always computes and prints a plan first. `--dry-run` stops there |
| **Machine-readable** | Every command supports `--json`: one envelope on stdout, errors included ([07](07-library-and-json.md)). Exit codes are documented |

## Command tree

```
wfpu query <view> [filters] [--json]      read-only views of live state          → 01-query.md
    summary | access | check | interfaces | filters | sublayers | firewall
    | wlan | names | host | wsl | audit | drops | sessions | foreign
wfpu version                              tool version and JSON schema version
wfpu export [--scope …] [-o file.json]    live managed state → config JSON       → 02-config-format.md
wfpu validate <file.json> [--mode <m>]    schema + semantic validation (read-only) → 02, 08
wfpu plan  <file.json> --mode <m>         diff file vs live, show actions        → 03-apply.md, 08
wfpu apply <file.json> --mode <m>         plan, confirm, snapshot, execute, verify → 03-apply.md
wfpu confirm | wfpu revert                finish or undo a dead-man apply         → 03-apply.md
wfpu history [--limit n|--all] [--details] what was applied, reverted, removed    → 03-apply.md
wfpu test  <file.json>                    drift check (exit code 0/3/7)          → 03-apply.md, 08
wfpu snapshot [list|create|restore <id>]  full pre-change backups                → 03-apply.md
wfpu monitor [--for 60s] [-o f.pcapng]    timed pktmon capture → pcapng       → ../research/packet-monitoring.md
wfpu monitor stop                         finish an interrupted capture
wfpu remove-all --yes-i-am-sure           break-glass: delete every owned object → 03-apply.md
```

Global options: `--json`, `--scope <list>` (see below), `--no-color`, `-v/--verbose`,
`--state-dir <path>` (default `%ProgramData%\wfpu`).

### Scopes

Each part of a config is a **scope**. Every command can be limited with
`--scope wfp,firewall,…`, and the default is all scopes.

| Scope | Manages | Underlying API |
|---|---|---|
| `link` | L2 EtherType allowlist per interface, plus MAC peer allowlist from rules' `remoteMac` | WFP MAC-frame layers |
| `wfp` | IP and transport filters generated from `rules` (allow → `wfpu-guard`, deny → `wfpu-deny`) plus defaults | WFP IPv4 packet and transport layers |
| `firewall` | Profile defaults, built-in-rule baseline, host-program rules generated from `rules` | `NetSecurity` / `INetFwPolicy2` |
| `hyperv` | WSL VM firewall settings (incl. `AllowHostPolicyMerge`) and VM rules generated from `rules` | `MSFT_NetFirewallHyperV*` CIM |
| `wsl` | Managed keys of `%USERPROFILE%\.wslconfig` (`networkingMode`, `dnsTunneling`, …) | INI file + `wsl --shutdown` (opt-in) |
| `wlan` | SSID allow/deny filters | `WlanSetFilterList` / `netsh wlan` |
| `hosts` | hosts-file pins | `%SystemRoot%\System32\drivers\etc\hosts` |
| `host` | Adapter bindings, registry tweaks | `NetAdapter` / registry |
| `audit` | WFP audit subcategories | `AuditSetSystemPolicy` / `auditpol` |
| `capture` | pktmon boot task | Task Scheduler |

## Elevation

| Command | Non-elevated | Elevated |
|---|---|---|
| `query firewall/wlan/names/host/interfaces` | full | full |
| `query filters/access/check/sessions/foreign` | **degraded**: firewall layer only, WFP shown as `unknown` (enumerating WFP needs admin) | full |
| `query drops/audit` | no (Security log needs admin) | full |
| `validate`, `history` | full | full |
| `plan/test/export` | degraded, as above | full |
| `apply/remove-all/snapshot/confirm/revert` | refused | full |

## Exit codes (all commands)

| Code | Meaning |
|---|---|
| 0 | Success. For `query check`: **allowed** |
| 1 | For `query check`: **blocked** |
| 2 | Usage or validation error (bad flags, invalid JSON, schema or semantic error) |
| 3 | Drift detected (`test`, `plan --exit-code`) |
| 4 | Apply failed and was rolled back successfully |
| 5 | Apply failed **and rollback failed**. Manual action needed, see the printed snapshot id |
| 6 | Requires elevation |
| 7 | Partial view: some layers couldn't be read (non-elevated) |
| 8 | Unexpected internal error (added with the first build) |

## Documents

| Doc | Content |
|---|---|
| [01-query.md](01-query.md) | Query views, the access-matrix algorithm, `check` / explain |
| [02-config-format.md](02-config-format.md) | JSON configuration reference |
| [schema/wfpu.schema.json](schema/wfpu.schema.json) | Formal JSON Schema (draft 2020-12) |
| [examples/](examples/) | A full lockdown expressed as config, plus merge and remove fragments. Ready-to-use profiles are in [../../profiles/](../../profiles/) |
| [03-apply.md](03-apply.md) | Apply modes, plan and diff semantics, safe ordering, snapshots, dead-man switch, drift test |
| [04-implementation-notes.md](04-implementation-notes.md) | Platform (C#/.NET 10, offline build), ownership markers, key derivation, **reproducible identity** (LUID, content-based keys, matching by function), **applied state in the provider data**, API mapping, migration, **decisions log**, open questions |
| [05-wsl.md](05-wsl.md) | WSL support in v1: traffic path, unknowns to test, test plan using Claude Code inside WSL |
| [06-testing-query.md](06-testing-query.md) | How to build and test the read-only build on your machine |
| [08-validate-plan-test.md](08-validate-plan-test.md) | **Implemented** config pipeline: effective config (merge/remove/replace), compiler output (kinds, keys, names), live diff, foreign equivalents, exit codes, ledger format, limitations |
| [07-library-and-json.md](07-library-and-json.md) | Using `Wfpu.Core` from other C# applications; the `--json` envelope contract ([schema/wfpu-output.schema.json](schema/wfpu-output.schema.json)) |
