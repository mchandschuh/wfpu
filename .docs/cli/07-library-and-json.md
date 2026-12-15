# 07: Library (`Wfpu.Core`) and JSON output

`wfpu` is two assemblies:

| Project | Output | Role |
|---|---|---|
| `src/Wfpu.Core` | `Wfpu.Core.dll` (+ XML docs; `dotnet pack` → `Wfpu.Core.<ver>.nupkg`) | **The library.** Native interop (internal), readers, `IQueryService`, typed view records, the JSON envelope. No third-party dependencies |
| `src/Wfpu.Cli` | `wfpu.exe` | Thin front end: System.CommandLine parsing, text tables, JSON envelopes. Uses only Core's public API |

Everything the CLI shows is available to other C# applications, typed, without starting a process.

## Using the library

Reference the project (or the packed `.nupkg` from a local feed):

```xml
<ProjectReference Include="..\windows-wpf-util\src\Wfpu.Core\Wfpu.Core.csproj" />
```

Target `net10.0-windows`, 64-bit. Run elevated for WFP enumeration and audit policy.

```csharp
using Wfpu.Query;
using Wfpu.Readers;

IQueryService q = new QueryService();             // stateless; safe to share

var summary = q.Summary();                        // QueryResult<SummaryView>
if (!summary.Complete)
    foreach (var why in summary.Unavailable) Console.WriteLine($"partial: {why}");
Console.WriteLine(summary.Data!.Wfp?.ProviderlessVolatile);

var filters = q.Filters(new FilterQuery(Interface: "Wi-Fi", Persistence: "volatile"));
foreach (var f in filters.Data?.Filters ?? [])
    Console.WriteLine($"{f.Id} {f.Layer} {f.Action} {string.Join(", ", f.Conditions.Select(c => $"{c.Field} {c.Match} {c.Value}"))}");

// Lower level: the readers the service is built on.
WfpSnapshot snap = WfpSnapshot.Read();            // throws WfpException (AccessDenied) when not elevated
FirewallState fw = FirewallReader.Read();
WlanSnapshot wlan = WlanReader.Read();

// Same JSON the CLI emits:
string json = WfpuJson.Serialize(WfpuJson.Envelope("query summary", summary));
```

Configs (read-only: validate, compile, plan):

```csharp
using Wfpu.Config;
using Wfpu.Compile;
using Wfpu.Plan;

IConfigService svc = new ConfigService();         // real machine; tests pass a fake environment and live source
var plan = svc.Plan(new PlanRequest(@"examples\home-lockdown.json", PlanMode.Replace, Scopes: ["wfp", "link"]));
foreach (var a in plan.Data!.Actions) Console.WriteLine($"{a.Action} {a.Item} {a.Label} {a.Replaces}");

// Lower level, all pure except the adapter list:
var parsed = ConfigParser.Load("my.json", removeProfile: false);      // diagnostics with JSON paths
var effective = ConfigOps.Merge(baseConfig, parsed.Config!);          // or ConfigOps.Remove(base, removeSpec)
var problems = ConfigValidator.Validate(effective, new MachineConfigEnvironment());
var compiled = Compiler.Compile(effective, InterfaceReader.Read());   // DesiredObject list; WfpFilterSpec in .Spec
```

Public surface:

| Namespace | Types |
|---|---|
| `Wfpu.Query` | `IQueryService`, `QueryService`, `QueryResult<T>`, query records (`FilterQuery`, `FirewallQuery`, `WslQuery`), view records (`SummaryView`, `FiltersView`, `SessionsView`, …), `ExitCodes`, `WfpuJson`, `JsonEnvelope`, `JsonError`, `WfpuEnvironment` |
| `Wfpu.Readers` | `WfpSnapshot` (+ `WfpFilter`, `WfpCondition`, `WfpSession`, `WfpSublayer`, `WfpProvider`, `WfpException`), `FirewallReader`, `InterfaceReader`, `WlanReader`, `HyperVReader`, `HostsFile`, `IniFile`, `AuditReader` and their records |
| `Wfpu.Config` | `ConfigParser`, `ParsedConfig`, `WfpuConfig` and its section records, `RemoveSpec`, `ConfigOps` (merge/remove), `ConfigValidator`, `IConfigEnvironment`, `MachineConfigEnvironment`, `InterfaceResolver`, `ConfigDiagnostic`, `AddressSpec`, `MacAddress`, `PortRange` |
| `Wfpu.Compile` | `Compiler`, `CompiledState`, `DesiredObject`, `Kinds`, `WfpFilterSpec`, `WfpConditionSpec`, `WfpValue` and subtypes, `WfpSublayerSpec`, `Canon`, `Uuid5` |
| `Wfpu.Plan` | `IConfigService`, `ConfigService`, `ValidateRequest`/`PlanRequest`, `ValidateView`/`PlanView`, `Planner`, `PlanAction`, `PlanActions`, `ForeignObject`, `LiveSnapshot`, `LiveState`, `LiveObject`, `ILiveSource`, `MachineLiveSource`, `Ledger`, `PlanMode`, `Scopes` |
| `Wfpu` | `Ownership` (fixed provider/sublayer GUIDs and requested weights, firewall group, hosts tag) |

`Wfpu.Native` (P/Invoke structs and functions) is internal. `LibraryApiTests` checks that it stays
internal, that the expected types are public, and that Core references nothing outside the BCL.

Behaviour contract:
- **Read-only.** Nothing in Core can change machine state (`NativeSafetyTests`). Future `apply`
  support will add state-changing APIs deliberately, behind separate types.
- Query methods don't throw for missing permissions. They return `Data = null` (or partial data), with
  reasons in `Unavailable` and the matching `ExitCode` (6 or 7). They throw `ArgumentException` for bad
  input (for example an unknown interface).
- `IQueryService` exists so applications can substitute fakes. The CLI's own tests use one
  (`FakeQueryService`), so they never touch the machine.

## JSON output (`--json`)

`--json` is accepted by **every** command, before or after the command name. With it, wfpu writes
**exactly one JSON document to stdout and nothing else**, including for usage errors,
unimplemented commands and internal errors. The exit code equals `exitCode`. Formal schema:
[schema/wfpu-output.schema.json](schema/wfpu-output.schema.json).

```json
{
  "schemaVersion": 1,
  "command": "query summary",
  "version": "0.1.0+<commit>",
  "generatedAt": "2026-01-01T12:00:00Z",
  "elevated": true,
  "ok": true,
  "exitCode": 0,
  "unavailable": [],
  "warnings": ["23 lockdown-style filter(s) are volatile …"],
  "data": { "policy": { … }, "wfp": { "coreFilters": 29, "providerlessVolatile": 23, … }, … },
  "error": null
}
```

Errors:

```json
{ "schemaVersion": 1, "command": "query access", "ok": false, "exitCode": 2, "data": null,
  "error": { "code": "not_implemented", "message": "…" }, … }
```

| `error.code` | When | exitCode |
|---|---|---|
| `usage` | Bad flags or values, unknown command, unknown interface | 2 |
| `not_implemented` | Command specified but not in this build | 2 |
| `internal` | Unexpected exception (message includes the stack trace) | 8 |

`validate`, `plan` and `test` report an **invalid config** as `ok: true` with `data.valid: false`, the findings in
`data.diagnostics` (`{ severity, code, path, message }`) and exit 2. The command ran; the input was rejected.
Their other exit codes are in [08-validate-plan-test.md](08-validate-plan-test.md#exit-codes-and-json).

Rules for consumers:
1. Branch on `exitCode` first (table in [README.md](README.md#exit-codes-all-commands)). `ok: true` with
   exit 7 means partial data: check `unavailable`.
2. `data` members are camelCase versions of the C# record properties in `Wfpu.Query` / `Wfpu.Readers`.
   Within `schemaVersion` 1, members may be **added** but are not renamed or removed.
3. GUIDs are lowercase `D` format. Times are ISO 8601 with offset. Dictionary keys are kept as-is
   (for example `byKind: { "L2": 8 }`).
4. `--help` output is text only. Use `wfpu version --json` to discover the version and schema version.

`CliJsonTests` walks the whole command tree. For every command it checks that `--json` produces a
single valid envelope whose `command` and `exitCode` match, so new commands can't skip the contract.
