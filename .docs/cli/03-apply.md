# 03: `wfpu plan` / `apply`: modes, ordering, safety

```
wfpu plan  <file.json> --mode merge|remove|replace [--scope …] [--exit-code] [--json]
wfpu apply <file.json> --mode merge|remove|replace [--scope …] [--dry-run] [--yes]
           [--confirm-timeout <time>] [--no-snapshot] [--allow-baseline-changes] [--restart-wsl]
wfpu confirm | wfpu revert
wfpu test  <file.json> [--scope …] [--json]
wfpu snapshot list | create [--label x] | restore <id>
wfpu remove-all --yes-i-am-sure [--scope …]
```

`--mode` is **required**. There is deliberately no default, so a fragment file can't accidentally
be applied as `replace`.

## The three modes

Let **L** be the live managed state, **F** the file, and **D** the desired state after apply.
Everything is computed per scope, at item granularity, using the keys from
[02-config-format.md](02-config-format.md#item-identity-keys-per-section).

| Mode | D = | Items in F | Items in L but not in F | Typical use |
|---|---|---|---|---|
| `merge` (additive) | L ⊕ F | created, or **replaced** if they differ | kept | Add a DHCP server, add a new allowed endpoint |
| `remove` (subtractive) | L ∖ keys(F) | **deleted**. Only the keys are needed, so other fields may be omitted | kept | Drop a hotspot SSID and its DHCP rule |
| `replace` (complete) | F (within the selected scopes) | created or updated | **deleted** | Converge the machine to a reviewed, full config. "Delete all, then apply" |

Details:

- **Fragment files** for `remove` only need the key fields:
  `{ "rules": [ { "id": "dhcp-reply-phone" } ], "wlan": { "allow": ["Old SSID"] } }`.
  `validate --mode remove` (and `apply --mode remove`) checks the file against the schema with
  every non-key `required` constraint relaxed.
- **Singletons** (`defaults.*`, `persistence`, `firewall`, `audit`, `capture`, `wlan.denyAllOthers`)
  are overwritten by `merge` if present. Removing one, or omitting it under `replace`, would
  relax the baseline (e.g. firewall default Block → NotConfigured), so it **requires
  `--allow-baseline-changes`**. The values restored come from the ledger's recorded pre-wfpu state.
- **Scope limiting:** `replace --scope wlan` replaces the WLAN filters only, and other scopes are
  untouched even if the file contains them. Without `--scope`, `replace` covers **all** scopes. A
  section missing from F therefore means "manage nothing here": its owned items are deleted
  (with the baseline guard above).
- **Foreign objects are never deleted** by any mode. The one exception is
  `firewall.builtinAllowRules: "disabled"`, which *disables* (never deletes) foreign allow rules
  and records which ones it disabled.

### Worked examples

```powershell
# 1. Bootstrap: take over the current hand-built lockdown with a reviewed full config
wfpu plan  examples\home-lockdown.json --mode replace
wfpu apply examples\home-lockdown.json --mode replace --confirm-timeout 120

# 2. A new hotspot subnet appeared: add its DHCP server (additive)
wfpu apply examples\merge-add-dhcp-server.json --mode merge

# 3. Retire the phone hotspot (subtractive)
wfpu apply examples\remove-phone-hotspot.json --mode remove
```

## Plan output

`plan` (and the first phase of `apply`) prints one line per realized object, grouped by scope.

```
wfpu plan examples\merge-add-dhcp-server.json --mode merge

scope     action  item                             object                                         detail
—         update  addressSets.dhcp-phone           (set)                                          + 172.20.10.1
wfp       create  rules.dhcp-reply-phone           ip-in permit #2   (key 7a1c…)                  remote 172.20.10.1
wfp       create  rules.dhcp-reply-phone           tp-in permit #2   (key 0be2…)                  udp 67→68 remote 172.20.10.1
firewall  update  rules.dhcp-reply-phone           rule NA-dhcp-reply-phone                       RemoteAddress += 172.20.10.1
                  0 delete · 2 create · 2 update · 31 unchanged          effect on access matrix: +1 flow (in udp 67→68 from 172.20.10.1)
```

**Implemented (read-only)** in this build: see [08-validate-plan-test.md](08-validate-plan-test.md). The real output
also has an `unknown` action (that kind of object couldn't be read, e.g. without elevation → exit 7), a
`replaces foreign …` note when an equivalent hand-made object exists, and a foreign-objects section. The
access-matrix **effect** line isn't implemented yet.

The **effect** line diffs the access matrix ([01-query.md](01-query.md#query-access-the-effective-access-matrix))
before and after, so the reviewer sees what becomes reachable rather than just which objects change.
`plan --exit-code` returns 3 when there is any change, which makes it usable as a drift check.

## Apply pipeline

```
load → validate → resolve → read live → plan → confirm → snapshot → execute → verify → record
                                                   │                      │ fail      │ fail
                                                   └ --dry-run stops      └─ rollback ┘ → exit 4 (or 5)
```

1. **Resolve:** interface selectors become adapter GUID/LUID, `%ENV%` is expanded, signatures checked, references bound.
2. **Read live:** enumerate owned objects (by markers) and the ledger.
3. **Plan:** compute create, update and delete actions per realized object.
4. **Confirm:** show the plan and ask y/N, unless `--yes`.
5. **Snapshot** (on by default): save the WFP filters XML, `netsh advfirewall export`, the WLAN
   filter list, the hosts file, the touched registry/binding values, and the ledger, to
   `%ProgramData%\wfpu\snapshots\<timestamp>\`.
6. **Execute** in the [safe order](#safe-ordering) below.
7. **Verify:** re-read the live state and run `test` against D. Any mismatch counts as a failure.
8. **Record:** update the ledger (applied config hash, previous values, objects disabled). Write
   an Application event log entry (source `wfpu`) summarising the change.

### Safe ordering

The machine must never be more open mid-apply than it is at the start or the end.

| Step | What | Why |
|---|---|---|
| 1 | **Add new blocks and tighten defaults** (link default block, wfp default blocks, **deny rules** in every layer, firewall and Hyper-V profile/VM defaults Block, `AllowHostPolicyMerge` off, wlan deny-all, disable foreign allow rules) | Closes things first |
| 2 | **WFP: one transaction.** Delete old managed filters, add new ones (link incl. MAC pinning, guard, deny), commit. `FwpmTransactionBegin0` … `Commit0` | Atomic. Replace-mode "delete all, then apply" happens here with no observable gap. When MAC pinning is first added, its MAC-conditioned link permits replace the unconditioned ones in the same transaction |
| 3 | **Firewall and Hyper-V rules: delete removed/changed allows, then create new/changed allows.** An update is delete + create | Not transactional. Deleting first fails closed |
| 4 | WLAN allow/block entries, hosts lines, bindings, registry, `.wslconfig` keys, audit, capture | Low-risk scopes. `.wslconfig` changes take effect only after `wsl --shutdown`, which wfpu runs only with `--restart-wsl` (it stops every distro). Otherwise it prints a notice, and `test` reports `wsl: pending restart` |
| 5 | **Relax baseline last**, only with `--allow-baseline-changes` (remove blocks, loosen defaults, re-enable foreign rules) | Opens things only at the very end |

**What `replace` literally does:** it computes D = F and executes the delete set and create set
in the order above. For WFP it is literally "delete all managed filters, then add all from F",
inside one transaction. For non-transactional scopes, permits are removed before others are
added, and blocks are never removed before their replacements exist. So the
**intermediate state is never more permissive than either endpoint.**

### Rollback and the dead-man switch

- If execute or verify fails, wfpu restores the snapshot and exits **4**. If the restore itself
  fails, it exits **5** and prints the snapshot path and the manual steps.
- Temporary access: leave an apply unconfirmed to have it live for `<sec>` seconds only
  ([usage](../../README.md#temporary-changes-and-elevated-access)).
- `--confirm-timeout <time>` (`90s`, `10m`, `1h`, or a number of seconds; 30s to 24h): after a successful apply, wfpu starts a SYSTEM scheduled task that
  restores the snapshot when the timeout expires, unless `wfpu confirm` runs first. Use it when a
  change could cut off the session you're testing from, for example when changing the Claude rule
  from inside Claude Code.
- `wfpu revert` restores the most recent snapshot immediately, which is the same as `snapshot restore <latest>`.

## `wfpu test`: drift check

Compares the file with the live state using `replace` semantics, within `--scope`, without
changing anything.

| Exit | Meaning |
|---|---|
| 0 | Live state matches |
| 3 | Drift. The report lists missing, extra and different items, and dynamic-session or foreign objects that change the access matrix |
| 7 | Couldn't read some layers (non-elevated) |

Intended use: a scheduled task at logon and every 15 min, which writes an event and shows a toast on 3.

## `wfpu remove-all`: break-glass

Deletes **every owned object** in the selected scopes, and restores ledger-recorded previous
values (re-enables the foreign allow rules it disabled, restores registry and bindings, removes
tagged hosts lines). It also removes the wfpu WFP provider and sublayers. It always snapshots first.
Requires `--yes-i-am-sure`, and also accepts `--confirm-timeout`.

## Implemented in this build

`apply`, `confirm`, `revert` and `remove-all` cover the **wfp, link, firewall, hosts and hyperv
scopes** (`wsl`, `wlan`, `host`, `audit` and `capture` are not applied yet). `apply`
takes all three modes. `merge` and `remove` compose the file with the config recorded in the wfpu
provider, store the result, and apply it through the same transaction as `replace`. The record holds
the whole effective config, but items in other scopes are **recorded, not applied**.

`--scope` must include `wfp,link`; the default is every scope above. For firewall, hosts and hyperv:

- Each scope's state is captured into the snapshot before it changes. `revert`, the dead-man switch
  and any failed write restore it. `remove-all` restores the state from before wfpu first changed it.
- Order: defaults to block and foreign allow rules off, then the WFP transaction, then rules and hosts.
- `apply` refuses to loosen a firewall or Hyper-V default, to take over a same-named foreign firewall
  rule, to override an untagged hosts line, and `builtinAllowRules: "disabled"` for Hyper-V.
- Block-all-inbound ("shields up") is left as it is. Foreign rules are disabled, never deleted.
- Hyper-V rules are owned by the `NA-` name prefix, including ones created by hand with it.

`merge` and `remove` are refused when nothing is recorded as applied, or when the record does not
match its hash. `remove` is also refused when it names a singleton or a `link` entry, because that
would relax the baseline (`--allow-baseline-changes` isn't implemented).

```powershell
wfpu apply <config.json> --mode merge|remove|replace [--scope wfp,link,firewall,hosts,hyperv] [--dry-run] [--yes] [--confirm-timeout <30s-24h>]   # --mode, --yes and --confirm-timeout may come from the file's apply.defaults
wfpu confirm
wfpu revert [--if-pending]
wfpu remove-all --yes-i-am-sure
```

All of them need an elevated prompt. What `apply` does:

1. **Plan** the applied scopes exactly as `wfpu plan --mode replace --scope <scopes>` does (for
   `merge` and `remove`, on the composed config). It
   refuses when the config is invalid or WFP couldn't be read. If nothing would change and the
   provider already holds this config's record, it stops: `unchanged`.
2. **Confirm:** it prints the plan and asks you to type `yes`, unless `--yes`. `--json` needs `--yes`.
3. **Snapshot:** it records the config currently applied, as read from the wfpu provider (or
   "nothing"), in `%ProgramData%\wfpu\snapshots\<stamp>\`.
4. **One WFP transaction:** delete every filter carrying the wfpu provider key, the wfpu sublayers
   and the provider, then add the provider (with the new applied-state record as `providerData`),
   the sublayers and every compiled filter: persistent filters plus the boot-time blocks. Then commit.
   WFP has no call to update a provider, and a provider can't be deleted while it is referenced, so
   rewriting everything is how the record is replaced. Inside the transaction there's no gap. Any
   failure aborts, and nothing changes (exit 4, with the `FWP_E_*` name). Objects without the wfpu
   provider are never deleted. A foreign filter *inside* a wfpu sublayer blocks the apply.
5. **Verify:** it re-reads the machine, runs `test` for the applied scopes, and checks that the provider
   holds this record. On any mismatch it reverts to the snapshot (exit 4, or 5 if the revert fails too).
6. **Record:** it writes `%ProgramData%\wfpu\ledger.json`, the fallback copy for non-elevated reads.
7. **Dead-man switch** (`--confirm-timeout`): it copies wfpu to `%ProgramData%\wfpu\bin\`, writes
   `pending.json`, and registers the SYSTEM task `\wfpu-deadman` to run `wfpu revert --deadman` at
   the deadline. The task has `StartWhenAvailable`, so a deadline missed while the machine was off
   or rebooting is acted on at the next boot. `wfpu confirm` deletes the task. If the task can't be
   registered, the apply is reverted at once: a dead-man switch that was asked for is never silently
   missing. While an apply is pending, another apply is refused.

`revert` goes back to the pending apply's snapshot, or the most recent snapshot. It re-applies that
config, or, if nothing was applied before, removes every wfpu WFP object. With `--deadman` (the
task) it does nothing unless an apply is still pending past its deadline. With `--if-pending` it does
nothing (`nothing-to-do`, exit 0) unless an apply is still awaiting confirmation, so it is safe to run
when the timer may already have fired. `remove-all` restores
the other scopes to their pre-wfpu state, removes every wfpu WFP object, cancels a pending dead-man, and snapshots first, so `revert` can undo it.

### Monitored applies

A file with [`"apply": { "requireConfirmTimeout": true, "monitor": true }`](02-config-format.md#apply-how-the-file-must-be-applied)
is captured for as long as it is applied:

1. After the prompt and before the first write, `apply` starts a capture (`wfpu monitor`, default
   output). If it can't start, for example because `pktmon` is already capturing, nothing is changed (exit 1).
2. It applies the file with the dead-man switch, prints the result, and keeps running.
3. It ends at the first of: Ctrl+C; `wfpu revert --if-pending` or `wfpu confirm` from another prompt; the
   dead-man task at the deadline; the capture ending by itself.
4. If the apply is still pending then, it is reverted. Only after that is the capture stopped and converted,
   so the capture covers the whole opening.
5. It prints how the apply ended (`reverted`, or `ended` when it was already reverted or confirmed elsewhere)
   and the capture's files. With `--json` both are in the one envelope: `data.revert` and `data.monitor`.

The capture keeps 768 bytes of each packet, enough for most TLS server names, and ends with a traffic report
(`<capture>.report.json`, or where `apply.reportOutput` or `--report-output` says): each destination with its
origin (Windows program, WSL), volume, names, whether the config that is applied again afterwards lists it, and
flags. "Reverting..." and "Finishing the capture and its report..." are printed as those steps start: a
revert takes around 20 seconds.

If the `wfpu apply` process is killed, the monitor's watcher task stops and converts the capture, and the
dead-man task still reverts the change at the deadline.

## History

`wfpu history` lists, newest first, every operation that changed what is applied or tried to: the file and
mode of each `apply`, `allow` and its expiry, `confirm`, `revert` (`auto-revert` when the dead-man task did
it) and `remove-all`. `confirm` and `revert` name the file they kept or undid. `--details` adds the config items
that changed, the message and the snapshot. It shows 20 entries unless `--limit <n>` or `--all`.

wfpu appends one JSON line per operation to `%ProgramData%\wfpu\history.jsonl` and never rewrites it. Dry
runs, refusals and operations with nothing to do are not logged. A history that can't be written is a warning;
it never fails or reverts an apply.

Operations from before there was a log are rebuilt from the snapshots, the ledger and archived ledgers, and
marked `(not recorded)`. Those never held the file name, and a confirm left no trace. The mode of an apply that
was then reverted is also lost (`apply ?`), and of several reverts in a row only the last is known.

**State directory security.** The SYSTEM task runs files from `%ProgramData%\wfpu`. wfpu therefore
sets its ACL (SYSTEM and Administrators full control, Users read, inheritance from ProgramData
removed). It also refuses to use the directory if anything in it is owned by someone other than
SYSTEM or Administrators, because a non-admin could have planted a snapshot or binary before wfpu
first ran. The task never runs wfpu from the build folder.

**Safety tests.** Every WFP-changing import lives in `Native/FwpmWrite.cs`, and the test pins the
exact list (transaction begin/commit/abort, add/delete-by-key for provider, sublayer and filter).
Everything else in `Wfpu.Core` must be read-only. The CLI tests run apply against a fake machine,
so `dotnet test` can never change WFP, even when run elevated.

## Temporary allows

```powershell
wfpu allow <domain> [--for 30m] [--port 443 80] [--wsl] [--program <exe>] [--address <ipv4>]
wfpu disallow <domain>
```

WFP filters, firewall rules and hosts lines have no expiry, so `allow` merges `temp-*` rules (with the
deadline in their description) and a hosts pin, and the SYSTEM task `\wfpu-expire` removes them. The
task is registered before the rules are added, runs at the next deadline (or at the next boot if that
was missed) and retries every 5 minutes. `allow` needs an applied base config.

- Without `--address` the name is looked up: `nslookup.exe` is allowed to one resolver (default
  1.1.1.1), used, and the rule removed again.
- The rule opens the addresses, not the name. Other sites on the same CDN address are reachable too.
- Without `--program`, any Windows program can use it; `--wsl` opens it to every Linux process.
- A name the applied config already pins is refused.
