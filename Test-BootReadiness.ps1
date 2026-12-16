<#
.SYNOPSIS
    Checks the things the reboot / boot-time test depends on, without changing anything.

.DESCRIPTION
    Answers, for this machine, the questions we need settled before applying persistent and
    boot-time WFP filters and rebooting:

      A. Will the platform come up the way we expect?   BFE / MpsSvc start type, fast startup,
                                                        pending reboots.
      B. What is lost at reboot?                        Volatile (dynamic-session) filters today;
                                                        what wfpu has applied; current boot-time
                                                        filters (MPSSVC's and anyone else's).
      C. Will BFE accept the objects we plan to add?    wfpu-bootprobe adds each object kind
                                                        (persistent provider with providerData,
                                                        persistent sublayer, persistent filters
                                                        with LUID conditions, boot-time filters in
                                                        several forms) INSIDE A TRANSACTION THAT IS
                                                        ALWAYS ABORTED, records accept/reject, then
                                                        confirms none of them exist.
      D. Will we get back online after reboot?          Interface LUIDs, Wi-Fi profiles set to
                                                        connect automatically, sublayer weights
                                                        free, capture/audit in place.
      E. (with -Config) What would apply do?            plan --mode replace for the wfp and link
                                                        scopes.

    STATE: no WFP, firewall, WLAN, registry or service state is changed. The probe opens a
    transaction, adds objects, and aborts it; BFE discards an aborted transaction, and closing the
    engine handle aborts it too if the process dies. Probe filters are BLOCK filters that only match
    documentation addresses (192.0.2.1, 2001:db8::1) or a local-experimental EtherType (0x88B5),
    so even a committed one could not affect real traffic. The probe has no commit or delete
    imports (a unit test checks this).

    The results folder contains machine details (adapters, SSIDs, filters). It is gitignored;
    don't commit or publish it.

    Run from a NEW elevated window, not the session that owns dynamic lockdown filters, and pass
    that session's PID as -LockdownPid.

.PARAMETER Config
    Optional config file to plan (--mode replace --scope wfp,link) against this machine.

.PARAMETER LockdownPid
    Optional PID of the PowerShell session that owns dynamic WFP filters. The script refuses to
    run in it and reports whether it is still alive.

.PARAMETER Interface
    Adapter (alias or GUID) for the probe's LUID-condition filters. Default: first physical
    adapter that is up.

.PARAMETER SkipBuild
    Use the existing out\wfpu\wfpu.exe and out\bootprobe\wfpu-bootprobe.exe.

.OUTPUTS
    Exit 0 if nothing blocks the boot test, 1 if something does, 2 if the script could not run.
    Results: out\test-results\boot-<timestamp>\
#>
[CmdletBinding()]
param(
    [string]$Config,
    [int]$LockdownPid = 0,
    [string]$Interface,
    [switch]$SkipBuild
)

$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)

$Root = $PSScriptRoot
$Wfpu = Join-Path $Root 'out\wfpu\wfpu.exe'
$Probe = Join-Path $Root 'out\bootprobe\wfpu-bootprobe.exe'
$Stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$Results = Join-Path $Root "out\test-results\boot-$Stamp"
$script:Blockers = New-Object System.Collections.Generic.List[string]
$script:Warnings = New-Object System.Collections.Generic.List[string]
$script:Report = New-Object System.Collections.Generic.List[string]
$script:Verdicts = [ordered]@{}

# ---------------------------------------------------------------- helpers

function Write-Line([string]$Text, [string]$Color = 'Gray') {
    Write-Host $Text -ForegroundColor $Color
    $script:Report.Add($Text)
}
function Section([string]$Title) { Write-Line ''; Write-Line "== $Title" 'Cyan' }
function Ok([string]$Text) { Write-Line "  OK     $Text" 'Green' }
function Info([string]$Text) { Write-Line "  INFO   $Text" 'Gray' }
function Warn([string]$Text) { $script:Warnings.Add($Text); Write-Line "  WARN   $Text" 'Yellow' }
function Block([string]$Text) { $script:Blockers.Add($Text); Write-Line "  BLOCK  $Text" 'Red' }
function Verdict([string]$Question, [string]$Answer) { $script:Verdicts[$Question] = $Answer }

# Runs wfpu with --json; saves the output; returns the parsed envelope or $null.
function Wfpu-Json([string]$Name, [string[]]$CmdArgs) {
    $out = & $Wfpu @CmdArgs --json 2> (Join-Path $Results "$Name.stderr.txt") | Out-String
    Set-Content -Path (Join-Path $Results "$Name.json") -Value $out -Encoding UTF8
    try { $env = $out | ConvertFrom-Json } catch { $env = $null }
    if ($null -eq $env) { Warn "wfpu $($CmdArgs -join ' ') produced no JSON (see $Name.stderr.txt)"; return $null }
    foreach ($u in @($env.unavailable)) { if ($u) { Warn "wfpu $($CmdArgs[-1]): unavailable: $u" } }
    return $env
}

function Get-Reg([string]$Path, [string]$Name) {
    try { (Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop).$Name } catch { $null }
}

# ---------------------------------------------------------------- preflight

New-Item -ItemType Directory -Force -Path $Results | Out-Null
Section 'Preflight'
Info "results: $Results"

if ($LockdownPid -ne 0) {
    if ($PID -eq $LockdownPid) {
        Write-Line "  ABORT: this is the lockdown session (PID $LockdownPid). Open a new elevated window." 'Red'
        exit 2
    }
    if (Get-Process -Id $LockdownPid -ErrorAction SilentlyContinue) { Ok "lockdown session PID $LockdownPid is alive (its dynamic filters are in place)" }
    else { Warn "lockdown session PID $LockdownPid is NOT running: its dynamic filters are already gone" }
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Line '  ABORT: run from an elevated PowerShell (WFP reads and the probe need it).' 'Red'
    exit 2
}

if (-not $SkipBuild) {
    Push-Location $Root
    try {
        $b1 = & dotnet publish src\Wfpu.Cli -c Release -o out\wfpu -nologo 2>&1 | Out-String
        Set-Content -Path (Join-Path $Results 'publish-wfpu.txt') -Value $b1 -Encoding UTF8
        if ($LASTEXITCODE -ne 0) { Write-Line '  ABORT: wfpu publish failed (publish-wfpu.txt)' 'Red'; exit 2 }
        $b2 = & dotnet publish tools\Wfpu.BootProbe -c Release -o out\bootprobe -nologo 2>&1 | Out-String
        Set-Content -Path (Join-Path $Results 'publish-bootprobe.txt') -Value $b2 -Encoding UTF8
        if ($LASTEXITCODE -ne 0) { Write-Line '  ABORT: bootprobe publish failed (publish-bootprobe.txt)' 'Red'; exit 2 }
        Ok 'built wfpu and wfpu-bootprobe'
    }
    finally { Pop-Location }
}
foreach ($exe in $Wfpu, $Probe) {
    if (-not (Test-Path $exe)) { Write-Line "  ABORT: $exe not found" 'Red'; exit 2 }
}

# ---------------------------------------------------------------- A. platform at boot

Section 'A. Platform at boot'

foreach ($svc in @(
        @{ Name = 'BFE'; Why = 'Base Filtering Engine: loads persistent filters at start; until it runs only boot-time filters apply' },
        @{ Name = 'MpsSvc'; Why = 'Windows Defender Firewall: adds its own rules; with it stopped BFE still enforces wfpu filters' })) {
    $s = Get-CimInstance Win32_Service -Filter "Name='$($svc.Name)'" -ErrorAction SilentlyContinue
    if (-not $s) { Block "$($svc.Name) service not found"; continue }
    $line = "$($svc.Name): $($s.State), start $($s.StartMode)"
    if ($s.State -eq 'Running' -and $s.StartMode -eq 'Auto') { Ok $line } else { Block "$line (expected Running / Auto). $($svc.Why)" }
}
$bfeOk = -not ($script:Blockers | Where-Object { $_ -like 'BFE*' })

$hiber = Get-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' 'HiberbootEnabled'
if ($hiber -eq 1) {
    Warn 'Fast startup is ON: "Shut down" resumes a hibernated kernel. Use Restart for the boot test (Restart always does a full boot).'
    Verdict 'How to reboot' 'Restart (fast startup is on; Shut down would not exercise a cold boot)'
}
else {
    Ok 'Fast startup is off: Restart and Shut down both do a full boot'
    Verdict 'How to reboot' 'Restart (fast startup off)'
}

$pending = @()
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $pending += 'CBS RebootPending' }
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $pending += 'Windows Update RebootRequired' }
if (Get-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' 'PendingFileRenameOperations') { $pending += 'PendingFileRenameOperations' }
if ($pending.Count) { Warn "pending reboot work: $($pending -join ', '). The test reboot will also install it (it may take longer, or reboot twice)." }
else { Ok 'no pending reboot work' }

$os = Get-CimInstance Win32_OperatingSystem
Info "last boot: $($os.LastBootUpTime.ToString('yyyy-MM-dd HH:mm')); build $($os.BuildNumber)"

# ---------------------------------------------------------------- B. what is lost at reboot

Section 'B. What survives a reboot today'

$sum = Wfpu-Json 'query-summary' @('query', 'summary')
$volatile = $null
if ($sum -and $sum.data.wfp) {
    $w = $sum.data.wfp
    $byP = ($w.byPersistence.PSObject.Properties | ForEach-Object { "$($_.Name) $($_.Value)" }) -join ', '
    Info "core-layer filters: $($w.coreFilters) ($byP)"
    $volatile = [int]$w.providerlessVolatile
    if ($volatile -gt 0) {
        Warn "$volatile provider-less volatile filters (the dynamic lockdown) will be GONE after reboot"
        Verdict 'Lockdown after reboot without wfpu apply' "LOST: the $volatile dynamic filters do not survive; only persistent and boot-time objects do"
    }
    else { Info 'no provider-less volatile filters (no dynamic lockdown session filters found)' }
    foreach ($s in @($w.dynamicUserSessions)) { if ($s) { Info "dynamic user session: $s" } }
}

$ap = Wfpu-Json 'query-applied' @('query', 'applied')
if ($ap -and $ap.data) {
    if ($ap.data.source) {
        Info "wfpu applied: '$($ap.data.configName)' ($($ap.data.mode)) at $($ap.data.appliedAt), from $($ap.data.source)"
        if ($ap.data.providerPresent -and -not $ap.data.providerPersistent) { Block 'the wfpu provider is present but NOT persistent: its record will not survive reboot' }
    }
    else { Info 'wfpu has applied nothing yet (expected before the first apply)' }
}

$bt = Wfpu-Json 'query-filters-boottime' @('query', 'filters', '--boot-time', '--all-layers')
$bootFilters = @()
if ($bt -and $bt.data) {
    $bootFilters = @($bt.data.filters)
    Info "boot-time filters present now: $($bootFilters.Count)"
    $bootFilters | Group-Object { if ($_.provider) { $_.provider } else { '(no provider)' } } | Sort-Object Count -Descending |
        ForEach-Object { Info ("  {0,5}  {1}" -f $_.Count, $_.Name) }
    $bootFilters | Group-Object layer | Sort-Object Count -Descending | Select-Object -First 8 |
        ForEach-Object { Info ("  {0,5}  {1}" -f $_.Count, $_.Name) }
    $managedBoot = @($bootFilters | Where-Object managed).Count
    if ($managedBoot) { Info "  $managedBoot of them are wfpu's" }
}

# Cross-check with Windows' own dump of the boot-time policy.
$btXml = Join-Path $Results 'boottimepolicy.xml'
$null = & netsh wfp show boottimepolicy file="$btXml" 2>&1
if (Test-Path $btXml) {
    # <bootTimePolicy> holds one <item> per filter; <valueName> is the filter key.
    $netshKeys = @([regex]::Matches((Get-Content $btXml -Raw), '<valueName>\{?([0-9A-Fa-f-]{36})\}?</valueName>') | ForEach-Object { $_.Groups[1].Value.ToLowerInvariant() })
    $wfpuKeys = @($bootFilters | ForEach-Object { "$($_.key)".Trim('{}').ToLowerInvariant() })
    $onlyNetsh = @($netshKeys | Where-Object { $wfpuKeys -notcontains $_ })
    $onlyWfpu = @($wfpuKeys | Where-Object { $netshKeys -notcontains $_ })
    $msg = "netsh boottimepolicy: $($netshKeys.Count) filters; wfpu --boot-time: $($bootFilters.Count)"
    if ($onlyNetsh.Count -or $onlyWfpu.Count) { Block "$msg; only in netsh: $($onlyNetsh.Count), only in wfpu: $($onlyWfpu.Count). wfpu cannot verify boot-time state." }
    else { Ok "$msg (same filter keys)" }
}
else { Warn 'netsh wfp show boottimepolicy produced no file' }

# ---------------------------------------------------------------- C. what BFE will accept

Section 'C. What BFE accepts (aborted-transaction probe)'

$probeArgs = @('--out', (Join-Path $Results 'probe.json'))
if ($Interface) { $probeArgs += @('--interface', $Interface) }
$probeOut = & $Probe @probeArgs 2>&1 | Out-String
$probeCode = $LASTEXITCODE
Set-Content -Path (Join-Path $Results 'probe.txt') -Value $probeOut -Encoding UTF8
$probeOut.TrimEnd() -split "`r?`n" | ForEach-Object { Write-Line "    $_" }

$P = @{}
if (Test-Path (Join-Path $Results 'probe.json')) {
    $pj = Get-Content (Join-Path $Results 'probe.json') -Raw | ConvertFrom-Json
    foreach ($r in @($pj.results)) { $P[$r.id] = $r }
}
function Acc([string]$Id) { $P.ContainsKey($Id) -and $P[$Id].result -eq 'accepted' }

if ($probeCode -eq 1 -or ($P['leak-check'] -and $P['leak-check'].result -ne 'ok')) {
    Block 'PROBE OBJECTS EXIST AFTER ABORT (see probe.txt). They only match 192.0.2.1 / 2001:db8::1 / EtherType 0x88B5; tell me before doing anything else.'
}
elseif ($probeCode -ne 0) { Block "probe exited $probeCode (see probe.txt)" }
else { Ok 'leak check: none of the probe objects exist after the abort' }

if (-not (Acc 'txn-begin-abort')) { Block 'could not open/abort a WFP transaction (is another tool holding the BFE write lock?)' }

# Persistent path (what apply needs for "survives reboot").
$persist = @('provider-persistent-4k', 'sublayer-persistent', 'persistent-luid-ip', 'persistent-luid-transport', 'persistent-luid-l2')
$persistBad = @($persist | Where-Object { -not (Acc $_) })
if ($persistBad.Count -eq 0) {
    Ok 'persistent provider + sublayer + LUID-conditioned filters (IP, transport, L2): all accepted'
    Verdict 'Can wfpu make its filters survive a reboot?' 'YES: persistent provider, sublayer and LUID-conditioned filters are accepted'
}
else {
    Block "persistent objects rejected: $($persistBad -join ', ')"
    Verdict 'Can wfpu make its filters survive a reboot?' "NO as designed: rejected $($persistBad -join ', ')"
}
if (Acc 'provider-persistent-64k') { Ok 'provider with 64 KB providerData accepted (applied-state record has headroom)' }
else { Warn "64 KB providerData rejected ($($P['provider-persistent-64k'].codeName)): keep the applied-state record small or fall back to ledger.json" }

# Boot-time path.
$forms = [ordered]@{
    'boottime-provider-customsub'   = 'wfpu provider, wfpu sublayer'
    'boottime-noprovider-customsub' = 'no provider, provider-less custom sublayer'
    'boottime-provider-universal'   = 'wfpu provider, universal sublayer'
    'boottime-noprovider-universal' = 'no provider, universal sublayer'
}
$okForms = @($forms.Keys | Where-Object { Acc $_ })
foreach ($k in $forms.Keys) {
    $r = $P[$k]
    if (-not $r) { continue }
    $line = "boot-time form [$($forms[$k])]: $($r.result)$(if ($r.codeName) { " $($r.codeName)" })"
    if ($r.result -eq 'accepted') { Ok $line } else { Info $line }
}
if ($okForms.Count) {
    Verdict 'Which boot-time filter form to use' "$($forms[$okForms[0]]) ($($okForms.Count) of $($forms.Count) forms accepted: $($okForms -join ', '))"
}
else {
    Block 'no boot-time filter form was accepted'
    Verdict 'Which boot-time filter form to use' 'NONE accepted; boot-time blocking needs another approach'
}
foreach ($k in 'boottime-inbound-v4', 'boottime-ipv6', 'boottime-luid', 'boottime-l2') {
    $r = $P[$k]; if (-not $r) { continue }
    $line = "$k : $($r.result)$(if ($r.codeName) { " $($r.codeName)" })"
    if ($r.result -eq 'accepted') { Ok $line } else { Warn $line }
}
if ($P['boottime-luid'] -and -not (Acc 'boottime-luid')) { Info 'boot-time filters must not name an interface: keep the global block (no interface condition), as designed' }
$both = $P['boottime-and-persistent']
if ($both) {
    if ($both.result -eq 'rejected') { Ok "BOOTTIME|PERSISTENT on one filter rejected as expected ($($both.codeName)): boot-time and persistent filters are separate objects" }
    else { Warn "BOOTTIME|PERSISTENT on one filter was $($both.result) (expected rejected); re-read the research note before relying on it" }
}

# ---------------------------------------------------------------- D. getting back online

Section 'D. Getting back online after reboot'

$ifs = Wfpu-Json 'query-interfaces' @('query', 'interfaces')
if ($ifs -and $ifs.data) {
    foreach ($c in @($ifs.data.interfaces)) {
        $i = $c.interface
        if (-not $i.physical) { continue }
        $luid = if ($null -ne $i.luid) { 'LUID ok' } else { 'NO LUID' }
        $line = "$($i.alias) [$($i.type), $($i.status)] $luid; WFP filters naming it: L2 $(if ($null -eq $c.wfpL2Filters) { '-' } else { $c.wfpL2Filters }), IP/transport $(if ($null -eq $c.wfpIpTpFilters) { '-' } else { $c.wfpIpTpFilters })"
        if ($null -eq $i.luid -and $i.status -eq 'Up') { Block "$line (LUID conditions need it)" } else { Info $line }
    }
}

$wl = Wfpu-Json 'query-wlan' @('query', 'wlan')
if ($wl -and $wl.data) {
    $allow = @($wl.data.filters | Where-Object { $_.list -like '*permit' } | ForEach-Object ssid)
    if ($wl.data.denyAll) { Info "WLAN deny-all filter in place (persistent, survives reboot); allowed SSIDs: $($allow.Count)" }
    $reach = @($wl.data.profiles | Where-Object reachable | ForEach-Object name)
    $auto = @()
    foreach ($p in $reach) {
        $pt = & netsh wlan show profile name="$p" 2>$null | Out-String
        $mode = ([regex]::Match($pt, 'Connection mode\s*:\s*(.+)')).Groups[1].Value.Trim()
        if ($mode -match 'automatic') { $auto += $p } else { Info "Wi-Fi profile '$p': connection mode '$mode'" }
    }
    if ($auto.Count) {
        Ok "$($auto.Count) allowed Wi-Fi profile(s) connect automatically"
        Verdict 'Will Wi-Fi reconnect by itself after reboot?' "YES: $($auto.Count) allowed profile(s) set to connect automatically"
    }
    elseif ($reach.Count) {
        Warn 'no allowed Wi-Fi profile connects automatically: you will have to connect by hand after reboot'
        Verdict 'Will Wi-Fi reconnect by itself after reboot?' 'NO: connect manually (no allowed profile is automatic)'
    }
}

$sl = Wfpu-Json 'query-sublayers' @('query', 'sublayers')
if ($sl -and $sl.data) {
    $taken = @($sl.data.sublayers | Where-Object { $_.weight -ge 0x8100 -and $_.weight -le 0x8102 -and -not $_.managed })
    if ($taken.Count) { Warn ("sublayer weights 0x8100-0x8102 already used by: " + (($taken | ForEach-Object { "$($_.name) 0x{0:X4}" -f $_.weight }) -join ', ') + ' (ties make arbitration order undefined)') }
    else { Ok 'sublayer weights 0x8100-0x8102 are free (or wfpu-owned)' }
}

$au = Wfpu-Json 'query-audit' @('query', 'audit')
if ($au -and $au.data) {
    $bad = @($au.data.subcategories | Where-Object { $_.setting -and $_.setting -ne 'success,failure' })
    if ($bad.Count) { Warn "audit subcategories not success,failure: $(($bad | ForEach-Object name) -join ', ') (drops at boot won't be logged)" }
    else { Ok 'WFP audit policy logs success and failure (5152/5157 will show what boot blocked)' }
    $t = $au.data.captureTask
    if ($t) { Info "capture task $($t.path): enabled=$($t.enabled), state $($t.state)" } else { Info 'no capture task registered' }
}

# ---------------------------------------------------------------- E. the plan

if ($Config) {
    Section "E. plan --mode replace --scope wfp,link ($(Split-Path $Config -Leaf))"
    $pl = Wfpu-Json 'plan' @('plan', $Config, '--mode', 'replace', '--scope', 'wfp,link')
    if ($pl -and $pl.data) {
        if (-not $pl.data.valid) { Block 'config is not valid (see plan.json diagnostics)' }
        $c = $pl.data.counts
        if ($c) { Info "create $($c.create), update $($c.update), delete $($c.delete), unchanged $($c.unchanged), unknown $($c.unknown)" }
        $pl.data.actions | Group-Object { "$($_.action) $($_.kind)" } | Sort-Object Name |
            ForEach-Object { Info ("  {0,4}  {1}" -f $_.Count, $_.Name) }
        $bootActs = @($pl.data.actions | Where-Object { "$($_.id) $($_.label) $($_.detail)" -match 'boot' })
        Info "boot-time objects in the plan: $($bootActs.Count)"
        $unres = @($pl.data.interfaces | Where-Object { -not $_.guid })
        if ($unres.Count) { Warn "unresolved interfaces in config: $($unres.Count)" }
    }
}

# ---------------------------------------------------------------- verdict

Section 'Answers'
Verdict 'Does BFE start at boot?' $(if ($bfeOk) { 'YES (Auto, running)' } else { 'NO: fix before testing' })
foreach ($k in $script:Verdicts.Keys) { Write-Line ("  {0}`n      {1}" -f $k, $script:Verdicts[$k]) }

Section 'Result'
if ($script:Blockers.Count) {
    Write-Line "  NOT READY: $($script:Blockers.Count) blocker(s)" 'Red'
    $script:Blockers | ForEach-Object { Write-Line "    - $_" 'Red' }
}
else {
    Write-Line '  PREREQUISITES MET: nothing on this machine blocks the boot test.' 'Green'
    Write-Line '  This script changed nothing. Nothing has been applied: do NOT reboot until wfpu apply has run,' 'Yellow'
    Write-Line '  or the dynamic lockdown filters are lost and nothing replaces them.' 'Yellow'
}
if ($script:Warnings.Count) { Write-Line "  $($script:Warnings.Count) warning(s) above" 'Yellow' }
Write-Line "  results: $Results (machine-specific; gitignored)"

Set-Content -Path (Join-Path $Results 'report.txt') -Value $script:Report -Encoding UTF8
if ($script:Blockers.Count) { exit 1 } else { exit 0 }
