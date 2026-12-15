<#
.SYNOPSIS
    Runs the wfpu read-only test set (.docs/cli/06-testing-query.md) against this machine.

.DESCRIPTION
    Builds the solution, runs the unit tests, publishes wfpu.exe, then runs every query view
    (text and --json) and checks machine-independent invariants: the JSON envelope contract, exit
    codes, that every WFP layer/condition decodes, and that wfpu's filter list matches
    'netsh wfp show filters'. Then validates every example and profile, and (with -Config)
    validates, plans and tests your own config.

    READ-ONLY: wfpu in this build cannot change WFP, firewall, WLAN or any other state. The only
    writes are build output (bin/obj/out) and the results folder. Each Hyper-V read starts
    powershell.exe once (a transcript is written if transcription is enabled by policy).

    The results folder contains details of this machine (adapters, addresses, filters). It is
    gitignored; don't commit or publish it.

    If your lockdown lives in a dynamic WFP session (a PowerShell window that added the filters),
    run this from a NEW elevated window and pass -LockdownPid so the script refuses to run in it.

.PARAMETER SkipBuild
    Use the existing out\wfpu\wfpu.exe (skip unit tests and publish).

.PARAMETER Config
    Optional config file to validate, plan (--mode replace) and test against this machine.

.PARAMETER LockdownPid
    Optional PID of a PowerShell session that owns dynamic WFP filters. The script aborts if it is
    that process, and reports whether that process is still alive.

.OUTPUTS
    Exit code 0 if every check passed, 1 otherwise. Results: out\test-results\<timestamp>\
#>
[CmdletBinding()]
param(
    [switch]$SkipBuild,
    [string]$Config,
    [int]$LockdownPid = 0
)

$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)

$Root = $PSScriptRoot
$Exe = Join-Path $Root 'out\wfpu\wfpu.exe'
$Stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$Results = Join-Path $Root "out\test-results\$Stamp"
$script:Pass = 0
$script:Fail = 0
$script:Report = New-Object System.Collections.Generic.List[string]

# ---------------------------------------------------------------- helpers

function Write-Line([string]$Text, [string]$Color = 'Gray') {
    Write-Host $Text -ForegroundColor $Color
    $script:Report.Add($Text)
}

function Section([string]$Title) { Write-Line ''; Write-Line "== $Title" 'Cyan' }

function Check([string]$Name, [bool]$Condition, [string]$Detail = '') {
    if ($Condition) { $script:Pass++; Write-Line "  PASS  $Name" 'Green' }
    else {
        $script:Fail++
        $msg = "  FAIL  $Name"
        if ($Detail) { $msg += "  ($Detail)" }
        Write-Line $msg 'Red'
    }
}

function Info([string]$Text) { Write-Line "  INFO  $Text" 'Yellow' }

# File name for a command's output: paths shortened to their leaf, capped in length.
function Safe-Name([string[]]$CmdArgs) {
    $parts = $CmdArgs | ForEach-Object { if ($_ -match '[\\/]') { Split-Path $_ -Leaf } else { $_ } }
    $n = (($parts -join '_') -replace '[^A-Za-z0-9_.-]', '')
    if ($n.Length -gt 120) { $n = $n.Substring(0, 120) }
    $n
}

# Runs wfpu, saves stdout/stderr, returns code, output and elapsed time.
function Invoke-Wfpu([string[]]$CmdArgs) {
    $errFile = Join-Path $Results ((Safe-Name $CmdArgs) + '.stderr.txt')
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $out = & $Exe @CmdArgs 2> $errFile | Out-String
    $code = $LASTEXITCODE
    $sw.Stop()
    $ext = '.txt'
    if ($CmdArgs -contains '--json') { $ext = '.json' }
    Set-Content -Path (Join-Path $Results ((Safe-Name $CmdArgs) + $ext)) -Value $out -Encoding UTF8
    $err = ''
    if (Test-Path $errFile) {
        $err = (Get-Content $errFile -Raw)
        if (-not $err) { Remove-Item $errFile }
    }
    [pscustomobject]@{ Code = $code; Out = $out; Err = $err; Ms = $sw.ElapsedMilliseconds }
}

# Runs wfpu with --json, checks the envelope contract, returns the parsed envelope (or $null).
# $ExpectExit: one exit code, or an array of acceptable ones.
function Invoke-WfpuJson([string[]]$CmdArgs, [int[]]$ExpectExit = @(0)) {
    $all = @($CmdArgs) + '--json'
    $r = Invoke-Wfpu $all
    $label = 'wfpu ' + ($all -join ' ')
    $env = $null
    try { $env = $r.Out | ConvertFrom-Json } catch { }
    Check "$label -> valid JSON envelope" ($null -ne $env) $r.Err
    if ($null -eq $env) { return $null }
    Check "$label -> exit $($ExpectExit -join '|') (envelope exitCode matches process)" (($ExpectExit -contains $r.Code) -and ($env.exitCode -eq $r.Code)) "process $($r.Code), envelope $($env.exitCode); unavailable: $($env.unavailable -join '; ')"
    Check "$label -> schemaVersion 1, nothing on stderr" (($env.schemaVersion -eq 1) -and -not $r.Err) $r.Err
    if ($r.Ms -gt 15000) { Info "$label took $([math]::Round($r.Ms / 1000, 1)) s" }
    foreach ($w in @($env.warnings)) { if ($w) { Info "warning: $w" } }
    return $env
}

# ---------------------------------------------------------------- preflight

New-Item -ItemType Directory -Force -Path $Results | Out-Null
Section 'Preflight'
Write-Line "  results: $Results"

if ($LockdownPid -ne 0) {
    if ($PID -eq $LockdownPid) {
        Write-Line "  ABORT: this is the lockdown session (PID $LockdownPid). Open a new elevated window." 'Red'
        exit 2
    }
    $owner = Get-Process -Id $LockdownPid -ErrorAction SilentlyContinue
    Check "lockdown session PID $LockdownPid is alive" ($null -ne $owner) 'its dynamic WFP filters are gone'
}
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($isAdmin) { Info 'running elevated: full check set' } else { Info 'not elevated: WFP, sessions and audit checks expect "needs elevation"' }
$ok = 0; if (-not $isAdmin) { $ok = 7 }          # exit code of a view that reads WFP
$wfpOnly = 0; if (-not $isAdmin) { $wfpOnly = 6 } # exit code of a view that only reads WFP

# ---------------------------------------------------------------- build

if (-not $SkipBuild) {
    Section 'Build and unit tests'
    Push-Location $Root
    try {
        $test = & dotnet test wfpu.slnx -c Release -nologo 2>&1 | Out-String
        Set-Content -Path (Join-Path $Results 'dotnet-test.txt') -Value $test -Encoding UTF8
        $m = [regex]::Match($test, 'Failed:\s+(\d+),\s+Passed:\s+(\d+)')
        $code = $LASTEXITCODE
        $tail = (($test.Trim() -split "`n") | Select-Object -Last 3) -join ' '
        Check 'dotnet test' (($code -eq 0) -and $m.Success -and ($m.Groups[1].Value -eq '0')) $tail
        if ($m.Success) { Info "unit tests: $($m.Groups[2].Value) passed, $($m.Groups[1].Value) failed" }

        $pub = & dotnet publish src\Wfpu.Cli -c Release -o out\wfpu -nologo 2>&1 | Out-String
        Set-Content -Path (Join-Path $Results 'dotnet-publish.txt') -Value $pub -Encoding UTF8
        Check 'dotnet publish' (($LASTEXITCODE -eq 0) -and (Test-Path $Exe)) 'see dotnet-publish.txt'
    }
    finally { Pop-Location }
}
if (-not (Test-Path $Exe)) {
    Write-Line "  ABORT: $Exe not found" 'Red'
    exit 2
}

$v = Invoke-WfpuJson @('version')
if ($v) { Info "wfpu $($v.data.version) ($($v.data.runtime), $($v.data.architecture))" }

# ---------------------------------------------------------------- query views

Section 'query summary'
$s = Invoke-WfpuJson @('query', 'summary') -ExpectExit @($ok)
if ($s) {
    Check 'summary: elevated flag matches' ($s.elevated -eq $isAdmin)
    Check 'summary: WFP readable iff elevated' (($null -ne $s.data.wfp) -eq $isAdmin)
    if ($s.data.wfp) { Info "core filters: $($s.data.wfp.coreFilters); provider-less volatile: $($s.data.wfp.providerlessVolatile)" }
}

Section 'query applied'
$ap = Invoke-WfpuJson @('query', 'applied') -ExpectExit @(0, 7)
if ($ap -and $ap.data) {
    if ($ap.data.source) { Info "applied: $($ap.data.configName) $($ap.data.mode) at $($ap.data.appliedAt) from $($ap.data.source)" }
    else { Info 'nothing recorded as applied' }
    Check 'applied: sha256 matches the stored config (or nothing applied)' ($ap.data.sha256Matches -ne $false)
}

Section 'query filters'
$f = Invoke-WfpuJson @('query', 'filters') -ExpectExit @($wfpOnly)
if ($isAdmin -and $f -and $f.data) { Info "$($f.data.count) core-layer filters ($($f.data.totalOnSystem) on the system)" }

$a = $null
if ($isAdmin) {
    Section 'query filters --all-layers (decoder robustness)'
    $a = Invoke-WfpuJson @('query', 'filters', '--all-layers')
    if ($a -and $a.data) {
        $all = @($a.data.filters)
        Info "$($all.Count) filters decoded on all layers"
        $guidLike = '^[0-9a-f]{8}-[0-9a-f]{4}-'
        $unknownLayers = @($all | Where-Object { $_.layer -match $guidLike } | ForEach-Object { $_.layer } | Sort-Object -Unique)
        $unknownFields = @($all | ForEach-Object { $_.conditions } | Where-Object { $_.field -match $guidLike } | ForEach-Object { $_.field } | Sort-Object -Unique)
        $oddValues = @($all | ForEach-Object { $_.conditions } | Where-Object { $_.value -match '^\((type|invalid|null)' })
        Check 'all layers: every layer name decoded' ($unknownLayers.Count -eq 0) ($unknownLayers -join ', ')
        Check 'all layers: every condition field decoded' ($unknownFields.Count -eq 0) ($unknownFields -join ', ')
        Check 'all layers: no undecodable condition values' ($oddValues.Count -eq 0) "$($oddValues.Count) values, e.g. $((@($oddValues | Select-Object -First 3 | ForEach-Object { "$($_.field)=$($_.value)" })) -join '; ')"
    }

    Section 'query filters --boot-time'
    $bt = Invoke-WfpuJson @('query', 'filters', '--boot-time', '--all-layers') -ExpectExit @(0, 7)
    if ($bt) {
        if ($bt.exitCode -eq 0) { Info "boot-time policy: $($bt.data.count) filter(s) readable" }
        else { Info "boot-time policy not enumerable: $($bt.unavailable -join '; ')" }
    }

    Section 'query sublayers / sessions'
    $sl = Invoke-WfpuJson @('query', 'sublayers')
    if ($sl -and $sl.data) { Check 'sublayers: at least one listed' (@($sl.data.sublayers).Count -gt 0) }
    $ss = Invoke-WfpuJson @('query', 'sessions')
    if ($ss -and $ss.data) { Check 'sessions: at least one listed' (@($ss.data.sessions).Count -gt 0) }
}

Section 'query interfaces / firewall / wlan / names / wsl / audit'
$ifs = Invoke-WfpuJson @('query', 'interfaces') -ExpectExit @($ok, 0)
if ($ifs -and $ifs.data) {
    $up = @($ifs.data.interfaces | Where-Object { $_.interface.status -eq 'Up' })
    Info "$(@($ifs.data.interfaces).Count) adapter(s), $($up.Count) up"
    foreach ($w in @($ifs.warnings | Where-Object { $_ -match 'no link-layer' })) { Info "coverage: $w" }
}
$fw = Invoke-WfpuJson @('query', 'firewall')
if ($fw -and $fw.data) { Check 'firewall: three profiles read' (@($fw.data.profiles).Count -eq 3) }
$null = Invoke-WfpuJson @('query', 'wlan') -ExpectExit @(0, 7)
$null = Invoke-WfpuJson @('query', 'names')
$null = Invoke-WfpuJson @('query', 'wsl') -ExpectExit @(0, 7)
$null = Invoke-WfpuJson @('query', 'audit') -ExpectExit @($ok)

# ---------------------------------------------------------------- config pipeline (read-only)

Section 'Config pipeline: validate (read-only; nothing is applied)'
$Ex = Join-Path $Root '.docs\cli\examples'
$HomeCfg = Join-Path $Ex 'home-lockdown.json'
$Prof = Join-Path $Root 'profiles'
# Examples and profiles name placeholder adapters and paths: allow unresolved interfaces, and
# report (not fail) a missing program path, which depends on where Claude Code is installed.
function Check-Valid($r, [string]$Label) {
    if (-not ($r -and $r.data)) { return }
    $errors = @($r.data.diagnostics | Where-Object { $_.severity -eq 'error' })
    $real = @($errors | Where-Object { $_.code -ne 'program' })
    Check "validate $Label -> valid (apart from local program paths)" ($real.Count -eq 0) (($real | ForEach-Object { "$($_.code) $($_.path) $($_.message)" }) -join '; ')
    foreach ($e in @($errors | Where-Object { $_.code -eq 'program' })) { Info "${Label}: $($e.message)" }
}
Check-Valid (Invoke-WfpuJson @('validate', $HomeCfg, '--allow-missing-interfaces') -ExpectExit @(0, 2)) 'home-lockdown.json'
foreach ($m in @('merge-add-dhcp-server', 'merge-pin-gateway-mac', 'merge-wsl-claude')) {
    Check-Valid (Invoke-WfpuJson @('validate', (Join-Path $Ex "$m.json"), '--mode', 'merge', '--base', $HomeCfg, '--allow-missing-interfaces') -ExpectExit @(0, 2)) "$m.json"
}
Check-Valid (Invoke-WfpuJson @('validate', (Join-Path $Ex 'remove-phone-hotspot.json'), '--mode', 'remove', '--base', $HomeCfg, '--allow-missing-interfaces') -ExpectExit @(0, 2)) 'remove-phone-hotspot.json'
foreach ($p in @('block-all', 'claude-only')) {
    Check-Valid (Invoke-WfpuJson @('validate', (Join-Path $Prof "$p.json")) -ExpectExit @(0, 2)) "profiles/$p.json"
}
Check-Valid (Invoke-WfpuJson @('validate', (Join-Path $Prof 'claude-wsl.json'), '--mode', 'merge', '--base', (Join-Path $Prof 'claude-only.json')) -ExpectExit @(0, 2)) 'profiles/claude-wsl.json'

$pm = Invoke-WfpuJson @('plan', $HomeCfg) -ExpectExit 2
if ($pm) { Check 'plan without --mode -> usage error' (($pm.ok -eq $false) -and ($pm.error.code -eq 'usage')) }

if ($Config) {
    Section "Your config: $Config"
    $vc = Invoke-WfpuJson @('validate', $Config) -ExpectExit @(0, 2)
    if ($vc -and $vc.data) {
        Check 'validate -> valid' ($vc.data.valid -eq $true) (($vc.data.diagnostics | Where-Object { $_.severity -eq 'error' } | ForEach-Object { "$($_.code) $($_.path) $($_.message)" }) -join '; ')
        foreach ($d in @($vc.data.diagnostics | Where-Object { $_.severity -eq 'warning' })) { Info "warning [$($d.code)] $($d.path): $($d.message)" }
    }
    $t = Invoke-Wfpu @('plan', $Config, '--mode', 'replace'); Write-Host $t.Out
    $pl = Invoke-WfpuJson @('plan', $Config, '--mode', 'replace') -ExpectExit @(0, 7)
    if ($pl -and $pl.data) {
        $c = $pl.data.counts
        Info "plan: $($c.create) create, $($c.update) update, $($c.delete) delete, $($c.unchanged) unchanged, $($c.unknown) unknown"
        $unknownKinds = @($pl.data.actions | Where-Object { $_.action -eq 'unknown' -and $_.verifiable } | ForEach-Object { $_.kind } | Sort-Object -Unique)
        if ($isAdmin) { Check 'plan: only adapter bindings are unknown' ((@($unknownKinds | Where-Object { $_ -ne 'adapter-binding' })).Count -eq 0) ($unknownKinds -join ', ') }
    }
    $tc = Invoke-WfpuJson @('test', $Config) -ExpectExit @(0, 3, 7)
    if ($tc -and $tc.data) { Info "test: drift=$($tc.data.drift) (exit $($tc.exitCode))" }
}

# ---------------------------------------------------------------- JSON error contract

Section 'JSON error contract'
$e1 = Invoke-WfpuJson @('query', 'access') -ExpectExit 2
if ($e1) { Check 'query access -> not_implemented' (($e1.ok -eq $false) -and ($e1.error.code -eq 'not_implemented')) }
$e2 = Invoke-WfpuJson @('query', 'filters', '--persistence', 'x') -ExpectExit 2
if ($e2) { Check 'bad option value -> usage error' (($e2.ok -eq $false) -and ($e2.error.code -eq 'usage')) }
$e3 = Invoke-WfpuJson @('query', 'filters', '--interface', 'no-such-adapter') -ExpectExit 2
if ($e3) { Check 'unknown interface -> usage error' (($e3.ok -eq $false) -and ($e3.error.code -eq 'usage')) }

# ---------------------------------------------------------------- independent cross-check

if ($isAdmin -and $a -and $a.data) {
    Section 'Cross-check with netsh wfp (independent of wfpu)'
    $xml = Join-Path $Results 'netsh-filters.xml'
    & netsh wfp show filters file="$xml" | Out-Null
    if (Test-Path $xml) {
        [xml]$doc = Get-Content $xml -Raw
        $netshIds = @($doc.SelectNodes('/wfpdiag/filters/item') | ForEach-Object { [int64]$_.filterId } | Sort-Object)
        $wfpuIds = @($a.data.filters | ForEach-Object { [int64]$_.id } | Sort-Object)
        Info "netsh: $($netshIds.Count) filters; wfpu: $($wfpuIds.Count)"
        $netshOnly = @($netshIds | Where-Object { $wfpuIds -notcontains $_ })
        $wfpuOnly = @($wfpuIds | Where-Object { $netshIds -notcontains $_ })
        # Filters can come and go between the two reads (e.g. a VPN or Hyper-V starting); allow a small difference.
        Check 'netsh and wfpu list the same filter IDs (±5)' (($netshIds.Count -gt 0) -and (($netshOnly.Count + $wfpuOnly.Count) -le 5)) "netsh-only: $($netshOnly -join ','); wfpu-only: $($wfpuOnly -join ',')"
        Remove-Item $xml   # WFP state dumps stay out of the results (large, and machine-specific)
    }
    else { Info 'netsh wfp show filters produced no file; skipped' }
}

# ---------------------------------------------------------------- done

Section 'Result'
$color = 'Green'
if ($script:Fail -gt 0) { $color = 'Red' }
Write-Line "  $($script:Pass) passed, $($script:Fail) failed" $color
Write-Line "  outputs: $Results"
$script:Report | Set-Content -Path (Join-Path $Results 'report.txt') -Encoding UTF8
if ($script:Fail -gt 0) { exit 1 } else { exit 0 }
