#!/usr/bin/env pwsh
<#
.SYNOPSIS
WinCompliance command line interface.

.DESCRIPTION
Read-only security compliance audit of Windows and common applications, mapped to
ISO/IEC 27002:2022 (with CIS Controls v8 and NIST SP 800-53 references).

Run "./wincompliance.ps1 help" for usage.

Exit codes:
  0  no failed checks at or above --fail-on severity
  1  one or more failed checks at or above --fail-on severity
  2  usage error, tool error, or checks that could not be evaluated (and no failures)
#>
# No param() block on purpose: GNU-style options (--profile, -o ...) are parsed below.
$Arguments = @($args | ForEach-Object { [string]$_ })

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'WinCompliance.psd1') -Force

$usage = @'
WinCompliance - Windows & application security compliance audit (ISO/IEC 27002:2022)

USAGE
  wincompliance.ps1 <command> [options]

COMMANDS
  scan        Run a compliance scan (default command)
  list        List checks (honours --profile, --app, --control, --category, --severity)
  apps        List application modules (and whether they are installed, with --detect)
  profiles    List scan profiles
  controls    List ISO/IEC 27002:2022 controls and how they are assessed
  version     Show version
  help        Show this help

SCAN OPTIONS
  -p, --profile <name|file>   Profile: baseline, high, iso27002 (default), or a profile JSON file
  -a, --app <names>           Only these application modules (comma separated, wildcards ok);
                              "none" scans no applications
      --skip-os               Skip operating system checks (applications only)
  -c, --check <ids>           Only these check ids (comma separated, wildcards ok)
      --control <ids>         Only checks mapped to these ISO 27002 controls (e.g. 8.5,8.7)
      --category <names>      Only these categories
  -s, --severity <level>      Minimum severity: Info, Low, Medium, High, Critical
  -f, --format <list>         console,json,csv,html,sarif or "all" (default: console,html)
  -o, --output <dir>          Output directory for report files (default: ./reports)
      --name <basename>       Report file base name
      --fail-on <level>       Lowest failed severity that gives exit code 1 (default: Low)
      --show-passed           Also print passed checks on the console
      --no-manual             Do not add the manual (organisational) ISO 27002 controls
      --checks-path <dirs>    Extra content folders with checks/, apps/ and profiles/
      --data <file.json>      Offline scan against a machine description instead of this computer
      --no-color              Plain console output
  -q, --quiet                 Only print the summary

REMEDIATION (never runs unless asked)
      --remediate             Show what would be changed for failed checks (dry run)
      --remediate --apply     Apply the changes (elevated session; asks for confirmation)
      --yes                   Do not ask for confirmation with --apply

EXAMPLES
  wincompliance.ps1 scan
  wincompliance.ps1 scan --profile baseline --format console,html,sarif --output C:\Reports
  wincompliance.ps1 scan --app chrome,edge --skip-os
  wincompliance.ps1 scan --control 8.5,8.7 --severity High
  wincompliance.ps1 list --app office
  wincompliance.ps1 scan --data tests/fixtures/weak.json --format html
'@

function Get-Options {
    param([string[]]$ArgList)
    $aliases = @{ p = 'profile'; a = 'app'; c = 'check'; s = 'severity'; f = 'format'; o = 'output'; q = 'quiet'; h = 'help' }
    $flags = 'skip-os', 'show-passed', 'no-manual', 'no-color', 'quiet', 'remediate', 'apply', 'yes', 'detect', 'help', 'json'
    $opts = @{ _ = [System.Collections.Generic.List[string]]::new() }
    for ($i = 0; $i -lt $ArgList.Count; $i++) {
        $a = $ArgList[$i]
        if ($a -match '^--?(?<k>[A-Za-z][\w-]*)(=(?<v>.*))?$') {
            $k = $Matches['k'].ToLowerInvariant()
            if ($aliases.ContainsKey($k)) { $k = $aliases[$k] }
            # PowerShell-style names: -SkipOS / -ShowPassed
            $k = ($k -creplace '([a-z])([A-Z])', '$1-$2').ToLowerInvariant()
            if ($k -eq 'skipos') { $k = 'skip-os' }
            if ($k -in $flags) { $opts[$k] = $true; continue }
            if ($null -ne $Matches['v']) { $opts[$k] = $Matches['v']; continue }
            if ($i + 1 -ge $ArgList.Count) { throw "Option --$k needs a value." }
            $opts[$k] = $ArgList[++$i]
        }
        else { $opts._.Add($a) }
    }
    return $opts
}

function Split-List([string]$Value) { if ($Value) { @($Value -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) } else { @() } }

try {
    $o = Get-Options -ArgList @($Arguments)
    $command = if ($o._.Count) { $o._[0].ToLowerInvariant() } else { 'scan' }
    if ($o.help) { $command = 'help' }
    $contentPath = Split-List $o.'checks-path'
    $provider = if ($o.data) { New-WCMockProvider -Path $o.data } else { $null }
    $profileName = if ($o.profile) { $o.profile } else { 'iso27002' }

    switch ($command) {
        'help' { Write-Host $usage; exit 0 }
        'version' { Write-Host "WinCompliance $((Import-PowerShellDataFile (Join-Path $PSScriptRoot 'WinCompliance.psd1')).ModuleVersion)"; exit 0 }

        'list' {
            $apps = Split-List $o.app
            $checks = @(Get-WCCheck -ContentPath $contentPath -App ($apps | Where-Object { $_ -ne 'none' }) -SkipOS:([bool]$o.'skip-os'))
            if ($apps -contains 'none') { $checks = @($checks | Where-Object { -not $_.app }) }
            elseif ($apps.Count) { $checks = @($checks | Where-Object { $_.app }) }
            $prof = if ($o.profile) { Get-WCProfile -Name $o.profile -ContentPath $contentPath } else { $null }
            $sel = @(& (Get-Module WinCompliance) { param($c, $p, $id, $ctl, $cat, $sev) Select-WCCheck -Checks $c -ScanProfile $p -CheckId $id -Control $ctl -Category $cat -MinSeverity $sev } `
                    $checks $prof (Split-List $o.check) (Split-List $o.control) (Split-List $o.category) $o.severity)
            if ($o.json) { $sel | ConvertTo-Json -Depth 8; exit 0 }
            $sel | Sort-Object id | Format-Table -AutoSize -Wrap @(
                @{ n = 'Id'; e = { $_.id } }, @{ n = 'Severity'; e = { $_.severity } }, @{ n = 'Level'; e = { $_.level } },
                @{ n = 'App'; e = { $_.app } }, @{ n = 'ISO 27002'; e = { $_.references.iso27002 -join ' ' } }, @{ n = 'Title'; e = { $_.title } }
            ) | Out-String -Width 250 | Write-Host
            Write-Host "$($sel.Count) check(s)."
            exit 0
        }

        'apps' {
            $apps = @(Get-WCApp -ContentPath $contentPath)
            $counts = @{}
            foreach ($c in Get-WCCheck -ContentPath $contentPath -SkipOS) { $counts[$c.app] = 1 + [int]$counts[$c.app] }
            $detected = @{}
            if ($o.detect) {
                if (-not $provider) { $provider = New-WCWindowsProvider }
                $ctx = [pscustomobject]@{ OS = $provider.GetOSInfo(); Parameters = [ordered]@{} }
                $det = & (Get-Module WinCompliance) { param($a, $p, $c) Get-WCAppDetection -Apps $a -Provider $p -Context $c } $apps $provider $ctx
                $detected = $det
            }
            $apps | ForEach-Object {
                $row = [ordered]@{ Name = $_.name; DisplayName = $_.displayName; Checks = [int]$counts[$_.name]; Description = $_.description }
                if ($o.detect) { $row.Installed = $detected[$_.name].Detected; $row.Version = $detected[$_.name].Version }
                [pscustomobject]$row
            } | Format-Table -AutoSize -Wrap | Out-String -Width 250 | Write-Host
            exit 0
        }

        'profiles' {
            Get-WCProfile -ContentPath $contentPath | ForEach-Object {
                [pscustomobject]@{ Name = $_.name; Levels = ($_.levels -join ','); ManualControls = [bool]$_.includeManualControls; Description = $_.description }
            } | Format-Table -AutoSize -Wrap | Out-String -Width 250 | Write-Host
            exit 0
        }

        'controls' {
            $counts = @{}
            foreach ($c in Get-WCCheck -ContentPath $contentPath) { foreach ($i in $c.references.iso27002) { $counts[$i] = 1 + [int]$counts[$i] } }
            Get-WCControl | ForEach-Object {
                [pscustomobject]@{ Control = $_.id; Theme = $_.theme; Assessment = $_.assessment; Checks = [int]$counts[$_.id]; Title = $_.title }
            } | Format-Table -AutoSize | Out-String -Width 250 | Write-Host
            exit 0
        }

        'scan' {
            $formats = Split-List $(if ($o.format) { $o.format } else { 'console,html' })
            if ($formats -contains 'all') { $formats = @('console', 'json', 'csv', 'html', 'sarif') }
            $scanArgs = @{
                ProfileName = $profileName
                App         = Split-List $o.app
                CheckId     = Split-List $o.check
                Control     = Split-List $o.control
                Category    = Split-List $o.category
                SkipOS      = [bool]$o.'skip-os'
                NoManual    = [bool]$o.'no-manual'
                ContentPath = $contentPath
            }
            if ($o.severity) { $scanArgs.MinSeverity = $o.severity }
            if ($provider) { $scanArgs.Provider = $provider }
            if (-not $provider -and -not $IsWindows) { throw 'Live scans need Windows. Use --data <file.json> for an offline scan on this platform.' }

            $result = Invoke-WCScan @scanArgs
            if ($formats -contains 'console') { Write-WCConsoleReport -ScanResult $result -ShowPassed:([bool]$o.'show-passed') -NoColor:([bool]$o.'no-color') -Quiet:([bool]$o.quiet) }
            $files = @()
            if (@($formats | Where-Object { $_ -ne 'console' }).Count) {
                $outDir = if ($o.output) { $o.output } else { Join-Path (Get-Location) 'reports' }
                $files = @(Export-WCReport -ScanResult $result -Format ($formats | Where-Object { $_ -ne 'console' }) -OutputDirectory $outDir -BaseName $o.name)
                foreach ($f in $files) { Write-Host "Report written: $f" }
            }

            if ($o.remediate) {
                $plan = @(Invoke-WCRemediation -ScanResult $result -Provider $(if ($provider) { $provider } else { New-WCWindowsProvider }) -ContentPath $contentPath)
                $auto = @($plan | Where-Object Automatic)
                Write-Host ''
                Write-Host "Remediation plan: $($auto.Count) automatic change(s), $($plan.Count - $auto.Count) manual item(s)" -ForegroundColor White
                foreach ($p in $auto) { Write-Host ("  [{0}] {1}: {2}" -f $p.Severity, $p.Id, $p.Description) }
                if (-not $o.apply) {
                    Write-Host 'Dry run - nothing was changed. Add --apply to make these changes.' -ForegroundColor Yellow
                }
                elseif ($auto.Count) {
                    if (-not $o.yes) {
                        $answer = Read-Host "Apply $($auto.Count) change(s) to this computer? Type YES to continue"
                        if ($answer -cne 'YES') { Write-Host 'Aborted - nothing was changed.'; exit 2 }
                    }
                    $outDir = if ($o.output) { $o.output } else { Join-Path (Get-Location) 'reports' }
                    if (-not (Test-Path $outDir)) { $null = New-Item -ItemType Directory -Path $outDir -Force }
                    $backup = Join-Path $outDir ("wincompliance-rollback-{0}.json" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
                    $applied = Invoke-WCRemediation -ScanResult $result -Apply -Confirm:$false -BackupPath $backup -ContentPath $contentPath `
                        -Provider $(if ($provider) { $provider } else { New-WCWindowsProvider })
                    $applied | Where-Object Automatic | Format-Table Id, Result, Description -AutoSize -Wrap | Out-String -Width 250 | Write-Host
                    Write-Host "Previous values saved to $backup. Run the scan again to verify."
                }
            }
            exit (Get-WCExitCode -ScanResult $result -FailOn $(if ($o.'fail-on') { $o.'fail-on' } else { 'Low' }))
        }

        default { Write-Host "Unknown command '$command'.`n"; Write-Host $usage; exit 2 }
    }
}
catch {
    Write-Host "ERROR: $($_.Exception.Message)" -ForegroundColor Red
    if ($VerbosePreference -eq 'Continue') { Write-Host $_.ScriptStackTrace }
    exit 2
}
