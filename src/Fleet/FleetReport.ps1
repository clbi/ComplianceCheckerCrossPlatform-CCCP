# Fleet view: combines scan results from many computers (collected remotely or from a file share)
# into one summary, CSV files and an interactive HTML overview.

function New-WCFleetHost {
    <# One computer in a fleet: its collection status plus (when available) its scan result. #>
    param(
        [Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Status, [string]$Message,
        $ExitCode, $DurationSeconds, $ScanResult, [string]$Report, [string]$StatusTime
    )
    [pscustomobject]@{
        Name = $Name; Status = $Status; Message = $Message; ExitCode = $ExitCode; DurationSeconds = $DurationSeconds
        ScanResult = $ScanResult; Report = $Report; StatusTime = $StatusTime
    }
}

function ConvertTo-WCFleetSummary {
    <#
    .SYNOPSIS
    Builds the fleet summary: one row per computer, per check (how many computers fail it) and per ISO control.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Hosts, [string]$FailOn = 'Low', [string]$Source = 'remote')
    $failRank = Get-WCSeverityRank $FailOn
    $rows = [System.Collections.Generic.List[object]]::new()
    $checks = [ordered]@{}
    $controls = [ordered]@{}
    $findings = [System.Collections.Generic.List[object]]::new()
    $failTotals = [ordered]@{ Critical = 0; High = 0; Medium = 0; Low = 0; Info = 0 }

    foreach ($h in $Hosts | Sort-Object Name) {
        $s = $h.ScanResult
        $row = [ordered]@{
            Name = $h.Name; Status = $h.Status; Compliant = $null; Message = $h.Message
            ComputerName = $null; OS = $null; Family = $null; Build = $null; Platform = $null; Domain = $null; Profile = $null; Elevated = $null; ScanTime = $null
            Score = $null; WeightedScore = $null; Pass = $null; Fail = $null; Error = $null; Skipped = $null
            Critical = $null; High = $null; Medium = $null; Low = $null; ControlsNonCompliant = $null; Apps = $null
            ExitCode = $h.ExitCode; DurationSeconds = $h.DurationSeconds; Report = $h.Report
        }
        if ($s) {
            $sum = $s.Summary
            $row.ComputerName = $s.Host.ComputerName; $row.OS = (("{0} {1}" -f $s.Host.OS, $s.Host.DisplayVersion).Trim())
            $row.Build = $s.Host.Build; $row.Platform = $s.Host.Platform; $row.Domain = $s.Host.Domain
            $row.Family = if ($s.Host.Family) { $s.Host.Family } else { 'Windows' }
            $row.Profile = $s.Scan.Profile; $row.Elevated = $s.Scan.Elevated; $row.ScanTime = $s.Scan.StartedAt
            $row.Score = $sum.Score; $row.WeightedScore = $sum.WeightedScore
            $row.Pass = $sum.ByStatus.Pass; $row.Fail = $sum.ByStatus.Fail; $row.Error = $sum.ByStatus.Error; $row.Skipped = $sum.ByStatus.Skipped
            foreach ($sev in 'Critical', 'High', 'Medium', 'Low') { $row[$sev] = $sum.FailedBySeverity.$sev }
            $row.ControlsNonCompliant = $sum.Controls.ByStatus.NonCompliant
            $row.Apps = (@($s.Apps | Where-Object Detected | ForEach-Object { ("{0} {1}" -f $_.DisplayName, $_.Version).Trim() }) -join ', ')
            $hostFails = 0
            foreach ($r in @($s.Results)) {
                if ($r.Kind -ne 'Automated') { continue }
                $c = $checks[$r.Id]
                if (-not $c) {
                    $c = [ordered]@{
                        Id = $r.Id; Title = $r.Title; Severity = $r.Severity; Category = $r.Category; App = $r.App; Iso27002 = @($r.Iso27002)
                        Remediation = $r.Remediation; Fail = 0; Pass = 0; Error = 0; Skipped = 0; NotApplicable = 0; FailedHosts = [System.Collections.Generic.List[string]]::new()
                    }
                    $checks[$r.Id] = $c
                }
                if ($c.Contains($r.Status)) { $c[$r.Status]++ }
                if ($r.Status -eq 'Fail') {
                    $c.FailedHosts.Add($h.Name)
                    if ($failTotals.Contains($r.Severity)) { $failTotals[$r.Severity]++ }
                    if ((Get-WCSeverityRank $r.Severity) -ge $failRank) { $hostFails++ }
                    $findings.Add([pscustomobject][ordered]@{
                            Computer = $h.Name; Id = $r.Id; Title = $r.Title; Severity = $r.Severity; Category = $r.Category; App = $r.App
                            Iso27002 = (@($r.Iso27002) -join ' '); Message = $r.Message; Actual = $r.Actual; Expected = $r.Expected
                            Remediation = $r.Remediation; ScanTime = $s.Scan.StartedAt
                        })
                }
            }
            $row.Compliant = ($hostFails -eq 0)
            foreach ($ctl in @($s.Controls)) {
                $k = $controls[$ctl.Id]
                if (-not $k) {
                    $k = [ordered]@{ Id = $ctl.Id; Title = $ctl.Title; Theme = $ctl.Theme; Assessment = $ctl.Assessment; Compliant = 0; PartiallyCompliant = 0; NonCompliant = 0; Manual = 0; NotAssessed = 0; NonCompliantHosts = [System.Collections.Generic.List[string]]::new() }
                    $controls[$ctl.Id] = $k
                }
                if ($k.Contains($ctl.Status)) { $k[$ctl.Status]++ }
                if ($ctl.Status -eq 'NonCompliant') { $k.NonCompliantHosts.Add($h.Name) }
            }
        }
        $rows.Add([pscustomobject]$row)
    }

    $withData = @($rows | Where-Object { $null -ne $_.Compliant })
    $byStatus = [ordered]@{}
    foreach ($st in $script:WCFleetHostStatuses) { $byStatus[$st] = @($rows | Where-Object Status -EQ $st).Count }
    $scores = @($withData | Where-Object { $null -ne $_.WeightedScore } | ForEach-Object { [double]$_.WeightedScore })
    $plain = @($withData | Where-Object { $null -ne $_.Score } | ForEach-Object { [double]$_.Score })
    $checkList = @($checks.Values | ForEach-Object { $_.FailedHosts = @($_.FailedHosts); [pscustomobject]$_ } |
        Sort-Object @{ e = { $_.Fail }; Descending = $true }, @{ e = { Get-WCSeverityRank $_.Severity }; Descending = $true }, Id)
    $controlList = @($controls.Values | ForEach-Object { $_.NonCompliantHosts = @($_.NonCompliantHosts); [pscustomobject]$_ })
    $platforms = [ordered]@{}
    foreach ($g in $withData | Group-Object Platform | Sort-Object Name) { $platforms[[string]$g.Name] = $g.Count }
    $oses = [ordered]@{}
    foreach ($g in $withData | Group-Object OS | Sort-Object Count -Descending) { $oses[[string]$g.Name] = $g.Count }

    [pscustomobject][ordered]@{
        Tool     = [ordered]@{ Name = 'WinCompliance'; Version = $script:WCVersion; Uri = 'https://github.com/clbi/WinCompliance'; Kind = 'Fleet' }
        Fleet    = [ordered]@{
            Id = [guid]::NewGuid().ToString(); GeneratedAt = (Get-Date).ToString('o'); Source = $Source; FailOn = $FailOn
            Profiles = @($withData.Profile | Where-Object { $_ } | Select-Object -Unique)
        }
        Summary  = [ordered]@{
            Hosts = $rows.Count; WithResults = $withData.Count; ByStatus = $byStatus
            Compliant = @($withData | Where-Object Compliant).Count; NonCompliant = @($withData | Where-Object { -not $_.Compliant }).Count
            AverageScore = if ($plain.Count) { [math]::Round(($plain | Measure-Object -Average).Average, 1) } else { $null }
            AverageWeightedScore = if ($scores.Count) { [math]::Round(($scores | Measure-Object -Average).Average, 1) } else { $null }
            LowestWeightedScore = if ($scores.Count) { ($scores | Measure-Object -Minimum).Minimum } else { $null }
            FailedBySeverity = $failTotals
            HostsWithCritical = @($withData | Where-Object { $_.Critical -gt 0 }).Count
            HostsWithHigh = @($withData | Where-Object { $_.High -gt 0 }).Count
            ChecksFailingSomewhere = @($checkList | Where-Object { $_.Fail -gt 0 }).Count
            Platforms = $platforms; OperatingSystems = $oses
        }
        Hosts    = @($rows)
        Checks   = $checkList
        Controls = @($controlList | Sort-Object { ($_.Id -split '\.' | ForEach-Object { $_.PadLeft(3, '0') }) -join '.' })
        Findings = @($findings)
    }
}

function Get-WCFleetExitCode {
    <#
    .SYNOPSIS
    0 = every computer was scanned and is compliant, 1 = at least one computer has failed checks at or above
    FailOn, 2 = no failures but some computers could not be scanned (or had errors).
    #>
    param([Parameter(Mandatory)]$FleetSummary)
    if ($FleetSummary.Summary.NonCompliant -gt 0) { return 1 }
    if (@($FleetSummary.Hosts | Where-Object { $_.Status -notin 'Completed' -or $_.Error -gt 0 }).Count) { return 2 }
    return 0
}

function Export-WCFleetReport {
    <#
    .SYNOPSIS
    Writes fleet-report.html, fleet-summary.json, fleet-hosts.csv, fleet-checks.csv and fleet-findings.csv.
    Returns the paths written.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$FleetSummary, [string]$OutputDirectory = '.', [string[]]$Format = @('html', 'json', 'csv'))
    if (-not (Test-Path -LiteralPath $OutputDirectory)) { $null = New-Item -ItemType Directory -Path $OutputDirectory -Force }
    $fmt = @($Format | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim().ToLowerInvariant() })
    if ($fmt -contains 'html') {
        $path = Join-Path $OutputDirectory 'fleet-report.html'
        $template = Get-Content -LiteralPath (Join-Path $script:WCModuleRoot 'src/Reporters/templates/fleet.html') -Raw -Encoding UTF8
        # Findings are left out of the page (the Checks list carries the failing computers per check).
        $view = [ordered]@{}
        foreach ($p in $FleetSummary.PSObject.Properties) { if ($p.Name -notin 'Findings', 'OutputDirectory') { $view[$p.Name] = $p.Value } }
        $json = ([pscustomobject]$view | ConvertTo-Json -Depth 8 -Compress).Replace('</', '<\/').Replace('<!--', '<\!--')
        $html = $template.Replace('/*__WC_DATA__*/null', $json)
        Set-Content -LiteralPath $path -Value $html -Encoding UTF8 -NoNewline
        (Resolve-Path -LiteralPath $path).Path
    }
    if ($fmt -contains 'json') {
        $path = Join-Path $OutputDirectory 'fleet-summary.json'
        $FleetSummary | Select-Object -Property * -ExcludeProperty OutputDirectory | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $path -Encoding UTF8
        (Resolve-Path -LiteralPath $path).Path
    }
    if ($fmt -contains 'csv') {
        $path = Join-Path $OutputDirectory 'fleet-hosts.csv'
        $FleetSummary.Hosts | Export-Csv -LiteralPath $path -NoTypeInformation -Encoding UTF8
        (Resolve-Path -LiteralPath $path).Path
        $path = Join-Path $OutputDirectory 'fleet-checks.csv'
        $FleetSummary.Checks | Select-Object Id, Title, Severity, Category, App, @{ n = 'Iso27002'; e = { $_.Iso27002 -join ' ' } }, Fail, Pass, Error, Skipped, NotApplicable,
        @{ n = 'FailedHosts'; e = { $_.FailedHosts -join ' ' } }, Remediation | Export-Csv -LiteralPath $path -NoTypeInformation -Encoding UTF8
        (Resolve-Path -LiteralPath $path).Path
        $path = Join-Path $OutputDirectory 'fleet-findings.csv'
        if (@($FleetSummary.Findings).Count) { $FleetSummary.Findings | Export-Csv -LiteralPath $path -NoTypeInformation -Encoding UTF8 }
        else { Set-Content -LiteralPath $path -Value '"Computer","Id","Title","Severity","Category","App","Iso27002","Message","Actual","Expected","Remediation","ScanTime"' -Encoding UTF8 }
        (Resolve-Path -LiteralPath $path).Path
    }
}

function Write-WCFleetConsoleSummary {
    param([Parameter(Mandatory)]$FleetSummary)
    $s = $FleetSummary.Summary
    Write-Host ''
    Write-Host "Fleet summary: $($s.Hosts) computer(s)" -ForegroundColor White
    Write-Host ('  ' + (@($s.ByStatus.Keys | Where-Object { $s.ByStatus[$_] } | ForEach-Object { "$_ $($s.ByStatus[$_])" }) -join '  '))
    Write-Host ("  Compliant {0}  Non-compliant {1} (fail-on {2})" -f $s.Compliant, $s.NonCompliant, $FleetSummary.Fleet.FailOn)
    if ($null -ne $s.AverageWeightedScore) { Write-Host ("  Average score {0}% (severity-weighted), lowest {1}%" -f $s.AverageWeightedScore, $s.LowestWeightedScore) }
    Write-Host ("  Failed checks in total: Critical {0}, High {1}, Medium {2}, Low {3}" -f $s.FailedBySeverity.Critical, $s.FailedBySeverity.High, $s.FailedBySeverity.Medium, $s.FailedBySeverity.Low)
    $top = @($FleetSummary.Checks | Where-Object { $_.Fail -gt 0 } | Select-Object -First 5)
    if ($top) {
        Write-Host '  Most common findings:'
        foreach ($c in $top) { Write-Host ("    {0,4} x {1,-8} {2,-14} {3}" -f $c.Fail, $c.Severity, $c.Id, $c.Title) }
    }
    $bad = @($FleetSummary.Hosts | Where-Object Status -NE 'Completed')
    if ($bad) {
        Write-Host '  Not scanned:' -ForegroundColor Yellow
        foreach ($b in $bad | Select-Object -First 20) { Write-Host ("    {0,-30} {1,-12} {2}" -f $b.Name, $b.Status, $b.Message) }
        if ($bad.Count -gt 20) { Write-Host "    ... and $($bad.Count - 20) more (see fleet-hosts.csv)" }
    }
    Write-Host ''
}

function Import-WCFleetResult {
    <#
    .SYNOPSIS
    Reads collected results (e.g. from a file share) and returns fleet host records, newest result per computer.
    .DESCRIPTION
    Reads every *.json under -Path recursively: WinCompliance scan results and the <COMPUTER>.status.json files
    written by deploy/Invoke-WCHostScan.ps1. A status that is newer than the last result and not 'Completed'
    marks the computer as failed (the last result is still shown). -ComputerName lists computers that are
    expected: those without any file are reported as 'Missing'. Results older than -MaxAgeDays become 'Stale'.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string[]]$Path, [string[]]$ComputerName, [int]$MaxAgeDays = 0, [datetime]$Now = (Get-Date))
    $scans = @{}
    $statuses = @{}
    foreach ($p in $Path) {
        if (-not (Test-Path -LiteralPath $p)) { throw "Path not found: $p" }
        $files = if ((Get-Item -LiteralPath $p).PSIsContainer) { Get-ChildItem -LiteralPath $p -Recurse -File -Filter '*.json' } else { Get-Item -LiteralPath $p }
        foreach ($f in $files) {
            if ($f.Name -like 'fleet-summary*.json') { continue }
            try { $o = Get-Content -LiteralPath $f.FullName -Raw -Encoding UTF8 | ConvertFrom-Json }
            catch { Write-Warning "Skipping $($f.FullName): not valid JSON."; continue }
            if ($o.Tool.Name -ne 'WinCompliance') { continue }
            if ($o.HostStatus) {
                $key = [string]$o.HostStatus.ComputerName
                if (-not $statuses[$key] -or [datetime]$o.HostStatus.FinishedAt -gt [datetime]$statuses[$key].Status.FinishedAt) { $statuses[$key] = @{ Status = $o.HostStatus } }
            }
            elseif ($o.Results -and $o.Host) {
                $key = [string]$o.Host.ComputerName
                if (-not $scans[$key] -or [datetime]$o.Scan.StartedAt -gt [datetime]$scans[$key].Scan.Scan.StartedAt) { $scans[$key] = @{ Scan = $o; File = $f.FullName } }
            }
        }
    }
    $names = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($k in @($scans.Keys) + @($statuses.Keys)) { $null = $names.Add($k) }
    foreach ($n in $names) {
        $scan = $scans[$n]; $st = $statuses[$n]
        $status = 'Completed'; $msg = $null; $code = $null; $time = $null
        if ($scan) { $code = Get-WCExitCode -ScanResult $scan.Scan; $time = $scan.Scan.Scan.StartedAt }
        if ($st) {
            $stTime = [datetime]$st.Status.FinishedAt
            $newer = (-not $scan) -or ($stTime -gt ([datetime]$scan.Scan.Scan.FinishedAt).AddMinutes(5))
            if ($newer -and $st.Status.Status -ne 'Completed') {
                $status = [string]$st.Status.Status
                if ($status -notin $script:WCFleetHostStatuses) { $status = 'Failed' }
                $msg = "$($st.Status.Message)" + $(if ($scan) { " (last successful scan: $($scan.Scan.Scan.StartedAt))" } else { '' })
                $code = $st.Status.ExitCode; $time = $st.Status.FinishedAt
            }
            elseif (-not $scan) { $status = 'Failed'; $msg = 'A status file exists but no scan result was found.'; $time = $st.Status.FinishedAt }
        }
        if ($status -eq 'Completed' -and $MaxAgeDays -gt 0 -and $scan -and ($Now - [datetime]$scan.Scan.Scan.StartedAt).TotalDays -gt $MaxAgeDays) {
            $status = 'Stale'; $msg = "Last result is older than $MaxAgeDays days ($($scan.Scan.Scan.StartedAt))."
        }
        New-WCFleetHost -Name $n -Status $status -Message $msg -ExitCode $code -ScanResult $(if ($scan) { $scan.Scan } else { $null }) -StatusTime $time
    }
    foreach ($expected in @($ComputerName)) {
        if (-not $expected) { continue }
        $short = ($expected -split '\.')[0]
        if (-not $names.Contains($expected) -and -not $names.Contains($short)) {
            New-WCFleetHost -Name $short.ToUpperInvariant() -Status 'Missing' -Message 'No result has been delivered by this computer.'
        }
    }
}

function Invoke-WCFleetMerge {
    <#
    .SYNOPSIS
    Builds a fleet report from results collected in folders (file share, Intune/blob download, earlier runs).
    .EXAMPLE
    Invoke-WCFleetMerge -Path \\srv\WinCompliance$\results -OutputDirectory C:\Reports -ComputerName (Get-WCTargetList clients.txt) -MaxAgeDays 14
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string[]]$Path, [string]$OutputDirectory = (Join-Path (Get-Location) 'reports'),
        [string[]]$ComputerName, [int]$MaxAgeDays = 0, [string]$FailOn = 'Low', [string[]]$Format = @('html'), [switch]$Quiet
    )
    $expected = if ($ComputerName) { @(Get-WCTargetList -ComputerName $ComputerName) } else { @() }
    $hostRecs = @(Import-WCFleetResult -Path $Path -ComputerName $expected -MaxAgeDays $MaxAgeDays)
    $runDir = Join-Path $OutputDirectory ('fleet-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
    $hostDir = Join-Path $runDir 'hosts'
    $null = New-Item -ItemType Directory -Path $hostDir -Force
    $other = @($Format | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ -and $_ -notin 'console' })
    foreach ($h in $hostRecs | Where-Object ScanResult) {
        $base = Get-WCSafeFileName $h.Name
        if ($other.Count) { $null = Export-WCReport -ScanResult $h.ScanResult -Format $other -OutputDirectory $hostDir -BaseName $base }
        $h.Report = if ($other -contains 'html') { "hosts/$base.html" } elseif ($other.Count) { "hosts/$base.$($other[0])" } else { $null }
    }
    $fleet = ConvertTo-WCFleetSummary -Hosts $hostRecs -FailOn $FailOn -Source 'merge'
    $files = @(Export-WCFleetReport -FleetSummary $fleet -OutputDirectory $runDir)
    if (-not $Quiet) {
        Write-WCFleetConsoleSummary -FleetSummary $fleet
        foreach ($f in $files) { Write-Host "Report written: $f" }
    }
    $fleet | Add-Member -NotePropertyName OutputDirectory -NotePropertyValue $runDir -PassThru
}
