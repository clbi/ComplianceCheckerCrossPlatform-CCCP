# The scan engine: selects checks, detects applications, evaluates checks and builds
# the scan result (including ISO/IEC 27002 control coverage and manual controls).

$script:WCVersion = '1.0.0'

$script:WCUnixEngineHint = 'macOS and Linux are scanned with the POSIX sh engine, which needs no PowerShell: sh unix/wincompliance.sh scan (wincompliance.ps1 scan hands over to it automatically).'

function Get-WCOSFamilyName {
    <# The OS family of an OS info record: Windows (default), macOS or Linux. #>
    param($OS)
    $f = [string](Get-WCValue $OS 'Family')
    if ($f -and $f -in $script:WCOSFamilies) { return ($script:WCOSFamilies | Where-Object { $_ -eq $f } | Select-Object -First 1) }
    return 'Windows'
}

function New-WCLocalProvider {
    <#
    .SYNOPSIS
    Creates the provider for the computer the tool runs on (Windows). macOS and Linux are scanned by the
    POSIX sh engine in unix/ (wincompliance.ps1 scan hands over to it), so PowerShell is not needed there.
    #>
    [CmdletBinding()]
    param()
    if ($script:WCIsMacOS -or $script:WCIsLinux) { throw $script:WCUnixEngineHint }
    return New-WCWindowsProvider
}

function Get-WCAppTest {
    <# Returns an application's detection/version test for an OS family (detectionByOS / versionByOS win). #>
    param($App, [ValidateSet('detection', 'version')][string]$Kind, [string]$Family)
    $byOs = Get-WCValue $App "$($Kind)ByOS"
    if ($byOs) { $t = Get-WCValue $byOs $Family; if ($t) { return $t } }
    return (Get-WCValue $App $Kind)
}

function Get-WCPlatform {
    param($OS)
    if ([string](Get-WCValue $OS 'Family') -eq 'Tenant') { return 'Tenant' }
    if ($OS.IsDomainController) { return 'DomainController' }
    if ($OS.IsServer) { return 'Server' }
    return 'Client'
}

function Select-WCCheck {
    <#
    .SYNOPSIS
    Applies profile / CLI filters to a list of checks.
    #>
    param(
        [object[]]$Checks,
        $ScanProfile,
        [string[]]$CheckId,
        [string[]]$Control,
        [string[]]$Category,
        [string]$MinSeverity,
        [string[]]$Tag
    )
    $minRank = if ($MinSeverity) { Get-WCSeverityRank $MinSeverity } else { 0 }
    foreach ($c in $Checks) {
        if ($ScanProfile) {
            if ($c.level -notin @($ScanProfile.levels)) { continue }
            if ($ScanProfile.excludeChecks -and ($ScanProfile.excludeChecks | Where-Object { $c.id -like $_ })) { continue }
            if ($ScanProfile.includeChecks -and -not ($ScanProfile.includeChecks | Where-Object { $c.id -like $_ })) { continue }
            if ($c.app -and $ScanProfile.apps -and -not ($ScanProfile.apps | Where-Object { $c.app -like $_ })) { continue }
        }
        if ($CheckId -and -not ($CheckId | Where-Object { $c.id -like $_ })) { continue }
        if ($Control -and -not (@($c.references.iso27002) | Where-Object { $_ -in $Control })) { continue }
        if ($Category -and -not ($Category | Where-Object { $c.category -like $_ })) { continue }
        if ($Tag -and -not (@($c.tags) | Where-Object { $_ -in $Tag })) { continue }
        if ((Get-WCSeverityRank $c.severity) -lt $minRank) { continue }
        $c
    }
}

function Invoke-WCCheck {
    <#
    .SYNOPSIS
    Evaluates one check and returns a result record.
    #>
    param([Parameter(Mandatory)]$Check, [Parameter(Mandatory)]$Provider, [Parameter(Mandatory)]$Context, [string]$Severity)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $r = $null
    try {
        $platform = $Context.Platform
        if ($Check.platforms -and $platform -notin @($Check.platforms)) {
            $r = New-WCTestResult -Status NotApplicable -Message "Applies to $(@($Check.platforms) -join ', ') (this is $platform)"
        }
        elseif ($Check.app -and $Context.Apps[$Check.app].DetectionFailed) {
            $a = $Context.Apps[$Check.app]
            $r = New-WCTestResult -Status Skipped -Message "Could not determine whether $($a.DisplayName) is $(if ($Context.OSFamily -eq 'Tenant') { 'in use' } else { 'installed' }): $($a.Message)"
        }
        elseif ($Check.app -and -not $Context.Apps[$Check.app].Detected) {
            $a = $Context.Apps[$Check.app]
            $msg = if ($Context.OSFamily -eq 'Tenant') { "$($a.DisplayName) is not in use in this tenant" + $(if ($a.Message) { " ($($a.Message))" } else { '' }) } else { "$($a.DisplayName) is not installed" }
            $r = New-WCTestResult -Status NotApplicable -Message $msg
        }
        elseif ($Check.requiresAdmin -and -not $Context.IsElevated) {
            $r = New-WCTestResult -Status Skipped -Message 'Requires an elevated (Run as administrator) session'
        }
        else {
            $applies = $null
            if ($Check.appliesTo) { $applies = Invoke-WCTest -Test $Check.appliesTo -Provider $Provider -Context $Context }
            elseif ($Check.appliesToScript) { $applies = ConvertTo-WCTestResult (& $Check.appliesToScript $Provider $Context $Check) }
            if ($applies -and $applies.Status -ne 'Pass') {
                $r = New-WCTestResult -Status NotApplicable -Message "Not applicable: $($applies.Message)"
            }
            elseif ($Check.script) {
                $r = ConvertTo-WCTestResult (& $Check.script $Provider $Context $Check)
            }
            else {
                $r = Invoke-WCTest -Test $Check.test -Provider $Provider -Context $Context
            }
        }
    }
    catch {
        $ex = $_.Exception
        while ($ex.InnerException -and $ex -is [System.Management.Automation.MethodInvocationException]) { $ex = $ex.InnerException }
        $st = Get-WCStatusException $_.Exception
        if ($st) {
            # Expected conditions raised by a provider, e.g. a tenant API the app registration has no permission for.
            $r = New-WCTestResult -Status ([string]$st.Data['WCStatus']) -Message $st.Message
        }
        else { $r = New-WCTestResult -Status Error -Message "Check failed to run: $($ex.Message)" }
    }
    $sw.Stop()
    $remediationText = [string]$Check.remediation.text
    $action = Get-WCRemediationAction -Check $Check
    [pscustomobject][ordered]@{
        Id              = $Check.id
        Title           = $Check.title
        Kind            = 'Automated'
        Status          = $r.Status
        Severity        = if ($Severity) { $Severity } else { $Check.severity }
        Category        = $Check.category
        App             = $Check.app
        Level           = $Check.level
        Description     = $Check.description
        Rationale       = $Check.rationale
        Remediation     = $remediationText
        CanRemediate    = [bool]$action
        Message         = $r.Message
        Actual          = Format-WCValue $r.Actual
        Expected        = Format-WCValue $r.Expected
        Iso27002        = @($Check.references.iso27002)
        CisControls     = @($Check.references.cisControls | Where-Object { $_ })
        Nist            = @($Check.references.nist | Where-Object { $_ })
        OtherReferences = @($Check.references.other | Where-Object { $_ })
        Source          = $Check.source
        DurationMs      = [int]$sw.ElapsedMilliseconds
    }
}

function ConvertTo-WCTestResult {
    param($Value)
    $v = @($Value | Where-Object { $null -ne $_ })
    if ($v.Count -eq 0) { return New-WCTestResult -Status Error -Message 'Script check returned nothing' }
    $last = $v[-1]
    if ($last -is [bool]) { return New-WCTestResult -Status $(if ($last) { 'Pass' } else { 'Fail' }) }
    if ($last.PSObject.Properties['Status']) { return $last }
    return New-WCTestResult -Status Error -Message "Script check returned an unexpected value: $last"
}

function Get-WCAppDetection {
    param($Apps, $Provider, $Context)
    $result = [ordered]@{}
    foreach ($a in $Apps) {
        $detected = $false; $version = $null; $msg = ''; $failed = $false
        $family = Get-WCOSFamilyName $Context.OS
        $detection = Get-WCAppTest -App $a -Kind detection -Family $family
        $versionTest = Get-WCAppTest -App $a -Kind version -Family $family
        try {
            if ($detection) {
                $t = Invoke-WCTest -Test $detection -Provider $Provider -Context $Context
                $detected = ($t.Status -eq 'Pass')
                $msg = $t.Message
                # A tenant API that could not be read says nothing about whether the service is used.
                if ($t.Status -in 'Error', 'Skipped' -and $Context.OS -and [string](Get-WCValue $Context.OS 'Family') -eq 'Tenant') { $failed = $true }
            }
            if ($detected -and $versionTest) {
                $v = Invoke-WCTest -Test $versionTest -Provider $Provider -Context $Context
                $ev = @($v.Evidence | Where-Object { $_ }) | Select-Object -First 1
                $version = if ($ev -and (Get-WCValue $ev 'Version')) { Get-WCValue $ev 'Version' } else { @($v.Actual) | Select-Object -First 1 }
            }
        }
        catch {
            $ex = $_.Exception
            while ($ex.InnerException -and $ex -is [System.Management.Automation.MethodInvocationException]) { $ex = $ex.InnerException }
            $msg = "Detection failed: $($ex.Message)"
            $st = Get-WCStatusException $_.Exception
            if ($st) { $failed = $true; $msg = $st.Message }
        }
        $result[$a.name] = [pscustomobject][ordered]@{
            Name = $a.name; DisplayName = $a.displayName; Vendor = $a.vendor; Detected = $detected; Version = $version; Message = $msg; DetectionFailed = $failed
        }
    }
    return $result
}

function Get-WCControlSummary {
    <#
    .SYNOPSIS
    Builds the per-control ISO/IEC 27002 coverage view and the "Manual" result records.
    #>
    param([object[]]$Results, [switch]$IncludeManual)
    $controls = Get-WCControl
    $summary = foreach ($ctl in $controls) {
        $mapped = @($Results | Where-Object { $_.Kind -eq 'Automated' -and $ctl.id -in $_.Iso27002 })
        $counts = [ordered]@{}
        foreach ($s in 'Pass', 'Fail', 'Error', 'Skipped', 'NotApplicable') { $counts[$s] = @($mapped | Where-Object Status -EQ $s).Count }
        $assessed = $counts.Pass + $counts.Fail
        $status = if ($counts.Fail -gt 0) { 'NonCompliant' }
        elseif ($ctl.assessment -eq 'organisational') { 'Manual' }
        elseif ($assessed -eq 0) { if ($ctl.assessment -eq 'technical') { 'NotAssessed' } else { 'Manual' } }
        elseif ($ctl.assessment -eq 'partial') { 'PartiallyCompliant' }
        else { 'Compliant' }
        [pscustomobject][ordered]@{
            Id = $ctl.id; Theme = $ctl.theme; Title = $ctl.title; Assessment = $ctl.assessment
            Status = $status; Checks = $mapped.Count; Pass = $counts.Pass; Fail = $counts.Fail; Error = $counts.Error
            Skipped = $counts.Skipped; NotApplicable = $counts.NotApplicable
            Score = if ($assessed) { [math]::Round(100 * $counts.Pass / $assessed, 1) } else { $null }
            Guidance = $ctl.guidance
        }
    }
    $manual = @()
    if ($IncludeManual) {
        $manual = foreach ($ctl in $controls | Where-Object { $_.assessment -in 'organisational', 'partial' }) {
            $isPartial = $ctl.assessment -eq 'partial'
            [pscustomobject][ordered]@{
                Id              = "ISO-$($ctl.id)"
                Title           = if ($isPartial) { "$($ctl.title) (organisational part)" } else { $ctl.title }
                Kind            = 'Manual'
                Status          = 'Manual'
                Severity        = 'Info'
                Category        = "ISO 27002 - $($ctl.theme)"
                App             = $null
                Level           = 'baseline'
                Description     = if ($isPartial) { "Control $($ctl.id) is only partly verifiable on an endpoint. Automated checks cover the technical part; the rest needs manual review." } else { "Control $($ctl.id) is organisational, people or physical and cannot be verified from the endpoint." }
                Rationale       = ''
                Remediation     = $ctl.guidance
                CanRemediate    = $false
                Message         = 'Manual verification required'
                Actual          = ''
                Expected        = 'Documented evidence'
                Iso27002        = @($ctl.id)
                CisControls     = @()
                Nist            = @()
                OtherReferences = @()
                Source          = 'data/iso27002-2022.json'
                DurationMs      = 0
            }
        }
    }
    return [pscustomobject]@{ Controls = @($summary); Manual = @($manual) }
}

function Invoke-WCScan {
    <#
    .SYNOPSIS
    Runs a compliance scan and returns the scan result object.
    .EXAMPLE
    Invoke-WCScan -Profile iso27002
    .EXAMPLE
    Invoke-WCScan -Profile baseline -App chrome,edge -Provider (New-WCMockProvider -Path .\tests\fixtures\hardened.json)
    #>
    [CmdletBinding()]
    param(
        [Alias('Profile')][string]$ProfileName = 'iso27002',
        [string[]]$App,
        [string[]]$CheckId,
        [string[]]$Control,
        [string[]]$Category,
        [string]$MinSeverity,
        [switch]$SkipOS,
        [switch]$NoManual,
        [string[]]$ContentPath,
        $Provider,
        # Reference time for age-based checks (defaults to now; set it for reproducible tests).
        [datetime]$Now = (Get-Date)
    )
    $started = Get-Date
    if (-not $Provider) { $Provider = New-WCLocalProvider }
    $prof = Get-WCProfile -Name $ProfileName -ContentPath $ContentPath
    $os = $Provider.GetOSInfo()
    $family = Get-WCOSFamilyName $os
    if ($family -notin 'Windows', 'Tenant') { throw $script:WCUnixEngineHint }

    $appFilter = @($App | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $noApps = $appFilter -contains 'none'
    $allApps = @(Get-WCApp -ContentPath $ContentPath)
    if ($appFilter.Count -and -not $noApps) {
        foreach ($n in $appFilter) { if (-not ($allApps | Where-Object { $_.name -like $n })) { throw "Unknown application '$n'. Available: $($allApps.name -join ', ')" } }
    }
    $apps = if ($noApps) { @() } elseif ($appFilter.Count) { @($allApps | Where-Object { $a = $_; $appFilter | Where-Object { $a.name -like $_ } }) } else { $allApps }
    # Applications that have no checks for this operating system are left out of the scan.
    $apps = @($apps | Where-Object { $family -in @($_.os) })

    $context = [pscustomobject]@{
        OS         = $os
        OSFamily   = $family
        Platform   = Get-WCPlatform $os
        IsElevated = [bool]$Provider.IsElevated()
        Parameters = $(if ($prof.parameters) { $prof.parameters } else { [ordered]@{} })
        Now        = $Now
        Apps       = $null
        Profile    = $prof.name
    }
    $context.Apps = Get-WCAppDetection -Apps $apps -Provider $Provider -Context $context

    $checks = @(Get-WCCheck -ContentPath $ContentPath -SkipOS:$SkipOS)
    $checks = @($checks | Where-Object { $family -in @($_.os) -and (-not $_.app -or $_.app -in @($apps.name)) })
    $selected = @(Select-WCCheck -Checks $checks -ScanProfile $prof -CheckId $CheckId -Control $Control -Category $Category -MinSeverity $MinSeverity)

    $results = [System.Collections.Generic.List[object]]::new()
    $i = 0
    foreach ($c in $selected) {
        $i++
        Write-Progress -Activity 'WinCompliance scan' -Status $c.id -PercentComplete ([int](100 * $i / [math]::Max(1, $selected.Count)))
        $sev = if ($prof.severityOverrides -and $prof.severityOverrides[$c.id]) { $prof.severityOverrides[$c.id] } else { $null }
        $results.Add((Invoke-WCCheck -Check $c -Provider $Provider -Context $context -Severity $sev))
    }
    Write-Progress -Activity 'WinCompliance scan' -Completed

    $filtered = $CheckId -or $Control -or $Category -or $MinSeverity -or $appFilter.Count -or $SkipOS
    $includeManual = (-not $NoManual) -and [bool]$prof.includeManualControls -and -not $filtered
    $ctl = Get-WCControlSummary -Results $results -IncludeManual:$includeManual
    foreach ($m in $ctl.Manual) { $results.Add($m) }

    $finished = Get-Date
    $all = @($results)
    $byStatus = [ordered]@{}
    foreach ($s in $script:WCStatuses) { $byStatus[$s] = @($all | Where-Object Status -EQ $s).Count }
    $failBySeverity = [ordered]@{}
    foreach ($s in 'Critical', 'High', 'Medium', 'Low', 'Info') { $failBySeverity[$s] = @($all | Where-Object { $_.Status -eq 'Fail' -and $_.Severity -eq $s }).Count }
    $assessed = $byStatus.Pass + $byStatus.Fail
    # Weighted score: each check weighs by severity so a failed Critical hurts more than a failed Low.
    $weights = @{ Info = 0; Low = 1; Medium = 2; High = 4; Critical = 8 }
    $wTotal = 0; $wPass = 0
    foreach ($r in $all | Where-Object { $_.Status -in 'Pass', 'Fail' }) { $w = $weights[$r.Severity]; $wTotal += $w; if ($r.Status -eq 'Pass') { $wPass += $w } }

    [pscustomobject][ordered]@{
        Tool     = [ordered]@{ Name = 'WinCompliance'; Version = $script:WCVersion; Uri = 'https://github.com/clbi/ComplianceCheckerCrossPlatform-CCCP' }
        Scan     = [ordered]@{
            Id = [guid]::NewGuid().ToString(); StartedAt = $started.ToString('o'); FinishedAt = $finished.ToString('o')
            DurationSeconds = [math]::Round(($finished - $started).TotalSeconds, 1)
            Profile = $prof.name; ProfileDescription = $prof.description; Provider = $Provider.Name; Elevated = $context.IsElevated
            Filters = [ordered]@{ App = $appFilter; CheckId = @($CheckId); Control = @($Control); Category = @($Category); MinSeverity = $MinSeverity; SkipOS = [bool]$SkipOS }
        }
        Host     = [ordered]@{
            ComputerName = $os.ComputerName; MachineId = [string](Get-WCValue $os 'MachineId'); OS = $os.Caption; Version = $os.Version
            Build = $(if ($family -eq 'Windows') { "$($os.Build).$($os.UBR)" } else { [string]$os.Build })
            DisplayVersion = $os.DisplayVersion; Edition = $os.EditionId; Platform = $context.Platform; Domain = $os.Domain; PartOfDomain = $os.PartOfDomain
            Family = $family; Distribution = $os.Distribution; Kernel = $os.Kernel; Architecture = $os.Architecture
        }
        Apps     = @($context.Apps.Values)
        Summary  = [ordered]@{
            Total = $all.Count; ByStatus = $byStatus; FailedBySeverity = $failBySeverity
            Score = if ($assessed) { [math]::Round(100 * $byStatus.Pass / $assessed, 1) } else { $null }
            WeightedScore = if ($wTotal) { [math]::Round(100 * $wPass / $wTotal, 1) } else { $null }
            Controls = [ordered]@{
                Total = $ctl.Controls.Count
                ByStatus = [ordered]@{
                    Compliant = @($ctl.Controls | Where-Object Status -EQ 'Compliant').Count
                    PartiallyCompliant = @($ctl.Controls | Where-Object Status -EQ 'PartiallyCompliant').Count
                    NonCompliant = @($ctl.Controls | Where-Object Status -EQ 'NonCompliant').Count
                    Manual = @($ctl.Controls | Where-Object Status -EQ 'Manual').Count
                    NotAssessed = @($ctl.Controls | Where-Object Status -EQ 'NotAssessed').Count
                }
            }
        }
        Controls = $ctl.Controls
        Results  = $all
    }
}

function Get-WCExitCode {
    <#
    .SYNOPSIS
    0 = no failed checks at/above FailOn, 1 = failed checks found, 2 = checks errored (or tool error).
    #>
    param([Parameter(Mandatory)]$ScanResult, [string]$FailOn = 'Low')
    $rank = Get-WCSeverityRank $FailOn
    $fails = @($ScanResult.Results | Where-Object { $_.Status -eq 'Fail' -and (Get-WCSeverityRank $_.Severity) -ge $rank })
    if ($fails.Count) { return 1 }
    if (@($ScanResult.Results | Where-Object Status -EQ 'Error').Count) { return 2 }
    return 0
}
