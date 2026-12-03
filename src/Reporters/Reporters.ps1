# Report writers. Each format is a function Export-WCReport_<format> that takes the scan
# result and a target path. Add a file with a new function to add a format.

function Export-WCReport {
    <#
    .SYNOPSIS
    Writes a scan result in one or more formats (json, csv, html, sarif). Returns the paths written.
    .EXAMPLE
    Invoke-WCScan | Export-WCReport -Format html,json -OutputDirectory .\reports
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, ValueFromPipeline)]$ScanResult,
        [string[]]$Format = @('html'),
        [string]$OutputDirectory = '.',
        [string]$BaseName
    )
    process {
        if (-not (Test-Path -LiteralPath $OutputDirectory)) { $null = New-Item -ItemType Directory -Path $OutputDirectory -Force }
        if (-not $BaseName) {
            $stamp = ([datetime]$ScanResult.Scan.StartedAt).ToString('yyyyMMdd-HHmmss')
            $BaseName = "wincompliance-$($ScanResult.Host.ComputerName)-$stamp"
        }
        $ext = @{ json = 'json'; csv = 'csv'; html = 'html'; sarif = 'sarif' }
        foreach ($f in $Format | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ -and $_ -ne 'console' }) {
            $fn = Get-Command "Export-WCReport_$f" -CommandType Function -ErrorAction SilentlyContinue
            if (-not $fn) { throw "Unknown report format '$f'. Supported: console, json, csv, html, sarif" }
            $path = Join-Path $OutputDirectory "$BaseName.$($ext[$f])"
            & $fn -ScanResult $ScanResult -Path $path
            (Resolve-Path -LiteralPath $path).Path
        }
    }
}

function Export-WCReport_json {
    param($ScanResult, [string]$Path)
    Write-WCTextFile -Path $Path -Value ($ScanResult | ConvertTo-Json -Depth 12)
}

function Export-WCReport_csv {
    param($ScanResult, [string]$Path)
    $ScanResult.Results | ForEach-Object {
        [pscustomobject][ordered]@{
            Id = $_.Id; Title = $_.Title; Kind = $_.Kind; Status = $_.Status; Severity = $_.Severity; Category = $_.Category
            App = $_.App; Iso27002 = ($_.Iso27002 -join ' '); CisControls = ($_.CisControls -join ' '); Nist = ($_.Nist -join ' ')
            Message = $_.Message; Actual = $_.Actual; Expected = $_.Expected; Remediation = $_.Remediation
            Computer = $ScanResult.Host.ComputerName; ScanTime = $ScanResult.Scan.StartedAt; Profile = $ScanResult.Scan.Profile
        }
    } | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding UTF8
}

function Export-WCReport_sarif {
    <#
    SARIF 2.1.0. Failed checks become results (error for Critical/High, warning for Medium,
    note for Low/Info); errored checks become tool execution notifications.
    #>
    param($ScanResult, [string]$Path)
    $automated = @($ScanResult.Results | Where-Object Kind -EQ 'Automated')
    $rules = @($automated | ForEach-Object {
            [ordered]@{
                id                   = $_.Id
                name                 = ($_.Title -replace '[^A-Za-z0-9]', '')
                shortDescription     = @{ text = $_.Title }
                fullDescription      = @{ text = $(if ($_.Description) { $_.Description } else { $_.Title }) }
                help                 = @{ text = "$($_.Rationale)`n`nRemediation: $($_.Remediation)".Trim() }
                properties           = [ordered]@{ severity = $_.Severity; category = $_.Category; iso27002 = $_.Iso27002; cisControls = $_.CisControls; nist = $_.Nist; tags = @('security', 'compliance') + @($_.Iso27002 | ForEach-Object { "ISO27002:$_" }) }
                defaultConfiguration = @{ level = (ConvertTo-WCSarifLevel $_.Severity) }
            }
        })
    $results = @($automated | Where-Object Status -EQ 'Fail' | ForEach-Object {
            [ordered]@{
                ruleId     = $_.Id
                level      = (ConvertTo-WCSarifLevel $_.Severity)
                message    = @{ text = "$($_.Title): $($_.Message). Expected: $($_.Expected)." }
                locations  = @(@{ logicalLocations = @(@{ name = $ScanResult.Host.ComputerName; kind = 'module'; fullyQualifiedName = "$($ScanResult.Host.ComputerName)/$($_.Category)/$($_.Id)" }) })
                properties = [ordered]@{ actual = $_.Actual; expected = $_.Expected; app = $_.App }
            }
        })
    $notifications = @($automated | Where-Object Status -EQ 'Error' | ForEach-Object {
            [ordered]@{ level = 'warning'; message = @{ text = "$($_.Id): $($_.Message)" }; descriptor = @{ id = $_.Id } }
        })
    $sarif = [ordered]@{
        '$schema' = 'https://json.schemastore.org/sarif-2.1.0.json'
        version   = '2.1.0'
        runs      = @(
            [ordered]@{
                tool        = @{ driver = [ordered]@{ name = 'WinCompliance'; version = $ScanResult.Tool.Version; informationUri = $ScanResult.Tool.Uri; rules = $rules } }
                invocations = @([ordered]@{ executionSuccessful = ($notifications.Count -eq 0); startTimeUtc = ([datetime]$ScanResult.Scan.StartedAt).ToUniversalTime().ToString('o'); endTimeUtc = ([datetime]$ScanResult.Scan.FinishedAt).ToUniversalTime().ToString('o'); toolExecutionNotifications = $notifications })
                results     = $results
                properties  = [ordered]@{ host = $ScanResult.Host; profile = $ScanResult.Scan.Profile; summary = $ScanResult.Summary }
            }
        )
    }
    Write-WCTextFile -Path $Path -Value ($sarif | ConvertTo-Json -Depth 15)
}

function ConvertTo-WCSarifLevel {
    param([string]$Severity)
    switch ($Severity) { 'Critical' { 'error' } 'High' { 'error' } 'Medium' { 'warning' } default { 'note' } }
}

function Export-WCReport_html {
    <#
    Self-contained, interactive single-file HTML report (no external resources).
    #>
    param($ScanResult, [string]$Path)
    $template = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'templates/report.html') -Raw -Encoding UTF8
    $json = $ScanResult | ConvertTo-Json -Depth 12 -Compress
    # Prevent "</script>" inside data from closing the script element.
    $json = $json.Replace('</', '<\/').Replace('<!--', '<\!--')
    $title = [System.Net.WebUtility]::HtmlEncode("WinCompliance - $($ScanResult.Host.ComputerName)")
    $html = $template.Replace('__WC_TITLE__', $title).Replace('/*__WC_DATA__*/null', $json)
    Write-WCTextFile -Path $Path -Value $html -NoNewline
}

function Write-WCConsoleReport {
    <#
    .SYNOPSIS
    Prints a scan result to the console.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory, ValueFromPipeline)]$ScanResult, [switch]$ShowPassed, [switch]$NoColor, [switch]$Quiet)
    process {
        $colors = @{ Pass = 'Green'; Fail = 'Red'; Error = 'Magenta'; Skipped = 'DarkYellow'; NotApplicable = 'DarkGray'; Manual = 'Cyan' }
        $w = {
            param([string]$Text, [string]$Color)
            if ($NoColor -or -not $Color) { Write-Host $Text } else { Write-Host $Text -ForegroundColor $Color }
        }
        $h = $ScanResult.Host
        & $w ''
        if ($h.Family -eq 'Tenant') { & $w "WinCompliance $($ScanResult.Tool.Version) - $($h.ComputerName) - $($h.OS) (tenant id $($h.Build))" 'White' }
        else { & $w "WinCompliance $($ScanResult.Tool.Version) - $($h.ComputerName) - $($h.OS) ($($h.DisplayVersion), build $($h.Build))" 'White' }
        & $w "Profile: $($ScanResult.Scan.Profile)   Elevated: $($ScanResult.Scan.Elevated)   Duration: $($ScanResult.Scan.DurationSeconds)s" 'Gray'
        if (-not $ScanResult.Scan.Elevated) { & $w 'WARNING: not running elevated - checks that need administrator rights were skipped.' 'Yellow' }
        $det = @($ScanResult.Apps | Where-Object Detected)
        if ($det) { & $w ("Applications: " + (($det | ForEach-Object { "$($_.DisplayName) $($_.Version)".Trim() }) -join ', ')) 'Gray' }
        & $w ''
        if (-not $Quiet) {
            $show = @($ScanResult.Results | Where-Object { $_.Kind -eq 'Automated' -and ($ShowPassed -or $_.Status -in 'Fail', 'Error', 'Skipped') })
            foreach ($grp in $show | Group-Object Category | Sort-Object Name) {
                & $w "== $($grp.Name) ==" 'White'
                foreach ($r in $grp.Group | Sort-Object @{ e = { - (Get-WCSeverityRank $_.Severity) } }, Id) {
                    $tag = '[{0,-7}]' -f $(if ($r.Status -eq 'NotApplicable') { 'N/A' } else { $r.Status.ToUpper() })
                    & $w ("{0} {1,-8} {2,-16} {3}" -f $tag, $r.Severity, $r.Id, $r.Title) $colors[$r.Status]
                    if ($r.Status -ne 'Pass') {
                        & $w ("           {0}" -f $r.Message) 'DarkGray'
                        if ($r.Status -eq 'Fail' -and $r.Expected) { & $w ("           Expected: {0}" -f $r.Expected) 'DarkGray' }
                    }
                }
                & $w ''
            }
        }
        $s = $ScanResult.Summary
        & $w 'Summary' 'White'
        & $w ("  Pass {0}  Fail {1}  Error {2}  Skipped {3}  N/A {4}  Manual {5}" -f $s.ByStatus.Pass, $s.ByStatus.Fail, $s.ByStatus.Error, $s.ByStatus.Skipped, $s.ByStatus.NotApplicable, $s.ByStatus.Manual)
        & $w ("  Failed by severity: Critical {0}, High {1}, Medium {2}, Low {3}" -f $s.FailedBySeverity.Critical, $s.FailedBySeverity.High, $s.FailedBySeverity.Medium, $s.FailedBySeverity.Low)
        & $w ("  Score {0}%  (severity-weighted {1}%)" -f $s.Score, $s.WeightedScore) $(if ($s.WeightedScore -ge 90) { 'Green' } elseif ($s.WeightedScore -ge 70) { 'Yellow' } else { 'Red' })
        $c = $s.Controls.ByStatus
        & $w ("  ISO/IEC 27002:2022 controls: {0} compliant, {1} partially compliant, {2} non-compliant, {3} manual, {4} not assessed" -f $c.Compliant, $c.PartiallyCompliant, $c.NonCompliant, $c.Manual, $c.NotAssessed)
        & $w ''
    }
}
