# Remediation. WinCompliance is read-only unless the user explicitly asks for remediation:
#   scan --remediate            -> dry run: prints the planned changes, changes nothing
#   scan --remediate --apply    -> applies them (elevated session required), after confirmation
# Only checks with a machine-readable action can be remediated automatically:
#   * explicit "remediation": { "action": { "type": "registry" | "auditpol" | "service", ... } }
#   * or derived from simple tests (registry eq/in, auditpol, service StartType eq).
# Everything else only carries remediation text.

function Get-WCRemediationAction {
    param([Parameter(Mandatory)]$Check)
    $rem = $Check.remediation
    if ($rem -and $rem.Contains('action')) {
        if ($null -eq $rem.action -or $rem.action -eq $false) { return $null }
        return $rem.action
    }
    $t = $Check.test
    if (-not $t -or $Check.script) { return $null }
    # Actions are only derived for Windows checks (registry, audit policy, Windows services).
    if ($Check.os -and 'Windows' -notin @($Check.os)) { return $null }
    switch ([string]$t.type) {
        'registry' {
            $op = if ($t.operator) { ([string]$t.operator).ToLowerInvariant() } else { 'eq' }
            $value = $null
            if ($op -eq 'eq') { $value = $t.expected }
            elseif ($op -eq 'in') { $value = @($t.expected)[0] }
            else { return $null }
            if ($value -is [string] -and $value -like '$param:*') { return $null }
            $type = if ($value -is [string]) { 'String' } else { 'DWord' }
            return [ordered]@{ type = 'registry'; path = $t.path; name = $t.name; value = $value; valueType = $type }
        }
        'auditpol' {
            $exp = ([string]$t.expected).ToLowerInvariant()
            return [ordered]@{ type = 'auditpol'; guid = $t.guid; subcategory = $t.subcategory; success = ($exp -in 'success', 'successandfailure'); failure = ($exp -in 'failure', 'successandfailure') }
        }
        'service' {
            $op = if ($t.operator) { ([string]$t.operator).ToLowerInvariant() } else { 'eq' }
            if ((-not $t.property -or $t.property -eq 'StartType') -and $op -eq 'eq' -and $t.expected -eq 'Disabled') {
                return [ordered]@{ type = 'service'; name = $t.name; startType = 'Disabled' }
            }
        }
    }
    return $null
}

function Format-WCRemediationAction {
    param($Action)
    switch ($Action.type) {
        'registry' { "Set registry $($Action.path)\$($Action.name) = $($Action.value) ($($Action.valueType))" }
        'auditpol' { "auditpol /set /subcategory:`"$($Action.subcategory)`" /success:$(if ($Action.success) {'enable'} else {'disable'}) /failure:$(if ($Action.failure) {'enable'} else {'disable'})" }
        'service' { "Set service '$($Action.name)' StartupType = $($Action.startType)" }
        default { "Unsupported action type '$($Action.type)'" }
    }
}

function Invoke-WCRemediation {
    <#
    .SYNOPSIS
    Plans (default) or applies (-Apply) remediation for failed checks of a scan result.
    .DESCRIPTION
    Without -Apply nothing is changed (dry run). With -Apply each change is written through
    the provider and the previous values are saved to a rollback JSON file.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory)]$ScanResult,
        [switch]$Apply,
        $Provider,
        [string[]]$ContentPath,
        [string]$BackupPath
    )
    if (-not $Provider) { $Provider = New-WCWindowsProvider }
    $checks = @{}
    foreach ($c in Get-WCCheck -ContentPath $ContentPath) { $checks[$c.id] = $c }
    $plan = foreach ($r in $ScanResult.Results | Where-Object { $_.Status -eq 'Fail' -and $_.Kind -eq 'Automated' }) {
        $chk = $checks[$r.Id]
        $action = if ($chk) { Get-WCRemediationAction -Check $chk } else { $null }
        [pscustomobject][ordered]@{
            Id = $r.Id; Title = $r.Title; Severity = $r.Severity
            Automatic = [bool]$action; Action = $action
            Description = if ($action) { Format-WCRemediationAction $action } else { "Manual: $($r.Remediation)" }
            Result = if ($Apply) { 'Pending' } else { 'DryRun' }
        }
    }
    $plan = @($plan)
    if (-not $Apply) { return $plan }

    if (-not $Provider.IsElevated()) { throw 'Remediation requires an elevated (Run as administrator) session.' }
    $rollback = [System.Collections.Generic.List[object]]::new()
    foreach ($item in $plan) {
        if (-not $item.Automatic) { $item.Result = 'Manual'; continue }
        if (-not $PSCmdlet.ShouldProcess($item.Id, $item.Description)) { $item.Result = 'Skipped'; continue }
        try {
            $a = $item.Action
            switch ($a.type) {
                'registry' {
                    $old = $Provider.GetRegistryValue($a.path, $a.name)
                    $rollback.Add([ordered]@{ id = $item.Id; type = 'registry'; path = $a.path; name = $a.name; previous = $old; existed = ($null -ne $old) })
                    $Provider.SetRegistryValue($a.path, $a.name, $a.value, $a.valueType)
                }
                'auditpol' {
                    $rollback.Add([ordered]@{ id = $item.Id; type = 'auditpol'; guid = $a.guid; previous = (@($Provider.GetAuditPolicy()) | Where-Object { ([string]$_.Guid).Trim('{}') -eq ([string]$a.guid).Trim('{}') } | Select-Object -First 1).Setting })
                    $Provider.SetAuditPolicy($a.guid, [bool]$a.success, [bool]$a.failure)
                }
                'service' {
                    $svc = $Provider.GetService($a.name)
                    $rollback.Add([ordered]@{ id = $item.Id; type = 'service'; name = $a.name; previous = $(if ($svc) { $svc.StartType } else { $null }) })
                    if ($svc) { $Provider.SetServiceStartType($a.name, $a.startType) }
                }
                default { throw "Unsupported action type '$($a.type)'" }
            }
            $item.Result = 'Applied'
        }
        catch { $item.Result = "Failed: $($_.Exception.Message)" }
    }
    if ($rollback.Count -and $BackupPath) {
        $rollback | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $BackupPath -Encoding UTF8
    }
    return $plan
}
