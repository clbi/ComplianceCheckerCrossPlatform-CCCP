# Test types: secpol, privilege, auditpol (all need an elevated session on Windows).

function Invoke-WCTestType_secpol {
    <#
    Local security policy value (secedit export).
    { "type": "secpol", "section": "System Access", "key": "MinimumPasswordLength", "operator": "ge", "expected": 14 }
    #>
    param([System.Collections.IDictionary]$Test, $Provider, $Context)
    $policy = $Provider.GetSecurityPolicy()
    $sectionName = if ($Test.section) { [string]$Test.section } else { 'System Access' }
    $section = Get-WCValue $policy $sectionName
    $value = Get-WCValue $section ([string]$Test.key)
    Resolve-WCComparison -Actual $value -Test $Test -Context $Context -Subject "$sectionName/$($Test.key)"
}

function Invoke-WCTestType_privilege {
    <#
    User right assignment. Values are SIDs (with or without '*').
    { "type": "privilege", "right": "SeDebugPrivilege", "operator": "subsetOf", "expected": ["S-1-5-32-544"] }
    An unassigned right is treated as an empty list.
    #>
    param([System.Collections.IDictionary]$Test, $Provider, $Context)
    $policy = $Provider.GetSecurityPolicy()
    $rights = Get-WCValue $policy 'Privilege Rights'
    $raw = Get-WCValue $rights ([string]$Test.right)
    $assigned = @()
    if ($raw) { $assigned = @(([string]$raw).Split(',') | ForEach-Object { $_.Trim().TrimStart('*') } | Where-Object { $_ }) }
    $operator = if ($Test.operator) { [string]$Test.operator } else { 'subsetOf' }
    $resolved = Resolve-WCParameter $Test.expected $Context
    $expected = @(@($resolved) | Where-Object { $null -ne $_ } | ForEach-Object { ([string]$_).TrimStart('*') })
    $ok = Test-WCOperator -Actual $assigned -Operator $operator -Expected $expected
    $names = @($assigned | ForEach-Object { Get-WCWellKnownSidName $_ })
    $expNames = @($expected | ForEach-Object { Get-WCWellKnownSidName $_ })
    New-WCTestResult -Status $(if ($ok) { 'Pass' } else { 'Fail' }) -Actual $names `
        -Expected (Format-WCExpected -Operator $operator -Expected $expNames) `
        -Message "$($Test.right) assigned to: $(Format-WCValue $names)"
}

$script:WCAuditSettingNames = @{ 0 = 'No Auditing'; 1 = 'Success'; 2 = 'Failure'; 3 = 'Success and Failure' }

function Invoke-WCTestType_auditpol {
    <#
    Advanced audit policy subcategory.
    { "type": "auditpol", "guid": "{0CCE923F-69AE-11D9-BED3-505054503030}", "subcategory": "Credential Validation",
      "expected": "SuccessAndFailure" }      # Success | Failure | SuccessAndFailure
    Passes when the configured setting includes every required flag.
    #>
    param([System.Collections.IDictionary]$Test, $Provider, $Context)
    $rows = @($Provider.GetAuditPolicy())
    $guid = ([string]$Test.guid).Trim('{', '}').ToUpperInvariant()
    $row = $rows | Where-Object { $_.Guid -and ([string]$_.Guid).Trim('{', '}').ToUpperInvariant() -eq $guid } | Select-Object -First 1
    if (-not $row -and $Test.subcategory) {
        $row = $rows | Where-Object { $_.Subcategory -eq $Test.subcategory } | Select-Object -First 1
    }
    $required = switch -Regex ([string]$Test.expected) {
        '^(?i)successandfailure$' { 3 }
        '^(?i)success$' { 1 }
        '^(?i)failure$' { 2 }
        default { throw "auditpol expected must be Success, Failure or SuccessAndFailure (got '$($Test.expected)')." }
    }
    $expText = "includes $($script:WCAuditSettingNames[$required])"
    if (-not $row) {
        return New-WCTestResult -Status Error -Expected $expText -Message "Audit subcategory '$($Test.subcategory)' not found"
    }
    $setting = [int]$row.Setting
    $ok = (($setting -band $required) -eq $required)
    New-WCTestResult -Status $(if ($ok) { 'Pass' } else { 'Fail' }) -Actual $script:WCAuditSettingNames[$setting] -Expected $expText `
        -Message "Audit '$($Test.subcategory)' = $($script:WCAuditSettingNames[$setting])"
}
