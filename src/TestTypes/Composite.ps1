# Composite test types: all, any, not

function Invoke-WCTestType_all {
    <#
    { "type": "all", "tests": [ {...}, {...} ] }   Passes when every sub-test passes.
    Not-applicable sub-tests are ignored; the result is NotApplicable only if all are.
    #>
    param([System.Collections.IDictionary]$Test, $Provider, $Context)
    $results = @(foreach ($t in @($Test.tests)) { Invoke-WCTest -Test $t -Provider $Provider -Context $Context })
    $relevant = @($results | Where-Object Status -NE 'NotApplicable')
    $msgs = @($results | ForEach-Object { "[$($_.Status)] $($_.Message)" })
    if ($relevant.Count -eq 0) { return New-WCTestResult -Status NotApplicable -Message ($msgs -join ' | ') }
    $status = if (@($relevant | Where-Object Status -EQ 'Error').Count) { 'Error' }
    elseif (@($relevant | Where-Object Status -EQ 'Fail').Count) { 'Fail' }
    elseif (@($relevant | Where-Object Status -EQ 'Skipped').Count) { 'Skipped' }
    else { 'Pass' }
    New-WCTestResult -Status $status -Actual @($results | ForEach-Object { Format-WCValue $_.Actual }) `
        -Expected @($results | ForEach-Object { Format-WCValue $_.Expected }) -Message ($msgs -join ' | ')
}

function Invoke-WCTestType_any {
    <#
    { "type": "any", "tests": [ {...}, {...} ] }   Passes when at least one sub-test passes.
    #>
    param([System.Collections.IDictionary]$Test, $Provider, $Context)
    $results = @(foreach ($t in @($Test.tests)) { Invoke-WCTest -Test $t -Provider $Provider -Context $Context })
    $msgs = @($results | ForEach-Object { "[$($_.Status)] $($_.Message)" })
    $status = if (@($results | Where-Object Status -EQ 'Pass').Count) { 'Pass' }
    elseif (@($results | Where-Object Status -EQ 'Fail').Count) { 'Fail' }
    elseif (@($results | Where-Object Status -EQ 'Error').Count) { 'Error' }
    else { 'NotApplicable' }
    New-WCTestResult -Status $status -Actual @($results | ForEach-Object { Format-WCValue $_.Actual }) `
        -Expected 'any of the conditions' -Message ($msgs -join ' | ')
}

function Invoke-WCTestType_not {
    <#
    { "type": "not", "test": {...} }   Inverts Pass/Fail.
    #>
    param([System.Collections.IDictionary]$Test, $Provider, $Context)
    $r = Invoke-WCTest -Test $Test.test -Provider $Provider -Context $Context
    $status = switch ($r.Status) { 'Pass' { 'Fail' } 'Fail' { 'Pass' } default { $r.Status } }
    New-WCTestResult -Status $status -Actual $r.Actual -Expected "not ($(Format-WCValue $r.Expected))" -Message $r.Message
}

function Invoke-WCTest {
    <#
    .SYNOPSIS
    Dispatches a test definition to Invoke-WCTestType_<type>.
    #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Test, $Provider, $Context)
    $type = [string]$Test.type
    if (-not $type) { throw 'Test definition has no "type".' }
    $fn = Get-Command -Name "Invoke-WCTestType_$type" -CommandType Function -ErrorAction SilentlyContinue
    if (-not $fn) { throw "Unknown test type '$type'." }
    & $fn -Test $Test -Provider $Provider -Context $Context
}

function Test-WCRequiresElevation {
    <# True when a test (or any nested test) needs an elevated session on Windows. #>
    param([System.Collections.IDictionary]$Test)
    if (-not $Test) { return $false }
    if ($Test.type -in 'secpol', 'privilege', 'auditpol', 'sshd') { return $true }
    foreach ($t in @($Test.tests)) { if ($t -and (Test-WCRequiresElevation $t)) { return $true } }
    if ($Test.test -and (Test-WCRequiresElevation $Test.test)) { return $true }
    return $false
}
