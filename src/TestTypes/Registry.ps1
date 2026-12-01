# Test types: registry, registryKey
#
# Every test type is a function named Invoke-WCTestType_<type> that takes
# -Test (the JSON test definition), -Provider and -Context and returns New-WCTestResult.
# Drop a new file in src/TestTypes to add a new type.

function Invoke-WCTestType_registry {
    <#
    { "type": "registry", "path": "HKLM:\\...", "name": "ValueName",
      "operator": "eq", "expected": 1, "onMissing": "fail" }
    #>
    param([System.Collections.IDictionary]$Test, $Provider, $Context)
    $value = $Provider.GetRegistryValue([string]$Test.path, [string]$Test.name)
    Resolve-WCComparison -Actual $value -Test $Test -Context $Context -Subject "$($Test.path)\$($Test.name)"
}

function Invoke-WCTestType_registryKey {
    <#
    { "type": "registryKey", "path": "HKLM:\\...", "exists": true }
    #>
    param([System.Collections.IDictionary]$Test, $Provider, $Context)
    $want = if ($Test.Contains('exists')) { [bool]$Test.exists } else { $true }
    $has = [bool]$Provider.TestRegistryKey([string]$Test.path)
    $status = if ($has -eq $want) { 'Pass' } else { 'Fail' }
    $word = if ($has) { 'exists' } else { 'does not exist' }
    New-WCTestResult -Status $status -Actual $has -Expected $(if ($want) { '(present)' } else { '(absent)' }) -Message "Key $($Test.path) $word"
}
