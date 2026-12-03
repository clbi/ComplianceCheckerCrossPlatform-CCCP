# Test types for a Microsoft 365 / Entra ID / Azure tenant: graph (Microsoft Graph and Azure Resource Manager)
# and exo (Exchange Online cmdlets). Both read through the tenant provider and never change anything.

function Invoke-WCTenantValueTest {
    <#
    Shared logic of the tenant test types. $Data is one object or (with -IsCollection) a list of items.
      where     { "property/path": value | [values] }   keeps only matching items
      select    all (default for lists) | any | first | count
      property  property path ("a/b", lists are flattened; "Count" = number of values)
    #>
    param($Data, [switch]$IsCollection, [System.Collections.IDictionary]$Test, $Context, [string]$Subject)
    $property = [string]$Test.property
    if (-not $IsCollection) {
        return Resolve-WCComparison -Actual (Get-WCTenantProperty $Data $property) -Test $Test -Context $Context -Subject "$Subject $property".Trim()
    }
    $items = Select-WCTenantItem -Items @($Data) -Where $Test.where -Context $Context
    $select = if ($Test.select) { ([string]$Test.select).ToLowerInvariant() } elseif ($property -eq 'Count' -or -not $property) { 'count' } else { 'all' }
    switch ($select) {
        'count' {
            return Resolve-WCComparison -Actual $items.Count -Test $Test -Context $Context -Subject "Number of $Subject items"
        }
        'first' {
            $first = if ($items.Count) { $items[0] } else { $null }
            return Resolve-WCComparison -Actual (Get-WCTenantProperty $first $property) -Test $Test -Context $Context -Subject "$Subject $property"
        }
        default {
            if (-not $items.Count) { return Resolve-WCComparison -Actual $null -Test $Test -Context $Context -Subject "$Subject (no matching items)" }
            $operator = if ($Test.operator) { [string]$Test.operator } else { 'eq' }
            $expected = Resolve-WCParameter $Test.expected $Context
            $good = [System.Collections.Generic.List[string]]::new(); $bad = [System.Collections.Generic.List[string]]::new()
            $badValues = [System.Collections.Generic.List[object]]::new()
            foreach ($it in $items) {
                $r = Resolve-WCComparison -Actual (Get-WCTenantProperty $it $property) -Test $Test -Context $Context -Subject $property
                $name = Get-WCTenantItemName $it
                if ($r.Status -eq 'Pass') { $good.Add($name) } else { $bad.Add("$name ($(Format-WCValue $r.Actual))"); $badValues.Add($r.Actual) }
            }
            $expectedText = Format-WCExpected -Operator $operator -Expected $expected
            if ($select -eq 'any') {
                if ($good.Count) { return New-WCTestResult -Status Pass -Actual "$($good.Count) of $($items.Count)" -Expected "any: $expectedText" -Message "$property is compliant for $(Format-WCOffenderList $good)" }
                return New-WCTestResult -Status Fail -Actual (Format-WCValue $badValues) -Expected "any: $expectedText" -Message "$property is not compliant for any of: $(Format-WCOffenderList $bad)"
            }
            if (-not $bad.Count) { return New-WCTestResult -Status Pass -Actual "$($items.Count) of $($items.Count)" -Expected $expectedText -Message "$property is compliant for all $($items.Count): $(Format-WCOffenderList $good)" }
            return New-WCTestResult -Status Fail -Actual "$($bad.Count) of $($items.Count) not compliant" -Expected $expectedText -Message "$property is not compliant for $(Format-WCOffenderList $bad)"
        }
    }
}

function Invoke-WCTestType_graph {
    <#
    Microsoft Graph or Azure Resource Manager (read-only GET).
    { "type": "graph", "path": "/policies/authorizationPolicy", "property": "defaultUserRolePermissions/allowedToCreateApps", "expected": false }
    { "type": "graph", "api": "graphBeta" | "arm", "path": "...", "where": { "state": "enabled" }, "select": "count", "operator": "gt", "expected": 0 }
    #>
    param([System.Collections.IDictionary]$Test, $Provider, $Context)
    $api = if ($Test.api) { [string]$Test.api } else { 'graph' }
    $data = $Provider.GetTenantData($api, [string]$Test.path)
    $isList = ($data -is [System.Collections.IEnumerable]) -and ($data -isnot [string]) -and ($data -isnot [System.Collections.IDictionary])
    Invoke-WCTenantValueTest -Data $data -IsCollection:$isList -Test $Test -Context $Context -Subject ([string]$Test.path -replace '\?.*$', '')
}

function Invoke-WCTestType_exo {
    <#
    Exchange Online cmdlet (Get-* only), evaluated on every object it returns unless "select" says otherwise.
    { "type": "exo", "cmdlet": "Get-TransportConfig", "property": "SmtpClientAuthenticationDisabled", "expected": true }
    { "type": "exo", "cmdlet": "Get-MalwareFilterPolicy", "where": { "IsDefault": true }, "property": "EnableFileFilter", "expected": true }
    #>
    param([System.Collections.IDictionary]$Test, $Provider, $Context)
    $params = if ($Test.parameters) { $Test.parameters } else { [ordered]@{} }
    $data = @($Provider.InvokeExoCommand([string]$Test.cmdlet, $params))
    $t = $Test
    if (-not $Test.select -and $Test.property -and $Test.property -ne 'Count' -and $data.Count -le 1 -and -not $Test.where) { $t = [ordered]@{} + $Test; $t.select = 'first' }
    Invoke-WCTenantValueTest -Data $data -IsCollection -Test $t -Context $Context -Subject ([string]$Test.cmdlet)
}
