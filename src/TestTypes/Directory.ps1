# Test type: ldap (Active Directory queries, read-only)

function Invoke-WCTestType_ldap {
    <#
    Searches Active Directory (from a domain controller or member server) and compares the number of matching
    objects or an attribute of the first match.
    { "type": "ldap", "base": "domain", "filter": "(&(objectCategory=person)(userAccountControl:1.2.840.113556.1.4.803:=4194304))",
      "property": "Count", "operator": "eq", "expected": 0 }
    { "type": "ldap", "base": "domain", "scope": "base", "filter": "(objectClass=*)", "property": "ms-DS-MachineAccountQuota", "expected": 0 }
    base: "domain" (default), "configuration", "schema" or a distinguished name relative to the domain
    ("CN=Users"); scope: subtree (default), onelevel, base. "list": an attribute whose values are listed in the
    result (e.g. sAMAccountName). The directory not being reachable gives Error; an attribute that is not set
    is "not configured" (onMissing).
    #>
    param([System.Collections.IDictionary]$Test, $Provider, $Context)
    $base = if ($Test.base) { [string]$Test.base } else { 'domain' }
    $scope = if ($Test.scope) { [string]$Test.scope } else { 'subtree' }
    $prop = if ($Test.property) { [string]$Test.property } else { 'Count' }
    $listProp = if ($Test.list) { [string]$Test.list } else { 'name' }
    $props = @($prop, $listProp | Where-Object { $_ -ne 'Count' } | Select-Object -Unique)
    $objs = @($Provider.SearchDirectory($base, [string]$Test.filter, $scope, [string[]]$props) | Where-Object { $null -ne $_ })
    if ($prop -eq 'Count') {
        $names = @($objs | ForEach-Object { [string](@(Get-WCValue $_ $listProp) | Select-Object -First 1) } | Where-Object { $_ } | Sort-Object)
        $r = Resolve-WCComparison -Actual $objs.Count -Test $Test -Context $Context -Subject 'Matching objects'
        if ($names.Count) {
            $shown = @($names | Select-Object -First 20)
            $r.Actual = $shown
            $r.Message = "$($objs.Count) matching object(s): $($shown -join ', ')$(if ($names.Count -gt 20) { ', ...' })"
        }
        return $r
    }
    $value = if ($objs.Count) { Get-WCValue $objs[0] $prop } else { $null }
    if ($value -is [array] -and $value.Count -eq 1) { $value = $value[0] }
    Resolve-WCComparison -Actual $value -Test $Test -Context $Context -Subject "$base $prop"
}
