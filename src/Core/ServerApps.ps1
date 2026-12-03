# Helpers for the script checks of server application modules (apps/sql-server, apps/ad-cs ...).
# They read only through the provider, so the checks run against machine descriptions in the tests.

function Get-WCSqlInstance {
    <#
    .SYNOPSIS
    Local SQL Server database engine instances (HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL).
    #>
    param($Provider)
    $v = $Provider.GetRegistryValues('HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL')
    if (-not $v) { return }
    foreach ($k in $v.Keys) {
        [pscustomobject]@{ Name = [string]$k; Id = [string]$v[$k]; Key = "HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\$($v[$k])" }
    }
}

function Invoke-WCInstanceCheck {
    <#
    .SYNOPSIS
    Evaluates a condition for every instance and combines the results: Fail when any instance fails, Skipped when
    none could be evaluated (with the reasons), NotApplicable without instances.
    .PARAMETER Evaluate
    Scriptblock (param($Instance, $Provider, $Arguments)) returning @{ Ok = $true|$false|$null; Actual = ...; Note = '...' }.
    Ok = $null means "could not be determined".
    #>
    param($Provider, [object[]]$Instances, [scriptblock]$Evaluate, [string]$Expected, [string]$What = 'instance', [hashtable]$Arguments = @{})
    $Instances = @($Instances | Where-Object { $_ })
    if ($Instances.Count -eq 0) { return New-WCTestResult -Status NotApplicable -Message "No $What found" }
    $good = @(); $bad = @(); $unknown = @(); $actual = @()
    foreach ($i in $Instances) {
        $r = & $Evaluate $i $Provider $Arguments
        $text = "$($i.Name): $(Format-WCValue $r.Actual)"
        if ($null -eq $r.Ok) { $unknown += "$($i.Name): $($r.Note)"; continue }
        $actual += $text
        if ($r.Ok) { $good += $i.Name } else { $bad += $(if ($r.Note) { "$text ($($r.Note))" } else { $text }) }
    }
    if ($bad.Count) {
        return New-WCTestResult -Status Fail -Actual $actual -Expected $Expected -Message "Not compliant: $($bad -join '; ')$(if ($unknown.Count) { " | not evaluated: $($unknown -join '; ')" })"
    }
    if ($good.Count -eq 0) {
        return New-WCTestResult -Status Skipped -Expected $Expected -Message "Could not be evaluated: $($unknown -join '; ')"
    }
    New-WCTestResult -Status Pass -Actual $actual -Expected $Expected -Message "Compliant: $($good -join ', ')$(if ($unknown.Count) { " | not evaluated: $($unknown -join '; ')" })"
}

function Get-WCSqlRegistryResult {
    <# A registry value of every SQL Server instance (path relative to the instance key) compared with an operator. #>
    param($Provider, [string]$SubKey, [string]$Name, [string]$Operator, $Expected, $Default)
    $eval = {
        param($Instance, $Prov, $A)
        $v = $Prov.GetRegistryValue("$($Instance.Key)\$($A.SubKey)", $A.Name)
        $note = $null
        if ($null -eq $v) { $v = $A.Default; $note = 'not set, default' }
        if ($null -eq $v) { return @{ Ok = $false; Actual = $null; Note = 'not set' } }
        @{ Ok = (Test-WCOperator -Actual $v -Operator $A.Operator -Expected $A.Expected); Actual = $v; Note = $note }
    }
    $a = @{ SubKey = $SubKey; Name = $Name; Operator = $Operator; Expected = $Expected; Default = $Default }
    Invoke-WCInstanceCheck -Provider $Provider -Instances @(Get-WCSqlInstance $Provider) -Evaluate $eval -Arguments $a `
        -Expected "$Name $(Format-WCExpected -Operator $Operator -Expected $Expected)" -What 'SQL Server instances'
}

function Get-WCSqlQueryResult {
    <#
    .SYNOPSIS
    A fact read with T-SQL from every SQL Server instance (GetSqlServerInfo). $Select gets the info record and
    (and -Arguments) and returns @{ Ok; Actual; Note }; instances that cannot be queried are "not evaluated".
    #>
    param($Provider, [scriptblock]$Select, [string]$Expected, [hashtable]$Arguments = @{})
    $eval = {
        param($Instance, $Prov, $A)
        $info = $Prov.GetSqlServerInfo($Instance.Name)
        if (-not $info.Connected) { return @{ Ok = $null; Note = "cannot query with Windows authentication ($($info.Error))" } }
        & $A.Select $info $A
    }
    Invoke-WCInstanceCheck -Provider $Provider -Instances @(Get-WCSqlInstance $Provider) -Evaluate $eval -Arguments (@{ Select = $Select } + $Arguments) `
        -Expected $Expected -What 'SQL Server instances'
}

function Get-WCSqlConfigurationResult {
    <# A server configuration option (sys.configurations value_in_use) on every instance. #>
    param($Provider, [string]$Option, [int]$Expected)
    $select = {
        param($Info, $A)
        $v = Get-WCValue $Info.Configurations $A.Option
        if ($null -eq $v) { return @{ Ok = $null; Note = "option '$($A.Option)' not found" } }
        @{ Ok = ([int]$v -eq $A.Want); Actual = [int]$v }
    }
    Get-WCSqlQueryResult -Provider $Provider -Select $select -Arguments @{ Option = $Option; Want = $Expected } -Expected "'$Option' = $Expected"
}

function Get-WCCertificateAuthority {
    <# The active certification authority on this server: Name and registry Key, $null when none is configured. #>
    param($Provider)
    $base = 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration'
    $name = [string]$Provider.GetRegistryValue($base, 'Active')
    if (-not $name) { return $null }
    [pscustomobject]@{ Name = $name; Key = "$base\$name" }
}

function Get-WCCertificateAuthorityResult {
    <# A registry value of the active CA (path relative to the CA key) checked with a scriptblock (param($Value) -> $true/$false). #>
    param($Provider, [string]$SubKey, [string]$Name, [scriptblock]$Test, [string]$Expected, $Default)
    $ca = Get-WCCertificateAuthority $Provider
    if (-not $ca) { return New-WCTestResult -Status NotApplicable -Message 'No certification authority is configured on this server' }
    $key = if ($SubKey) { "$($ca.Key)\$SubKey" } else { $ca.Key }
    $v = $Provider.GetRegistryValue($key, $Name)
    $shown = $v
    if ($null -eq $v) { $v = $Default; $shown = "(not set, default $Default)" }
    if ($null -eq $v) { return New-WCTestResult -Status Fail -Actual $null -Expected $Expected -Message "$Name is not set on CA '$($ca.Name)'" }
    $ok = [bool](& $Test $v)
    $display = if ($v -is [int] -or $v -is [long]) { '{0} (0x{0:X})' -f $v } else { [string]$shown }
    New-WCTestResult -Status $(if ($ok) { 'Pass' } else { 'Fail' }) -Actual $display -Expected $Expected -Message "CA '$($ca.Name)': $Name = $display"
}
