# Test types: service, feature, firewall, defender, cim, eventlog, software, file, os

function Invoke-WCTestType_service {
    <#
    { "type": "service", "name": "RemoteRegistry", "property": "StartType", "operator": "eq",
      "expected": "Disabled", "onMissing": "pass" }
    #>
    param([System.Collections.IDictionary]$Test, $Provider, $Context)
    $svc = $Provider.GetService([string]$Test.name)
    $property = if ($Test.property) { [string]$Test.property } else { 'StartType' }
    if (-not $svc) {
        $t = [ordered]@{} + $Test
        if (-not $t.missingMessage) { $t.missingMessage = "Service '$($Test.name)' is not installed" }
        return Resolve-WCComparison -Actual $null -Test $t -Context $Context -Subject "Service $($Test.name)"
    }
    Resolve-WCComparison -Actual (Get-WCValue $svc $property) -Test $Test -Context $Context -Subject "Service $($Test.name) $property"
}

function Invoke-WCTestType_feature {
    <#
    Windows optional feature state: Enabled | Disabled | Absent.
    { "type": "feature", "name": "SMB1Protocol", "operator": "in", "expected": ["Disabled","Absent"], "onMissing": "pass" }
    #>
    param([System.Collections.IDictionary]$Test, $Provider, $Context)
    $f = $Provider.GetOptionalFeature([string]$Test.name)
    $state = if ($f) { Get-WCValue $f 'State' } else { $null }
    $t = [ordered]@{} + $Test
    if (-not $t.missingMessage) { $t.missingMessage = "Feature '$($Test.name)' is not present" }
    Resolve-WCComparison -Actual $state -Test $t -Context $Context -Subject "Feature $($Test.name)"
}

function Invoke-WCTestType_firewall {
    <#
    { "type": "firewall", "profile": "Public", "property": "DefaultInboundAction", "expected": "Block" }
    #>
    param([System.Collections.IDictionary]$Test, $Provider, $Context)
    $fw = $Provider.GetFirewallProfile([string]$Test.profile)
    if (-not $fw) { return New-WCTestResult -Status Error -Message "Firewall profile '$($Test.profile)' could not be read" }
    Resolve-WCComparison -Actual (Get-WCValue $fw ([string]$Test.property)) -Test $Test -Context $Context -Subject "Firewall $($Test.profile) $($Test.property)"
}

function Invoke-WCTestType_defender {
    <#
    Microsoft Defender Antivirus status (Get-MpComputerStatus) or preference (Get-MpPreference).
    { "type": "defender", "source": "status", "property": "RealTimeProtectionEnabled", "expected": true }
    Not applicable when Defender is unavailable or running in passive mode (another AV is primary).
    #>
    param([System.Collections.IDictionary]$Test, $Provider, $Context)
    $status = $Provider.GetDefenderStatus()
    if (-not $status) {
        return New-WCTestResult -Status NotApplicable -Message 'Microsoft Defender Antivirus is not available; verify the alternative anti-malware product manually'
    }
    $mode = [string](Get-WCValue $status 'AMRunningMode')
    if ($mode -match 'Passive|EDR' -and -not $Test.evaluateInPassiveMode) {
        return New-WCTestResult -Status NotApplicable -Message "Defender runs in '$mode' mode (another anti-malware product is primary)"
    }
    $source = if ($Test.source -eq 'preference') { $Provider.GetDefenderPreference() } else { $status }
    if (-not $source) { return New-WCTestResult -Status Error -Message 'Defender preferences could not be read' }
    Resolve-WCComparison -Actual (Get-WCValue $source ([string]$Test.property)) -Test $Test -Context $Context -Subject "Defender $($Test.property)"
}

function Invoke-WCTestType_cim {
    <#
    { "type": "cim", "namespace": "root\\Microsoft\\Windows\\DeviceGuard", "class": "Win32_DeviceGuard",
      "property": "SecurityServicesRunning", "operator": "contains", "expected": 1, "select": "first" }
    select: first (default) | all | any
    #>
    param([System.Collections.IDictionary]$Test, $Provider, $Context)
    $ns = if ($Test.namespace) { [string]$Test.namespace } else { 'root\cimv2' }
    $objs = @($Provider.GetCimInstance($ns, [string]$Test.class, [string]$Test.filter))
    $objs = @($objs | Where-Object { $null -ne $_ })
    $subject = "$($Test.class).$($Test.property)"
    if ($objs.Count -eq 0) { return Resolve-WCComparison -Actual $null -Test $Test -Context $Context -Subject $subject }
    $select = if ($Test.select) { ([string]$Test.select).ToLowerInvariant() } else { 'first' }
    if ($select -eq 'first') {
        return Resolve-WCComparison -Actual (Get-WCValue $objs[0] ([string]$Test.property)) -Test $Test -Context $Context -Subject $subject
    }
    $results = @($objs | ForEach-Object { Resolve-WCComparison -Actual (Get-WCValue $_ ([string]$Test.property)) -Test $Test -Context $Context -Subject $subject })
    $passed = @($results | Where-Object Status -EQ 'Pass').Count
    $ok = if ($select -eq 'all') { $passed -eq $results.Count } else { $passed -gt 0 }
    New-WCTestResult -Status $(if ($ok) { 'Pass' } else { 'Fail' }) -Actual @($results.Actual) -Expected $results[0].Expected `
        -Message "$passed of $($results.Count) instance(s) compliant ($select)"
}

function Invoke-WCTestType_eventlog {
    <#
    { "type": "eventlog", "log": "Security", "property": "MaximumSizeInBytes", "operator": "ge", "expected": 201326592 }
    #>
    param([System.Collections.IDictionary]$Test, $Provider, $Context)
    $log = $Provider.GetEventLog([string]$Test.log)
    $value = if ($log) { Get-WCValue $log ([string]$Test.property) } else { $null }
    Resolve-WCComparison -Actual $value -Test $Test -Context $Context -Subject "Event log '$($Test.log)' $($Test.property)"
}

function Invoke-WCTestType_software {
    <#
    Installed software (Programs and Features). Passes when at least one entry matches.
    { "type": "software", "namePattern": "^Google Chrome$", "publisherPattern": "Google",
      "versionOperator": "versionGe", "version": "120.0" }
    #>
    param([System.Collections.IDictionary]$Test, $Provider, $Context)
    $all = @($Provider.GetInstalledSoftware())
    $hits = @($all | Where-Object {
            ([string](Get-WCValue $_ 'Name')) -match [string]$Test.namePattern -and
            (-not $Test.publisherPattern -or ([string](Get-WCValue $_ 'Publisher')) -match [string]$Test.publisherPattern)
        })
    if ($Test.versionOperator) {
        $hits = @($hits | Where-Object { Test-WCOperator -Actual (Get-WCValue $_ 'Version') -Operator ([string]$Test.versionOperator) -Expected $Test.version })
    }
    $desc = @($hits | ForEach-Object { "$(Get-WCValue $_ 'Name') $(Get-WCValue $_ 'Version')".Trim() })
    $status = if ($hits.Count -gt 0) { 'Pass' } else { 'Fail' }
    New-WCTestResult -Status $status -Actual $desc -Expected "software matching /$($Test.namePattern)/" `
        -Message $(if ($hits.Count) { "Found: $($desc -join ', ')" } else { "No software matching /$($Test.namePattern)/" }) -Evidence $hits
}

function Invoke-WCTestType_file {
    <#
    { "type": "file", "path": "%ProgramFiles%\\Google\\Chrome\\Application\\chrome.exe", "exists": true }
    { "type": "file", "path": "...", "property": "Version", "operator": "versionGe", "expected": "120.0" }
    #>
    param([System.Collections.IDictionary]$Test, $Provider, $Context)
    $info = $Provider.GetFileInfo([string]$Test.path)
    if (-not $Test.property) {
        $want = if ($Test.Contains('exists')) { [bool]$Test.exists } else { $true }
        $has = $null -ne $info
        return New-WCTestResult -Status $(if ($has -eq $want) { 'Pass' } else { 'Fail' }) -Actual $has -Expected $want `
            -Message "File $($Test.path) $(if ($has) { 'exists' } else { 'does not exist' })"
    }
    $value = if ($info) { Get-WCValue $info ([string]$Test.property) } else { $null }
    Resolve-WCComparison -Actual $value -Test $Test -Context $Context -Subject "File $($Test.path) $($Test.property)"
}

function Invoke-WCTestType_os {
    <#
    Compares a property of the OS information (Build, ProductType, EditionId, IsServer, ...).
    { "type": "os", "property": "IsServer", "expected": true }
    #>
    param([System.Collections.IDictionary]$Test, $Provider, $Context)
    Resolve-WCComparison -Actual (Get-WCValue $Context.OS ([string]$Test.property)) -Test $Test -Context $Context -Subject "OS $($Test.property)"
}
