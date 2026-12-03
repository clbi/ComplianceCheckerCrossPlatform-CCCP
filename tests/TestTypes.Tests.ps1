BeforeAll {
    Import-Module (Join-Path (Split-Path -Parent $PSScriptRoot) 'WinCompliance.psd1') -Force
    function Invoke-T([hashtable]$Test, [hashtable]$Data, $Context) {
        $p = New-WCMockProvider -Data $Data
        if (-not $Context) { $Context = [pscustomobject]@{ OS = $p.GetOSInfo(); Parameters = [ordered]@{}; Now = [datetime]'2026-12-01' } }
        Invoke-WCTest -Test $Test -Provider $p -Context $Context
    }
}

Describe 'registry test type' {
    It 'passes when the value matches' {
        (Invoke-T @{ type = 'registry'; path = 'HKLM:\SOFTWARE\A'; name = 'V'; expected = 1 } @{ registry = @{ 'HKEY_LOCAL_MACHINE\SOFTWARE\A' = @{ V = 1 } } }).Status | Should -Be 'Pass'
    }
    It 'fails when the value differs' {
        (Invoke-T @{ type = 'registry'; path = 'HKLM:\SOFTWARE\A'; name = 'V'; expected = 1 } @{ registry = @{ 'HKLM:\SOFTWARE\A' = @{ V = 0 } } }).Status | Should -Be 'Fail'
    }
    It 'honours onMissing' {
        (Invoke-T @{ type = 'registry'; path = 'HKLM:\SOFTWARE\A'; name = 'V'; expected = 0; onMissing = 'pass' } @{}).Status | Should -Be 'Pass'
    }
    It 'is case-insensitive for paths and names' {
        (Invoke-T @{ type = 'registry'; path = 'hklm:\software\a'; name = 'v'; expected = 1 } @{ registry = @{ 'HKLM:\SOFTWARE\A' = @{ V = 1 } } }).Status | Should -Be 'Pass'
    }
}

Describe 'registryKey test type' {
    It 'detects existing and missing keys' {
        $data = @{ registry = @{ 'HKLM:\SOFTWARE\A\B' = @{ X = 1 } } }
        (Invoke-T @{ type = 'registryKey'; path = 'HKLM:\SOFTWARE\A' } $data).Status | Should -Be 'Pass'
        (Invoke-T @{ type = 'registryKey'; path = 'HKLM:\SOFTWARE\C'; exists = $false } $data).Status | Should -Be 'Pass'
        (Invoke-T @{ type = 'registryKey'; path = 'HKLM:\SOFTWARE\C' } $data).Status | Should -Be 'Fail'
    }
}

Describe 'secpol and privilege test types' {
    BeforeAll {
        $script:data = @{ securityPolicy = @{ 'System Access' = @{ MinimumPasswordLength = '14' }; 'Privilege Rights' = @{ SeDebugPrivilege = '*S-1-5-32-544'; SeBackupPrivilege = '*S-1-5-32-544,*S-1-5-32-545' } } }
    }
    It 'compares System Access values numerically' {
        (Invoke-T @{ type = 'secpol'; key = 'MinimumPasswordLength'; operator = 'ge'; expected = 14 } $data).Status | Should -Be 'Pass'
        (Invoke-T @{ type = 'secpol'; key = 'MinimumPasswordLength'; operator = 'ge'; expected = 15 } $data).Status | Should -Be 'Fail'
    }
    It 'checks user rights against allowed SIDs' {
        (Invoke-T @{ type = 'privilege'; right = 'SeDebugPrivilege'; operator = 'subsetOf'; expected = @('S-1-5-32-544') } $data).Status | Should -Be 'Pass'
        (Invoke-T @{ type = 'privilege'; right = 'SeBackupPrivilege'; operator = 'subsetOf'; expected = @('S-1-5-32-544', 'S-1-5-32-551') } $data).Status | Should -Be 'Fail'
    }
    It 'treats an unassigned right as empty' {
        (Invoke-T @{ type = 'privilege'; right = 'SeTcbPrivilege'; operator = 'empty'; expected = @() } $data).Status | Should -Be 'Pass'
    }
}

Describe 'auditpol test type' {
    It 'requires all flags' {
        $g = '{0CCE923F-69AE-11D9-BED3-505054503030}'
        (Invoke-T @{ type = 'auditpol'; guid = $g; subcategory = 'Credential Validation'; expected = 'SuccessAndFailure' } @{ auditPolicy = @{ $g = 3 } }).Status | Should -Be 'Pass'
        (Invoke-T @{ type = 'auditpol'; guid = $g; subcategory = 'Credential Validation'; expected = 'SuccessAndFailure' } @{ auditPolicy = @{ $g = 1 } }).Status | Should -Be 'Fail'
        (Invoke-T @{ type = 'auditpol'; guid = $g.Trim('{}'); subcategory = 'Credential Validation'; expected = 'Failure' } @{ auditPolicy = @{ $g = 2 } }).Status | Should -Be 'Pass'
    }
    It 'errors when the subcategory is unknown' {
        (Invoke-T @{ type = 'auditpol'; guid = '{00000000-0000-0000-0000-000000000000}'; subcategory = 'Nope'; expected = 'Success' } @{ auditPolicy = @{} }).Status | Should -Be 'Error'
    }
}

Describe 'service, feature, firewall, eventlog, software types' {
    It 'service: missing service uses onMissing' {
        (Invoke-T @{ type = 'service'; name = 'X'; expected = 'Disabled'; onMissing = 'pass' } @{}).Status | Should -Be 'Pass'
        (Invoke-T @{ type = 'service'; name = 'X'; property = 'Status'; expected = 'Running' } @{}).Status | Should -Be 'Fail'
        (Invoke-T @{ type = 'service'; name = 'X'; property = 'Status'; expected = 'Running' } @{ services = @{ X = @{ Status = 'Running'; StartType = 'Automatic' } } }).Status | Should -Be 'Pass'
    }
    It 'feature: compares state' {
        (Invoke-T @{ type = 'feature'; name = 'SMB1Protocol'; operator = 'in'; expected = @('Disabled', 'Absent') } @{ features = @{ SMB1Protocol = 'Enabled' } }).Status | Should -Be 'Fail'
    }
    It 'firewall: reads profile properties' {
        (Invoke-T @{ type = 'firewall'; profile = 'Public'; property = 'Enabled'; expected = $true } @{ firewall = @{ Public = @{ Enabled = 'True' } } }).Status | Should -Be 'Pass'
        (Invoke-T @{ type = 'firewall'; profile = 'Public'; property = 'Enabled'; expected = $true } @{}).Status | Should -Be 'Error'
    }
    It 'eventlog: compares size' {
        (Invoke-T @{ type = 'eventlog'; log = 'Security'; property = 'MaximumSizeInBytes'; operator = 'ge'; expected = 1000 } @{ eventLogs = @{ Security = @{ MaximumSizeInBytes = 999 } } }).Status | Should -Be 'Fail'
    }
    It 'software: matches name and version' {
        $d = @{ software = @(@{ Name = 'Google Chrome'; Version = '142.0.1' }) }
        (Invoke-T @{ type = 'software'; namePattern = '^Google Chrome$' } $d).Status | Should -Be 'Pass'
        (Invoke-T @{ type = 'software'; namePattern = '^Google Chrome$'; versionOperator = 'versionLt'; version = '100' } $d).Status | Should -Be 'Fail'
    }
}

Describe 'defender test type' {
    It 'is not applicable when Defender is unavailable or passive' {
        (Invoke-T @{ type = 'defender'; property = 'RealTimeProtectionEnabled'; expected = $true } @{}).Status | Should -Be 'NotApplicable'
        (Invoke-T @{ type = 'defender'; property = 'RealTimeProtectionEnabled'; expected = $true } @{ defenderStatus = @{ AMRunningMode = 'Passive Mode'; RealTimeProtectionEnabled = $false } }).Status | Should -Be 'NotApplicable'
    }
    It 'reads status and preferences' {
        $d = @{ defenderStatus = @{ AMRunningMode = 'Normal'; RealTimeProtectionEnabled = $true }; defenderPreference = @{ PUAProtection = 1 } }
        (Invoke-T @{ type = 'defender'; property = 'RealTimeProtectionEnabled'; expected = $true } $d).Status | Should -Be 'Pass'
        (Invoke-T @{ type = 'defender'; source = 'preference'; property = 'PUAProtection'; expected = 1 } $d).Status | Should -Be 'Pass'
    }
}

Describe 'cim test type' {
    It 'checks array properties with contains' {
        $d = @{ cim = @{ 'root\Microsoft\Windows\DeviceGuard:Win32_DeviceGuard' = @(@{ SecurityServicesRunning = @(1, 2) }) } }
        (Invoke-T @{ type = 'cim'; namespace = 'root\Microsoft\Windows\DeviceGuard'; class = 'Win32_DeviceGuard'; property = 'SecurityServicesRunning'; operator = 'contains'; expected = 1 } $d).Status | Should -Be 'Pass'
        (Invoke-T @{ type = 'cim'; namespace = 'root\Microsoft\Windows\DeviceGuard'; class = 'Win32_DeviceGuard'; property = 'SecurityServicesRunning'; operator = 'contains'; expected = 3 } $d).Status | Should -Be 'Fail'
    }
    It 'supports select=all' {
        $d = @{ cim = @{ 'root\cimv2:Win32_X' = @(@{ P = 2 }, @{ P = 1 }) } }
        (Invoke-T @{ type = 'cim'; class = 'Win32_X'; property = 'P'; expected = 2; select = 'all' } $d).Status | Should -Be 'Fail'
        (Invoke-T @{ type = 'cim'; class = 'Win32_X'; property = 'P'; expected = 2; select = 'any' } $d).Status | Should -Be 'Pass'
    }
}

Describe 'composite test types' {
    BeforeAll { $script:d = @{ registry = @{ 'HKLM:\A' = @{ X = 1; Y = 0 } } } }
    It 'all passes only when every sub-test passes' {
        (Invoke-T @{ type = 'all'; tests = @(@{ type = 'registry'; path = 'HKLM:\A'; name = 'X'; expected = 1 }, @{ type = 'registry'; path = 'HKLM:\A'; name = 'Y'; expected = 1 }) } $d).Status | Should -Be 'Fail'
    }
    It 'any passes when one sub-test passes' {
        (Invoke-T @{ type = 'any'; tests = @(@{ type = 'registry'; path = 'HKLM:\A'; name = 'X'; expected = 1 }, @{ type = 'registry'; path = 'HKLM:\A'; name = 'Y'; expected = 1 }) } $d).Status | Should -Be 'Pass'
    }
    It 'not inverts' {
        (Invoke-T @{ type = 'not'; test = @{ type = 'registry'; path = 'HKLM:\A'; name = 'Y'; expected = 1 } } $d).Status | Should -Be 'Pass'
    }
    It 'unknown test types throw' {
        { Invoke-T @{ type = 'nope' } @{} } | Should -Throw '*Unknown test type*'
    }
}
