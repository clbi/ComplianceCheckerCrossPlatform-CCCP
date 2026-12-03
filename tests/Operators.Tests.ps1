BeforeAll {
    Import-Module (Join-Path (Split-Path -Parent $PSScriptRoot) 'WinCompliance.psd1') -Force
}

Describe 'Test-WCOperator' {
    It '<Actual> <Operator> <Expected> is <Result>' -ForEach @(
        @{ Actual = 1; Operator = 'eq'; Expected = 1; Result = $true }
        @{ Actual = '1'; Operator = 'eq'; Expected = 1; Result = $true }
        @{ Actual = 'Block'; Operator = 'eq'; Expected = 'block'; Result = $true }
        @{ Actual = 'True'; Operator = 'eq'; Expected = $true; Result = $true }
        @{ Actual = $false; Operator = 'eq'; Expected = $true; Result = $false }
        @{ Actual = 0; Operator = 'ne'; Expected = 1; Result = $true }
        @{ Actual = 14; Operator = 'ge'; Expected = 14; Result = $true }
        @{ Actual = 13; Operator = 'ge'; Expected = 14; Result = $false }
        @{ Actual = '900'; Operator = 'le'; Expected = 900; Result = $true }
        @{ Actual = 3; Operator = 'in'; Expected = @(3, 4); Result = $true }
        @{ Actual = 2; Operator = 'in'; Expected = @(3, 4); Result = $false }
        @{ Actual = 2; Operator = 'notIn'; Expected = @(3, 4); Result = $true }
        @{ Actual = 5; Operator = 'between'; Expected = @(1, 5); Result = $true }
        @{ Actual = 0; Operator = 'between'; Expected = @(1, 5); Result = $false }
        @{ Actual = @(1, 2); Operator = 'contains'; Expected = 2; Result = $true }
        @{ Actual = @(1, 2); Operator = 'contains'; Expected = @(1, 3); Result = $false }
        @{ Actual = @(1, 2); Operator = 'notContains'; Expected = 3; Result = $true }
        @{ Actual = @('S-1-5-32-544'); Operator = 'subsetOf'; Expected = @('S-1-5-32-544', 'S-1-5-32-551'); Result = $true }
        @{ Actual = @('S-1-5-32-544', 'S-1-5-32-545'); Operator = 'subsetOf'; Expected = @('S-1-5-32-544'); Result = $false }
        @{ Actual = 'https://wsus:8531'; Operator = 'match'; Expected = '^https://'; Result = $true }
        @{ Actual = 'http://wsus'; Operator = 'notMatch'; Expected = '^https://'; Result = $true }
        @{ Actual = ''; Operator = 'empty'; Expected = $null; Result = $true }
        @{ Actual = @(); Operator = 'empty'; Expected = $null; Result = $true }
        @{ Actual = 'x'; Operator = 'notEmpty'; Expected = $null; Result = $true }
        @{ Actual = '24.08'; Operator = 'versionLt'; Expected = '24.09'; Result = $true }
        @{ Actual = '0.81.0.0'; Operator = 'versionLt'; Expected = '0.81'; Result = $false }
        @{ Actual = '142.0.3595.94'; Operator = 'versionGe'; Expected = '120.0'; Result = $true }
        @{ Actual = '0x10'; Operator = 'eq'; Expected = 16; Result = $true }
    ) {
        Test-WCOperator -Actual $Actual -Operator $Operator -Expected $Expected | Should -Be $Result
    }

    It 'throws on an unknown operator' {
        { Test-WCOperator -Actual 1 -Operator 'bogus' -Expected 1 } | Should -Throw '*Unknown operator*'
    }
}

Describe 'Resolve-WCComparison' {
    It 'uses onMissing=<OnMissing> for missing values' -ForEach @(
        @{ OnMissing = $null; Status = 'Fail' }
        @{ OnMissing = 'pass'; Status = 'Pass' }
        @{ OnMissing = 'notApplicable'; Status = 'NotApplicable' }
        @{ OnMissing = 'error'; Status = 'Error' }
    ) {
        InModuleScope WinCompliance -Parameters @{ OnMissing = $OnMissing; Status = $Status } {
            $t = [ordered]@{ type = 'registry'; operator = 'eq'; expected = 1 }
            if ($OnMissing) { $t.onMissing = $OnMissing }
            (Resolve-WCComparison -Actual $null -Test $t -Subject 'X').Status | Should -Be $Status
        }
    }

    It 'resolves $param: references from the profile' {
        InModuleScope WinCompliance {
            $ctx = [pscustomobject]@{ Parameters = [ordered]@{ MinLen = 14 } }
            $t = [ordered]@{ operator = 'ge'; expected = '$param:MinLen' }
            (Resolve-WCComparison -Actual 15 -Test $t -Context $ctx -Subject 'X').Status | Should -Be 'Pass'
            (Resolve-WCComparison -Actual 8 -Test $t -Context $ctx -Subject 'X').Status | Should -Be 'Fail'
        }
    }

    It 'throws for an unknown parameter' {
        InModuleScope WinCompliance {
            $ctx = [pscustomobject]@{ Parameters = [ordered]@{} }
            { Resolve-WCComparison -Actual 1 -Test ([ordered]@{ expected = '$param:Nope' }) -Context $ctx -Subject 'X' } | Should -Throw '*Nope*'
        }
    }
}

Describe 'ConvertTo-WCCanonicalRegistryPath' {
    It 'normalises <In>' -ForEach @(
        @{ In = 'HKEY_LOCAL_MACHINE\SOFTWARE\X'; Out = 'HKLM:\SOFTWARE\X' }
        @{ In = 'HKLM\SOFTWARE\X\'; Out = 'HKLM:\SOFTWARE\X' }
        @{ In = 'Registry::HKEY_CURRENT_USER\Software\Y'; Out = 'HKCU:\Software\Y' }
        @{ In = 'HKLM:\SOFTWARE\X'; Out = 'HKLM:\SOFTWARE\X' }
    ) {
        InModuleScope WinCompliance -Parameters @{ In = $In; Out = $Out } {
            ConvertTo-WCCanonicalRegistryPath $In | Should -Be $Out
        }
    }
}
