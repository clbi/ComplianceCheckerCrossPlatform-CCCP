# Live scan of the machine running the tests. Runs only on Windows (GitHub Actions windows-latest).
BeforeDiscovery { $script:skip = -not $IsWindows }

Describe 'Live Windows scan' -Tag 'Integration' -Skip:$skip {
    BeforeAll {
        Import-Module (Join-Path $PSScriptRoot '..' 'WinCompliance.psd1') -Force
        $script:provider = New-WCWindowsProvider
        $script:result = Invoke-WCScan -ProfileName iso27002 -Provider $provider
        $script:auto = @($result.Results | Where-Object Kind -EQ 'Automated')
        $result.Results | Where-Object Status -EQ 'Error' | ForEach-Object { Write-Host "ERROR $($_.Id): $($_.Message)" }
        $result.Summary | ConvertTo-Json -Depth 4 | Write-Host
    }
    It 'reads OS information' {
        $os = $provider.GetOSInfo()
        $os.Build | Should -BeGreaterThan 10000
        $os.Caption | Should -Match 'Windows'
    }
    It 'reads the local security policy and audit policy (runner is elevated)' {
        $provider.IsElevated() | Should -BeTrue
        $provider.GetSecurityPolicy()['System Access'].Contains('MinimumPasswordLength') | Should -BeTrue
        @($provider.GetAuditPolicy()).Count | Should -BeGreaterThan 40
        @($provider.GetAuditPolicy() | Where-Object { $_.Guid -match '0CCE923F' }).Count | Should -Be 1
    }
    It 'reads services, firewall, software and users' {
        $provider.GetService('EventLog').Status | Should -Be 'Running'
        $provider.GetFirewallProfile('Public') | Should -Not -BeNullOrEmpty
        @($provider.GetInstalledSoftware()).Count | Should -BeGreaterThan 0
        @($provider.GetLocalUsers()).Count | Should -BeGreaterThan 0
    }
    It 'evaluates every automated check' {
        $auto.Count | Should -BeGreaterThan 200
        @($auto | Where-Object Status -In 'Pass', 'Fail').Count | Should -BeGreaterThan 150
    }
    It 'has few checks that could not be evaluated' {
        @($auto | Where-Object Status -EQ 'Error').Count | Should -BeLessOrEqual 5
    }
    It 'writes all report formats' {
        $files = @(Export-WCReport -ScanResult $result -Format json, csv, html, sarif -OutputDirectory (Join-Path $TestDrive 'live'))
        $files.Count | Should -Be 4
    }
}
