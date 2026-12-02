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

Describe 'Host scan script under Windows PowerShell 5.1' -Tag 'Integration' -Skip:$skip {
    It 'runs a live scan from Windows PowerShell 5.1 and delivers to a folder' {
        $hostScript = Join-Path $PSScriptRoot '..' 'deploy' 'Invoke-WCHostScan.ps1'
        $tool = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
        $res = Join-Path $TestDrive 'ps51'
        $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $hostScript -ToolPath $tool -ResultPath $res -Name 'ps51' -ScanArguments '--profile baseline' 2>&1
        Write-Host ($out -join "`n")
        $LASTEXITCODE | Should -BeIn 0, 1
        Test-Path (Join-Path $res 'ps51.json') | Should -BeTrue
        (Get-Content (Join-Path $res 'ps51.status.json') -Raw | ConvertFrom-Json).HostStatus.Status | Should -Be 'Completed'
    }
}

Describe 'Remote scan over WinRM (localhost)' -Tag 'Integration' -Skip:$skip {
    BeforeAll {
        Import-Module (Join-Path $PSScriptRoot '..' 'WinCompliance.psd1') -Force
        # GitHub's Windows runners are elevated; make sure the default (Windows PowerShell) endpoint exists.
        # Enable-PSRemoting also allows local administrator accounts to connect elevated (workgroup runner).
        & powershell.exe -NoProfile -Command 'Enable-PSRemoting -Force -SkipNetworkProfileCheck' | Out-Null
        $script:fleet = Invoke-WCRemoteScan -ComputerName localhost -ProfileName baseline -OutputDirectory (Join-Path $TestDrive 'remote') -ThrottleLimit 2 -HostTimeoutSeconds 900
        $fleet.Hosts | Format-List Name, Status, Message, WeightedScore | Out-String -Width 250 | Write-Host
    }
    It 'scans localhost through the Windows PowerShell 5.1 endpoint' {
        ($fleet.Hosts | Where-Object Name -EQ 'localhost').Status | Should -Be 'Completed'
        ($fleet.Hosts | Where-Object Name -EQ 'localhost').Elevated | Should -BeTrue
    }
    It 'writes the host report and the fleet report' {
        Test-Path (Join-Path $fleet.OutputDirectory 'hosts/localhost.html') | Should -BeTrue
        Test-Path (Join-Path $fleet.OutputDirectory 'fleet-report.html') | Should -BeTrue
    }
}
