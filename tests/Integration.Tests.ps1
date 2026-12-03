# Live scan of the machine running the tests. Runs only on Windows (GitHub Actions windows-latest).
BeforeDiscovery { $script:skip = -not ($PSVersionTable.PSEdition -eq 'Desktop' -or $IsWindows) }

Describe 'Live Windows scan' -Tag 'Integration' -Skip:$skip {
    BeforeAll {
        Import-Module (Join-Path (Split-Path -Parent $PSScriptRoot) 'WinCompliance.psd1') -Force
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
    BeforeAll { Import-Module (Join-Path (Split-Path -Parent $PSScriptRoot) 'WinCompliance.psd1') -Force }
    It 'runs a live scan from Windows PowerShell 5.1 and delivers to a folder' {
        $hostScript = Join-Path (Split-Path -Parent $PSScriptRoot) 'deploy/Invoke-WCHostScan.ps1'
        $tool = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
        $res = Join-Path $TestDrive 'ps51'
        $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $hostScript -ToolPath $tool -ResultPath $res -Name 'ps51' -ScanArguments '--profile baseline' 2>&1
        Write-Host ($out -join "`n")
        $LASTEXITCODE | Should -BeIn 0, 1
        Test-Path (Join-Path $res 'ps51.json') | Should -BeTrue
        (Get-Content (Join-Path $res 'ps51.status.json') -Raw | ConvertFrom-Json).HostStatus.Status | Should -Be 'Completed'
    }
    It 'scans in Windows PowerShell 5.1 when PowerShell 7 is not used (no pwsh needed on the target)' {
        $hostScript = Join-Path (Split-Path -Parent $PSScriptRoot) 'deploy/Invoke-WCHostScan.ps1'
        $tool = Split-Path -Parent $PSScriptRoot
        $ps51 = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $r = & $hostScript -ToolPath $tool -PwshPath $ps51 -ScanArguments '--profile', 'baseline' -PassThru
        if ($r.Status -ne 'Completed') { Write-Host "$($r.Status): $($r.Message) $($r.Output)" }
        $r.Status | Should -Be 'Completed'
        $r.PwshVersion | Should -Be 'Windows PowerShell 5.1'
        $json = & (Get-Module WinCompliance) { param($v) ConvertFrom-WCGzipBase64 $v } $r.JsonGzip
        $scan = $json | ConvertFrom-Json
        $auto = @($scan.Results | Where-Object Kind -EQ 'Automated')
        $auto.Count | Should -BeGreaterThan 50
        $crashed = @($auto | Where-Object { $_.Status -eq 'Error' -and $_.Message -like 'Check failed to run*' })
        $crashed | ForEach-Object { Write-Host "CRASHED $($_.Id): $($_.Message)" }
        $crashed.Count | Should -Be 0
    }
}

Describe 'Remote scan over WinRM (localhost)' -Tag 'Integration' -Skip:$skip {
    BeforeAll {
        Import-Module (Join-Path (Split-Path -Parent $PSScriptRoot) 'WinCompliance.psd1') -Force
        # GitHub's Windows runners are elevated; make sure the default (Windows PowerShell) endpoint exists.
        # Enable-PSRemoting also allows local administrator accounts to connect elevated (workgroup runner).
        & powershell.exe -NoProfile -Command 'Enable-PSRemoting -Force -SkipNetworkProfileCheck' | Out-Null
        $script:fleet = Invoke-WCRemoteScan -ComputerName localhost -ProfileName baseline -OutputDirectory (Join-Path $TestDrive 'remote') -ThrottleLimit 2 -HostTimeoutSeconds 900
        $fleet.Hosts | Format-List Name, Status, Message, WeightedScore | Out-String -Width 250 | Write-Host
    }
    It 'scans localhost with Windows PowerShell 5.1 only (no PowerShell 7 on the target)' {
        $ps51 = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $f = Invoke-WCRemoteScan -ComputerName localhost -ProfileName baseline -OutputDirectory (Join-Path $TestDrive 'remote51') -PwshPath $ps51 -HostTimeoutSeconds 900 -Quiet
        $h = $f.Hosts | Where-Object Name -EQ 'localhost'
        if ($h.Status -ne 'Completed') { Write-Host "$($h.Status): $($h.Message)" }
        $h.Status | Should -Be 'Completed'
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
