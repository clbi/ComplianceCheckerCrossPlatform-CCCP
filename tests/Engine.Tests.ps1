BeforeAll {
    Import-Module (Join-Path (Split-Path -Parent $PSScriptRoot) 'WinCompliance.psd1') -Force
    $script:fixtures = Join-Path $PSScriptRoot 'fixtures'
    $script:now = [datetime]'2026-12-01T12:00:00'
    $script:hardened = Invoke-WCScan -ProfileName iso27002 -Provider (New-WCMockProvider -Path "$fixtures/hardened.json") -Now $now
    $script:weak = Invoke-WCScan -ProfileName iso27002 -Provider (New-WCMockProvider -Path "$fixtures/weak.json") -Now $now
}

Describe 'Scanning a hardened machine' {
    It 'has no failures or errors' {
        $bad = @($hardened.Results | Where-Object Status -In 'Fail', 'Error' | ForEach-Object { "$($_.Id): $($_.Message)" })
        $bad | Should -BeNullOrEmpty
    }
    It 'reaches 100% score' { $hardened.Summary.WeightedScore | Should -Be 100 }
    It 'detects the installed applications' {
        foreach ($a in 'edge', 'chrome', 'firefox', 'office', 'adobe-reader') { ($hardened.Apps | Where-Object Name -EQ $a).Detected | Should -BeTrue -Because $a }
        ($hardened.Apps | Where-Object Name -EQ 'chrome').Version | Should -Be '142.0.7444.176'
    }
    It 'marks domain-controller-only checks as not applicable on a client' {
        ($hardened.Results | Where-Object Id -EQ 'WC-LOG-002').Status | Should -Be 'NotApplicable'
    }
    It 'adds the organisational controls as manual items' {
        $manual = @($hardened.Results | Where-Object Kind -EQ 'Manual')
        $manual.Count | Should -BeGreaterThan 50
        $manual.Id | Should -Contain 'ISO-5.1'
        $manual.Id | Should -Contain 'ISO-8.13'
        $manual.Id | Should -Not -Contain 'ISO-8.5'
    }
    It 'summarises every ISO control' {
        $hardened.Controls.Count | Should -Be 93
        ($hardened.Controls | Where-Object Id -EQ '8.5').Status | Should -Be 'Compliant'
        ($hardened.Controls | Where-Object Id -EQ '5.1').Status | Should -Be 'Manual'
        ($hardened.Controls | Where-Object Id -EQ '8.13').Status | Should -Be 'PartiallyCompliant'
    }
    It 'returns exit code 0' { Get-WCExitCode -ScanResult $hardened | Should -Be 0 }
}

Describe 'Scanning a weak machine' {
    It 'finds <Id>' -ForEach @(
        @{ Id = 'WC-ACC-001' }, @{ Id = 'WC-ACC-007' }, @{ Id = 'WC-AUTH-005' }, @{ Id = 'WC-MAL-002' }, @{ Id = 'WC-MAL-013' }
        @{ Id = 'WC-NET-010' }, @{ Id = 'WC-NET-007' }, @{ Id = 'WC-RA-001' }, @{ Id = 'WC-CRY-002' }, @{ Id = 'WC-PLT-001' }
        @{ Id = 'WC-UPD-001' }, @{ Id = 'WC-UPD-002' }, @{ Id = 'WC-PRIV-016' }, @{ Id = 'WC-LOG-054' }, @{ Id = 'WC-EOL-001' }
        @{ Id = 'WC-OFF-Word-001' }, @{ Id = 'WC-CHR-005' }, @{ Id = 'WC-NET-030' }, @{ Id = 'WC-ACC-034' }
        @{ Id = 'WC-SYS-060' }, @{ Id = 'WC-SYS-061' }, @{ Id = 'WC-SYS-062' }, @{ Id = 'WC-AUTH-010' }, @{ Id = 'WC-AUTH-011' }
        @{ Id = 'WC-AUTH-012' }, @{ Id = 'WC-AUTH-013' }, @{ Id = 'WC-AUTH-014' }, @{ Id = 'WC-AUTH-015' }, @{ Id = 'WC-NET-023' }
        @{ Id = 'WC-NET-031' }, @{ Id = 'WC-NET-032' }, @{ Id = 'WC-MAL-030' }, @{ Id = 'WC-MAL-031' }, @{ Id = 'WC-LOG-061' }
        @{ Id = 'WC-PRIV-018' }, @{ Id = 'WC-PRIV-019' }, @{ Id = 'WC-CRY-004' }, @{ Id = 'WC-CRY-005' }, @{ Id = 'WC-SYS-063' }
        @{ Id = 'WC-OFF-007' }
    ) {
        ($weak.Results | Where-Object Id -EQ $Id).Status | Should -Be 'Fail'
    }
    It 'reports EOL software by name' {
        $eol = $weak.Results | Where-Object Id -EQ 'WC-EOL-001'
        $eol.Message | Should -Match 'Flash'
        $eol.Message | Should -Match 'WinRAR'
        $eol.Message | Should -Match 'PuTTY'
        $eol.Message | Should -Match 'NET Runtime - 8\.0'
        $eol.Message | Should -Match 'Python 3\.10'
        $eol.Message | Should -Not -Match '7-Zip'
    }
    It 'counts failures by severity' {
        $weak.Summary.FailedBySeverity.Critical | Should -BeGreaterThan 0
        $weak.Summary.ByStatus.Fail | Should -Be @($weak.Results | Where-Object Status -EQ 'Fail').Count
    }
    It 'returns exit code 1, or 0 when --fail-on is above all failures' {
        Get-WCExitCode -ScanResult $weak | Should -Be 1
        $onlyLow = [pscustomobject]@{ Results = @([pscustomobject]@{ Status = 'Fail'; Severity = 'Low' }) }
        Get-WCExitCode -ScanResult $onlyLow -FailOn High | Should -Be 0
    }
    It 'returns exit code 2 when checks errored but nothing failed' {
        $err = [pscustomobject]@{ Results = @([pscustomobject]@{ Status = 'Error'; Severity = 'Low' }, [pscustomobject]@{ Status = 'Pass'; Severity = 'High' }) }
        Get-WCExitCode -ScanResult $err | Should -Be 2
    }
}

Describe 'Log forwarding agents (WC-LOG-061)' {
    It 'accepts a running socd-agent service' {
        $p = New-WCMockProvider -Data @{ services = @{ 'socd-agent' = @{ Status = 'Running'; StartType = 'Automatic' } } }
        $r = (Invoke-WCScan -CheckId 'WC-LOG-061' -Provider $p -Now $now).Results | Where-Object Id -EQ 'WC-LOG-061'
        $r.Status | Should -Be 'Pass'
        $r.Message | Should -Match 'socd agent \(socd-agent\)'
    }
    It 'does not accept a stopped socd-agent service' {
        $p = New-WCMockProvider -Data @{ services = @{ 'socd-agent' = @{ Status = 'Stopped'; StartType = 'Automatic' } } }
        ((Invoke-WCScan -CheckId 'WC-LOG-061' -Provider $p -Now $now).Results | Where-Object Id -EQ 'WC-LOG-061').Status | Should -Be 'Fail'
    }
}

Describe 'Filters and profiles' {
    BeforeAll { $script:p = New-WCMockProvider -Path "$fixtures/hardened.json" }
    It 'baseline excludes high-level checks and manual controls' {
        $r = Invoke-WCScan -ProfileName baseline -Provider $p -Now $now
        @($r.Results | Where-Object Level -EQ 'high').Count | Should -Be 0
        @($r.Results | Where-Object Kind -EQ 'Manual').Count | Should -Be 0
    }
    It 'high includes high-level checks' {
        $r = Invoke-WCScan -ProfileName high -Provider $p -Now $now
        @($r.Results | Where-Object Level -EQ 'high').Count | Should -BeGreaterThan 0
    }
    It 'filters by application and can skip OS checks' {
        $r = Invoke-WCScan -App chrome -SkipOS -Provider $p -Now $now
        @($r.Results | Where-Object { $_.App -ne 'chrome' }).Count | Should -Be 0
        @($r.Results).Count | Should -BeGreaterThan 0
    }
    It 'App none scans only the OS' {
        $r = Invoke-WCScan -App none -Provider $p -Now $now
        @($r.Results | Where-Object App).Count | Should -Be 0
    }
    It 'rejects unknown applications' {
        { Invoke-WCScan -App nosuchapp -Provider $p } | Should -Throw '*Unknown application*'
    }
    It 'filters by ISO control' {
        $r = Invoke-WCScan -Control '8.17' -Provider $p -Now $now
        foreach ($x in $r.Results) { $x.Iso27002 | Should -Contain '8.17' }
    }
    It 'filters by check id wildcard and minimum severity' {
        $r = Invoke-WCScan -CheckId 'WC-NET-*' -MinSeverity High -Provider $p -Now $now
        foreach ($x in $r.Results) { $x.Id | Should -BeLike 'WC-NET-*'; $x.Severity | Should -BeIn 'High', 'Critical' }
    }
    It 'applies profile parameters' {
        $prof = Join-Path $TestDrive 'strict.json'
        @{ name = 'strict'; levels = @('baseline', 'high'); parameters = (Get-WCProfile iso27002).parameters } | ConvertTo-Json -Depth 4 | Set-Content $prof
        $j = Get-Content $prof -Raw | ConvertFrom-Json; $j.parameters.MinPasswordLength = 20; $j | ConvertTo-Json -Depth 4 | Set-Content $prof
        $r = Invoke-WCScan -ProfileName $prof -CheckId 'WC-ACC-001' -Provider $p -Now $now
        $r.Results[0].Status | Should -Be 'Fail'
    }
    It 'unknown profiles throw' { { Invoke-WCScan -ProfileName nope -Provider $p } | Should -Throw '*Unknown profile*' }
}

Describe 'Robustness' {
    It 'skips admin-only checks when not elevated' {
        $p = New-WCMockProvider -Data @{ isElevated = $false }
        $r = Invoke-WCScan -CheckId 'WC-ACC-001', 'WC-LOG-001' -Provider $p
        $r.Results | ForEach-Object { $_.Status | Should -Be 'Skipped' }
    }
    It 'turns provider exceptions into Error results' {
        $p = New-WCMockProvider -Data @{}
        $p | Add-Member -MemberType ScriptMethod -Name GetRegistryValue -Value { throw 'boom' } -Force
        $r = Invoke-WCScan -CheckId 'WC-AUTH-002' -Provider $p
        $r.Results[0].Status | Should -Be 'Error'
        $r.Results[0].Message | Should -Match 'boom'
    }
    It 'marks app checks not applicable when the app is missing' {
        $r = Invoke-WCScan -App chrome -SkipOS -Provider (New-WCMockProvider -Data @{})
        $r.Results | ForEach-Object { $_.Status | Should -Be 'NotApplicable' }
    }
    It 'evaluates RDP checks only when RDP is enabled' {
        $r = Invoke-WCScan -CheckId 'WC-RA-001' -Provider (New-WCMockProvider -Data @{ registry = @{ 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' = @{ fDenyTSConnections = 1 } } })
        $r.Results[0].Status | Should -Be 'NotApplicable'
    }
    It 'detects an out-of-support Windows release' {
        $p = New-WCMockProvider -Data @{ os = @{ Build = 22631; EditionId = 'Professional' } }
        (Invoke-WCScan -CheckId 'WC-UPD-001' -Provider $p -Now $now).Results[0].Status | Should -Be 'Fail'
        $p = New-WCMockProvider -Data @{ os = @{ Build = 20348; ProductType = 3 } }
        (Invoke-WCScan -CheckId 'WC-UPD-001' -Provider $p -Now $now).Results[0].Status | Should -Be 'Pass'
    }
}
