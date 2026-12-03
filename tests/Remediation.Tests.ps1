BeforeAll {
    Import-Module (Join-Path (Split-Path -Parent $PSScriptRoot) 'WinCompliance.psd1') -Force
    $script:fixture = Join-Path $PSScriptRoot 'fixtures/weak.json'
}

Describe 'Remediation' {
    It 'dry run plans changes but writes nothing' {
        $p = New-WCMockProvider -Path $fixture
        $r = Invoke-WCScan -Provider $p -Now ([datetime]'2026-12-01')
        $plan = @(Invoke-WCRemediation -ScanResult $r -Provider $p)
        @($plan | Where-Object Automatic).Count | Should -BeGreaterThan 10
        $plan | ForEach-Object { $_.Result | Should -Be 'DryRun' }
        $p.Writes.Count | Should -Be 0
    }
    It 'apply fixes registry, audit policy and service findings and saves rollback data' {
        $p = New-WCMockProvider -Path $fixture
        $ids = 'WC-AUTH-005', 'WC-LOG-001', 'WC-RA-013', 'WC-NET-012'
        $r = Invoke-WCScan -CheckId $ids -Provider $p
        @($r.Results | Where-Object Status -EQ 'Fail').Count | Should -Be 4
        $backup = Join-Path $TestDrive 'rollback.json'
        $applied = @(Invoke-WCRemediation -ScanResult $r -Provider $p -Apply -Confirm:$false -BackupPath $backup)
        $applied | ForEach-Object { $_.Result | Should -Be 'Applied' }
        $p.Writes.Count | Should -Be 4
        Test-Path $backup | Should -BeTrue
        $again = Invoke-WCScan -CheckId $ids -Provider $p
        $again.Results | ForEach-Object { $_.Status | Should -Be 'Pass' }
    }
    It 'refuses to apply without elevation' {
        $p = New-WCMockProvider -Data @{ isElevated = $false }
        $r = [pscustomobject]@{ Results = @() }
        { Invoke-WCRemediation -ScanResult $r -Provider $p -Apply -Confirm:$false } | Should -Throw '*elevated*'
    }
    It 'does not derive actions for script checks or $param values' {
        InModuleScope WinCompliance {
            $c = Get-WCCheck | Where-Object id -EQ 'WC-ACC-001'
            Get-WCRemediationAction -Check $c | Should -BeNullOrEmpty
            $c = Get-WCCheck | Where-Object id -EQ 'WC-CRY-002'
            Get-WCRemediationAction -Check $c | Should -BeNullOrEmpty
        }
    }
}
