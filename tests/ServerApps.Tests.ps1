# Server application modules (Windows server roles and server software) and the test types they use.
BeforeDiscovery {
    $script:serverApps = @('ad-ds', 'dns-server', 'dhcp-server', 'iis', 'file-server', 'rds', 'wsus', 'ad-cs', 'sql-server', 'exchange', 'veeam', 'rubrik', 'openssh-server')
}

BeforeAll {
    Import-Module (Join-Path (Split-Path -Parent $PSScriptRoot) 'WinCompliance.psd1') -Force
    $script:fixtures = Join-Path $PSScriptRoot 'fixtures'
    $script:now = [datetime]'2026-12-01T12:00:00'
    $script:serverApps = @('ad-ds', 'dns-server', 'dhcp-server', 'iis', 'file-server', 'rds', 'wsus', 'ad-cs', 'sql-server', 'exchange', 'veeam', 'rubrik', 'openssh-server')
    function Invoke-ServerScan([string]$Fixture, [string[]]$App) {
        Invoke-WCScan -App $App -SkipOS -Provider (New-WCMockProvider -Path (Join-Path $fixtures "$Fixture.json")) -Now $now
    }
    $script:hardened = Invoke-ServerScan 'server-hardened' $serverApps
    $script:dc = Invoke-ServerScan 'dc-hardened' @('ad-ds', 'dns-server')
    $script:weak = Invoke-ServerScan 'server-weak' $serverApps
}

Describe 'Windows server application modules' {
    It 'detects <_> on the server fixtures' -ForEach $serverApps {
        ($weak.Apps | Where-Object Name -EQ $_).Detected | Should -BeTrue
        if ($_ -ne 'ad-ds') { ($hardened.Apps | Where-Object Name -EQ $_).Detected | Should -BeTrue }
    }
    It 'a hardened member server has no failures or errors' {
        @($hardened.Results | Where-Object Status -In 'Fail', 'Error', 'Skipped' | ForEach-Object { "$($_.Id) $($_.Status): $($_.Message)" }) | Should -BeNullOrEmpty
        @($hardened.Results | Where-Object Status -EQ 'Pass').Count | Should -BeGreaterThan 80
    }
    It 'a hardened domain controller passes every AD DS and DNS check' {
        @($dc.Results | Where-Object Status -NE 'Pass' | ForEach-Object { "$($_.Id) $($_.Status): $($_.Message)" }) | Should -BeNullOrEmpty
    }
    It 'every server application check fails on the weak server' {
        @($weak.Results | Where-Object Status -NE 'Fail' | ForEach-Object { "$($_.Id) $($_.Status): $($_.Message)" }) | Should -BeNullOrEmpty
        @($weak.Results).Count | Should -BeGreaterThan 100
    }
    It 'reports the accounts an LDAP check found' {
        ($weak.Results | Where-Object Id -EQ 'WC-ADDS-011').Message | Should -Match 'weak-samaccountname'
    }
    It 'reports SQL Server instances that could not be queried' {
        $r = $weak.Results | Where-Object Id -EQ 'WC-SQL-010'
        $r.Message | Should -Match 'MSSQLSERVER'
        $r.Message | Should -Match 'REPORTING: cannot query'
    }
    It 'skips T-SQL checks when no instance can be queried' {
        $p = New-WCMockProvider -Data @{ os = @{ ProductType = 3 }; registry = @{ 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL' = @{ MSSQLSERVER = 'MSSQL16.MSSQLSERVER' } } }
        $r = Invoke-WCScan -App sql-server -SkipOS -CheckId 'WC-SQL-010' -Provider $p -Now $now
        $r.Results[0].Status | Should -Be 'Skipped'
    }
    It 'not detected applications are not applicable' {
        $r = Invoke-WCScan -App $serverApps -SkipOS -Provider (New-WCMockProvider -Data @{}) -Now $now
        @($r.Results | Where-Object Status -NE 'NotApplicable').Count | Should -Be 0
    }
}

Describe 'Configuration file test types' {
    BeforeAll {
        $script:p = New-WCMockProvider -Data @{
            fileContent = @{
                'C:\App\my.ini'          = "[client]`nport = 1`n[mysqld]`nlocal_infile = 0`nport=3306`n# port = 9"
                'C:\App\conf.d\a.conf'   = 'Timeout 30'
                'C:\App\conf.d\b.conf'   = "Timeout 60`nServerTokens Prod"
                'C:\App\daemon.json'     = '{ "icc": false, "log-opts": { "max-size": "10m" } }'
                'C:\App\web.xml'         = '<web-app><session-config><cookie-config><http-only>true</http-only></cookie-config></session-config><a x="1"/><a x="2"/></web-app>'
                'C:\App\broken.json'     = '{ nope'
            }
        }
        $script:ctx = @{ Parameters = @{}; Now = $now; OS = @{} }
    }
    It 'configValue reads INI sections' {
        (Invoke-WCTest -Test @{ type = 'configValue'; path = 'C:\App\my.ini'; section = 'mysqld'; key = 'port'; expected = 3306 } -Provider $p -Context $ctx).Status | Should -Be 'Pass'
        (Invoke-WCTest -Test @{ type = 'configValue'; path = 'C:\App\my.ini'; section = 'client'; key = 'port'; expected = 1 } -Provider $p -Context $ctx).Status | Should -Be 'Pass'
        (Invoke-WCTest -Test @{ type = 'configValue'; path = 'C:\App\my.ini'; section = 'mysqld'; key = 'missing'; expected = 1; onMissing = 'pass' } -Provider $p -Context $ctx).Status | Should -Be 'Pass'
    }
    It 'configValue and fileLine expand wildcards (last file wins)' {
        $r = Invoke-WCTest -Test @{ type = 'configValue'; path = 'C:\App\conf.d\*.conf'; key = 'Timeout'; operator = 'le'; expected = 60 } -Provider $p -Context $ctx
        $r.Status | Should -Be 'Pass'
        $r.Actual | Should -Be '60'
        (Invoke-WCTest -Test @{ type = 'fileLine'; paths = @('C:\App\*\*.conf'); pattern = '^ServerTokens\s+Prod' } -Provider $p -Context $ctx).Status | Should -Be 'Pass'
        (Invoke-WCTest -Test @{ type = 'fileLine'; path = 'C:\Nope\*.conf'; pattern = 'x' } -Provider $p -Context $ctx).Status | Should -Be 'Fail'
    }
    It 'xmlValue compares a value or counts nodes' {
        (Invoke-WCTest -Test @{ type = 'xmlValue'; path = 'C:\App\web.xml'; xpath = '//cookie-config/http-only'; expected = $true } -Provider $p -Context $ctx).Status | Should -Be 'Pass'
        (Invoke-WCTest -Test @{ type = 'xmlValue'; path = 'C:\App\web.xml'; xpath = '//a'; property = 'Count'; expected = 2 } -Provider $p -Context $ctx).Status | Should -Be 'Pass'
        (Invoke-WCTest -Test @{ type = 'xmlValue'; path = 'C:\App\web.xml'; xpath = '//a/@y'; expected = 1 } -Provider $p -Context $ctx).Status | Should -Be 'Fail'
        (Invoke-WCTest -Test @{ type = 'xmlValue'; path = 'C:\App\nope.xml'; xpath = '//a'; property = 'Count'; expected = 0; onMissing = 'notApplicable' } -Provider $p -Context $ctx).Status | Should -Be 'NotApplicable'
        (Invoke-WCTest -Test @{ type = 'xmlValue'; path = 'C:\App\daemon.json'; xpath = '//a'; expected = 1 } -Provider $p -Context $ctx).Status | Should -Be 'Error'
    }
    It 'jsonValue walks nested objects' {
        (Invoke-WCTest -Test @{ type = 'jsonValue'; path = 'C:\App\daemon.json'; name = 'icc'; expected = $false } -Provider $p -Context $ctx).Status | Should -Be 'Pass'
        (Invoke-WCTest -Test @{ type = 'jsonValue'; path = 'C:\App\daemon.json'; name = 'log-opts/max-size'; expected = '10m' } -Provider $p -Context $ctx).Status | Should -Be 'Pass'
        (Invoke-WCTest -Test @{ type = 'jsonValue'; path = 'C:\App\daemon.json'; name = 'userns-remap'; operator = 'notEmpty' } -Provider $p -Context $ctx).Status | Should -Be 'Fail'
        (Invoke-WCTest -Test @{ type = 'jsonValue'; path = 'C:\App\broken.json'; name = 'x'; expected = 1 } -Provider $p -Context $ctx).Status | Should -Be 'Error'
    }
    It 'ldap reports an unreachable directory as an error' {
        $q = New-WCMockProvider -Data @{ ldap = $null }
        $r = Invoke-WCScan -App ad-ds -SkipOS -CheckId 'WC-ADDS-011' -Provider (New-WCMockProvider -Data @{ ldap = $null; os = @{ ProductType = 2 }; services = @{ NTDS = @{ Status = 'Running'; StartType = 'Automatic' } } }) -Now $now
        $r.Results[0].Status | Should -Be 'Error'
        { Invoke-WCTest -Test @{ type = 'ldap'; filter = '(x=1)' } -Provider $q -Context $ctx } | Should -Throw '*not reachable*'
    }
}
