BeforeAll {
    Import-Module (Join-Path (Split-Path -Parent $PSScriptRoot) 'WinCompliance.psd1') -Force
    $script:root = Split-Path -Parent $PSScriptRoot
    $script:fixtures = Join-Path $PSScriptRoot 'fixtures'
    $script:now = [datetime]'2026-12-01T12:00:00'
    # macOS and Linux are scanned by the POSIX sh engine (unix/wincompliance.sh); these tests run it on the
    # machine descriptions and read its JSON results, exactly as "wincompliance.ps1 merge" does.
    $script:scan = @{}
    if (-not ($PSVersionTable.PSEdition -eq 'Desktop' -or $IsWindows)) {
        $out = Join-Path $TestDrive 'unix'
        foreach ($n in 'linux-hardened', 'linux-weak', 'macos-hardened', 'macos-weak') {
            & sh (Join-Path $root 'unix/wincompliance.sh') scan --data "$fixtures/$n.json" --now '2026-12-01T12:00:00' --format json --output $out --name $n --silent
            $script:scan[$n] = Get-Content -Raw -LiteralPath (Join-Path $out "$n.json") | ConvertFrom-Json
        }
    }
    function script:Get-Status($Scan, [string]$Id) { ($Scan.Results | Where-Object Id -EQ $Id).Status }
}

Describe 'Check catalog for macOS and Linux' {
    BeforeAll { $script:all = @(Get-WCCheck) }
    It 'gives every Linux check the Linux family and every macOS check the macOS family' {
        $lnx = @($all | Where-Object Id -Like 'WC-LNX-*'); $mac = @($all | Where-Object Id -Like 'WC-MAC-*')
        $lnx.Count | Should -BeGreaterThan 150
        $mac.Count | Should -BeGreaterThan 50
        @($lnx | Where-Object { @($_.os) -join ',' -ne 'Linux' }).Id | Should -BeNullOrEmpty
        @($mac | Where-Object { @($_.os) -join ',' -ne 'macOS' }).Id | Should -BeNullOrEmpty
    }
    It 'keeps the existing Windows checks Windows-only' {
        @($all | Where-Object { $_.Id -match '^WC-(ACC|NET|LOG)-\d{3}$' -and @($_.os) -join ',' -ne 'Windows' }).Id | Should -BeNullOrEmpty
    }
    It 'maps every macOS and Linux check to ISO/IEC 27002 controls' {
        $bad = @($all | Where-Object { $_.Id -match '^WC-(LNX|MAC|CHR-1|EDGE-1|FFX-1)' -and -not @($_.references.iso27002).Count })
        $bad.Id | Should -BeNullOrEmpty
    }
    It 'has browser policy checks for macOS and Linux' {
        foreach ($id in 'WC-CHR-101', 'WC-EDGE-101', 'WC-FFX-101') {
            $c = $all | Where-Object Id -EQ $id
            @($c.os) | Should -Be @('macOS', 'Linux') -Because $id
        }
    }
    It 'accepts os aliases and rejects unknown ones' {
        InModuleScope WinCompliance {
            (@(ConvertTo-WCOSFamily -Value @('mac', 'linux')) | ForEach-Object { $_ }) -join ',' | Should -Be 'macOS,Linux'
            { ConvertTo-WCOSFamily -Value 'beos' -Source 'test' } | Should -Throw '*beos*'
        }
    }
}

Describe 'Scanning a hardened Linux server' -Skip:(($PSVersionTable.PSEdition -eq 'Desktop' -or $IsWindows)) {
    It 'has no failures or errors' {
        $bad = @($scan['linux-hardened'].Results | Where-Object Status -In 'Fail', 'Error' | ForEach-Object { "$($_.Id): $($_.Message)" })
        $bad | Should -BeNullOrEmpty
    }
    It 'runs only Linux and cross-platform checks' {
        $ids = @($scan['linux-hardened'].Results | Where-Object Kind -EQ 'Automated').Id
        $ids | Should -Contain 'WC-LNX-SSH-001'
        @($ids | Where-Object { $_ -match '^WC-(MAC|ACC|NET|AUTH)-' }) | Should -BeNullOrEmpty
    }
    It 'describes the host' {
        $h = $scan['linux-hardened'].Host
        $h.Family | Should -Be 'Linux'
        $h.Distribution | Should -Be 'ubuntu'
        $h.Build | Should -Be '6.8.0-48-generic'
    }
    It 'skips client-only checks on a server' { Get-Status $scan['linux-hardened'] 'WC-LNX-CRY-001' | Should -Be 'NotApplicable' }
    It 'returns exit code 0' { Get-WCExitCode -ScanResult $scan['linux-hardened'] | Should -Be 0 }
}

Describe 'Scanning a weak Linux desktop' -Skip:(($PSVersionTable.PSEdition -eq 'Desktop' -or $IsWindows)) {
    It 'finds <Id>' -ForEach @(
        @{ Id = 'WC-LNX-SSH-001' }, @{ Id = 'WC-LNX-SSH-009' }, @{ Id = 'WC-LNX-KRN-001' }, @{ Id = 'WC-LNX-FS-001' }, @{ Id = 'WC-LNX-FS-009' }
        @{ Id = 'WC-LNX-FILE-001' }, @{ Id = 'WC-LNX-FILE-007' }, @{ Id = 'WC-LNX-ACC-001' }, @{ Id = 'WC-LNX-ACC-020' }, @{ Id = 'WC-LNX-ACC-021' }
        @{ Id = 'WC-LNX-ACC-027' }, @{ Id = 'WC-LNX-ACC-030' }, @{ Id = 'WC-LNX-PRIV-010' }, @{ Id = 'WC-LNX-NET-020' }, @{ Id = 'WC-LNX-MAL-001' }
        @{ Id = 'WC-LNX-CRY-001' }, @{ Id = 'WC-LNX-UPD-002' }, @{ Id = 'WC-LNX-UPD-004' }, @{ Id = 'WC-LNX-UPD-005' }, @{ Id = 'WC-LNX-UPD-006' }
        @{ Id = 'WC-LNX-LOG-020' }, @{ Id = 'WC-LNX-KRN-013' }, @{ Id = 'WC-CHR-101' }, @{ Id = 'WC-FFX-101' }, @{ Id = 'WC-EOL-001' }
    ) {
        Get-Status $scan['linux-weak'] $Id | Should -Be 'Fail'
    }
    It 'has no errors' {
        @($scan['linux-weak'].Results | Where-Object Status -EQ 'Error' | ForEach-Object { "$($_.Id): $($_.Message)" }) | Should -BeNullOrEmpty
    }
    It 'names the pending security updates and weak accounts' {
        ($scan['linux-weak'].Results | Where-Object Id -EQ 'WC-LNX-UPD-002').Message | Should -Match 'openssl'
        ($scan['linux-weak'].Results | Where-Object Id -EQ 'WC-LNX-ACC-021').Message | Should -Match 'toor'
        ($scan['linux-weak'].Results | Where-Object Id -EQ 'WC-EOL-001').Message | Should -Match 'python2'
    }
    It 'detects browsers from the package list' {
        $apps = $scan['linux-weak'].Apps
        ($apps | Where-Object Name -EQ 'chrome').Detected | Should -BeTrue
        ($apps | Where-Object Name -EQ 'chrome').Version | Should -Be '120.0.6099.109-1'
        ($apps | Where-Object Name -EQ 'edge').Detected | Should -BeFalse
    }
}

Describe 'Scanning a hardened Mac' -Skip:(($PSVersionTable.PSEdition -eq 'Desktop' -or $IsWindows)) {
    It 'has no failures or errors' {
        $bad = @($scan['macos-hardened'].Results | Where-Object Status -In 'Fail', 'Error' | ForEach-Object { "$($_.Id): $($_.Message)" })
        $bad | Should -BeNullOrEmpty
    }
    It 'runs macOS and browser checks, not Linux or Windows checks' {
        $ids = @($scan['macos-hardened'].Results | Where-Object Kind -EQ 'Automated').Id
        $ids | Should -Contain 'WC-MAC-CRY-001'
        $ids | Should -Contain 'WC-CHR-101'
        @($ids | Where-Object { $_ -match '^WC-(LNX|ACC|NET)-' }) | Should -BeNullOrEmpty
    }
    It 'checks SSH settings only when Remote Login is on' { Get-Status $scan['macos-hardened'] 'WC-MAC-SSH-001' | Should -Be 'NotApplicable' }
    It 'detects applications in /Applications' { ($scan['macos-hardened'].Apps | Where-Object Name -EQ 'firefox').Detected | Should -BeTrue }
}

Describe 'Scanning a weak Mac' -Skip:(($PSVersionTable.PSEdition -eq 'Desktop' -or $IsWindows)) {
    It 'finds <Id>' -ForEach @(
        @{ Id = 'WC-MAC-CRY-001' }, @{ Id = 'WC-MAC-SYS-001' }, @{ Id = 'WC-MAC-SYS-002' }, @{ Id = 'WC-MAC-SYS-003' }, @{ Id = 'WC-MAC-ACC-001' }
        @{ Id = 'WC-MAC-ACC-002' }, @{ Id = 'WC-MAC-ACC-006' }, @{ Id = 'WC-MAC-ACC-009' }, @{ Id = 'WC-MAC-ACC-020' }, @{ Id = 'WC-MAC-ACC-025' }
        @{ Id = 'WC-MAC-UPD-001' }, @{ Id = 'WC-MAC-UPD-007' }, @{ Id = 'WC-MAC-MAL-001' }, @{ Id = 'WC-MAC-SHR-002' }, @{ Id = 'WC-MAC-SHR-009' }
        @{ Id = 'WC-MAC-SSH-001' }, @{ Id = 'WC-MAC-LOG-002' }, @{ Id = 'WC-MAC-FILE-002' }, @{ Id = 'WC-EDGE-101' }, @{ Id = 'WC-CHR-109' }
    ) {
        Get-Status $scan['macos-weak'] $Id | Should -Be 'Fail'
    }
    It 'has no errors' {
        @($scan['macos-weak'].Results | Where-Object Status -EQ 'Error' | ForEach-Object { "$($_.Id): $($_.Message)" }) | Should -BeNullOrEmpty
    }
}

Describe 'Windows scans are unchanged' {
    It 'does not run macOS or Linux checks on Windows' {
        $r = Invoke-WCScan -ProfileName iso27002 -Provider (New-WCMockProvider -Path "$fixtures/hardened.json") -Now $now
        @($r.Results | Where-Object { $_.Id -match '^WC-(LNX|MAC|CHR-1|EDGE-1|FFX-1)' }) | Should -BeNullOrEmpty
        $r.Host.Family | Should -Be 'Windows'
    }
}

Describe 'File mode operator' {
    It 'parses <Value>' -ForEach @(
        @{ Value = '0644'; Mode = 420 }, @{ Value = '644'; Mode = 420 }, @{ Value = '-rw-r-----'; Mode = 416 }
        @{ Value = 'drwxrwxrwt'; Mode = 1023 }, @{ Value = '-rwsr-xr-x'; Mode = 2541 }, @{ Value = 'abc'; Mode = $null }
    ) {
        InModuleScope WinCompliance -Parameters $_ { ConvertTo-WCFileMode $Value | Should -Be $Mode }
    }
    It 'modeMax passes stricter modes and fails looser ones' {
        Test-WCOperator -Operator modeMax -Actual '0600' -Expected '0640' | Should -BeTrue
        Test-WCOperator -Operator modeMax -Actual '0640' -Expected '0640' | Should -BeTrue
        Test-WCOperator -Operator modeMax -Actual '0644' -Expected '0640' | Should -BeFalse
        Test-WCOperator -Operator modeMax -Actual '4755' -Expected '0755' | Should -BeFalse
    }
}

Describe 'The PowerShell engine leaves macOS and Linux to the sh engine' {
    It 'refuses to scan a macOS or Linux machine description and points to unix/wincompliance.sh' {
        { Invoke-WCScan -Provider (New-WCMockProvider -Path "$fixtures/linux-weak.json") } | Should -Throw '*unix/wincompliance.sh*'
    }
    It 'hands "wincompliance.ps1 scan --data" over to the sh engine' -Skip:(($PSVersionTable.PSEdition -eq 'Desktop' -or $IsWindows)) {
        $o = Join-Path $TestDrive 'cli'
        & (Get-Process -Id $PID).Path -NoProfile -File (Join-Path $root 'wincompliance.ps1') scan --data "$fixtures/macos-weak.json" --format json --output $o --name m -q
        $LASTEXITCODE | Should -Be 1
        (Get-Content -Raw "$o/m.json" | ConvertFrom-Json).Tool.Engine | Should -Be 'posix-sh'
    }
    It 'loads the same check id once per operating system' {
        $eol = @(Get-WCCheck | Where-Object Id -EQ 'WC-EOL-001')
        $eol.Count | Should -Be 2
        ($eol | ForEach-Object { $_.os -join ',' } | Sort-Object) -join ' ' | Should -Be 'macOS,Linux Windows'
    }
}

Describe 'SSH fleet scanning' {
    It 'splits <Target>' -ForEach @(
        @{ Target = 'web1'; User = 'ops'; HostName = 'web1'; Port = 22 }
        @{ Target = 'root@web1.example.com'; User = 'root'; HostName = 'web1.example.com'; Port = 22 }
        @{ Target = 'admin@10.0.0.5:2222'; User = 'admin'; HostName = '10.0.0.5'; Port = 2222 }
        @{ Target = '[fe80::1]:2200'; User = 'ops'; HostName = 'fe80::1'; Port = 2200 }
    ) {
        InModuleScope WinCompliance -Parameters $_ {
            $t = ConvertTo-WCSshTarget -Target $Target -DefaultUser 'ops' -DefaultPort 22
            $t.User | Should -Be $User; $t.Host | Should -Be $HostName; $t.Port | Should -Be $Port; $t.Name | Should -Be $HostName
        }
    }
    It 'builds a POSIX remote command that streams the tool and cleans up' {
        InModuleScope WinCompliance {
            $c = New-WCSshRemoteCommand -ScanArguments '--profile', 'baseline' -Sudo
            $c | Should -BeLike "sh -c '*'"
            $c | Should -Match 'trap "rm -rf \\"\$d\\"" EXIT'
            $c | Should -Match 'gzip -dc \| tar -xf -'
            $c | Should -Match "sudo -n /bin/sh unix/remote-scan\.sh --profile baseline'$"
            $c | Should -Not -Match 'pwsh'
            $c.Substring(7, $c.Length - 8) | Should -Not -Match "'"
            New-WCSshRemoteCommand -ScanArguments @() | Should -Match "/bin/sh unix/remote-scan\.sh'$"
        }
    }
    It 'refuses arguments that could break out of the remote shell' {
        InModuleScope WinCompliance {
            { New-WCSshRemoteCommand -ScanArguments '--check', 'x;rm -rf /' } | Should -Throw '*Unsupported character*'
            { New-WCSshRemoteCommand -ScanArguments '--app', "a'b" } | Should -Throw '*Unsupported character*'
        }
    }
    It 'reads the result and maps failures to statuses' {
        InModuleScope WinCompliance {
            $json = '{"Tool":{"Name":"WinCompliance"}}'
            $ms = [IO.MemoryStream]::new(); $gz = [IO.Compression.GZipStream]::new($ms, [IO.Compression.CompressionMode]::Compress)
            $b = [Text.Encoding]::UTF8.GetBytes($json); $gz.Write($b, 0, $b.Length); $gz.Close()
            $b64 = [Convert]::ToBase64String($ms.ToArray())
            $stdout = "noise`nWINCOMPLIANCE-EXIT:1`nWINCOMPLIANCE-HOST:web1`nWINCOMPLIANCE-GZIP-BEGIN`n$($b64.Substring(0, 10))`n$($b64.Substring(10))`nWINCOMPLIANCE-GZIP-END`n"
            $ok = ConvertFrom-WCSshOutput -Target 'a' -ExitCode 1 -StdOut $stdout -StdErr '' -DurationSeconds 3
            $ok.Status | Should -Be 'Completed'; $ok.ExitCode | Should -Be 1; $ok.ComputerName | Should -Be 'web1'; $ok.DurationSeconds | Should -Be 3
            ConvertFrom-WCGzipBase64 $ok.JsonGzip | Should -Be $json
            $plain = ConvertFrom-WCSshOutput -Target 'a' -ExitCode 0 -StdOut "WINCOMPLIANCE-EXIT:0`nWINCOMPLIANCE-JSON-BEGIN`n$json`nWINCOMPLIANCE-JSON-END" -StdErr ''
            $plain.Status | Should -Be 'Completed'; ($plain.Json | ConvertFrom-Json).Tool.Name | Should -Be 'WinCompliance'
            $u = ConvertFrom-WCSshOutput -Target 'a' -ExitCode 255 -StdOut '' -StdErr 'ssh: connect to host a port 22: Connection refused'
            $u.Status | Should -Be 'Unreachable'; $u.Message | Should -Match 'refused'
            (ConvertFrom-WCSshOutput -Target 'a' -ExitCode 1 -StdOut '' -StdErr 'sudo: a password is required').Message | Should -Match 'passwordless sudo'
            $e = ConvertFrom-WCSshOutput -Target 'a' -ExitCode 2 -StdOut "WINCOMPLIANCE-EXIT:2`nWINCOMPLIANCE-ERROR:wincompliance: unknown profile" -StdErr ''
            $e.Status | Should -Be 'Failed'; $e.Message | Should -Match 'unknown profile'
            (ConvertFrom-WCSshOutput -Target 'a' -ExitCode 1 -StdOut "WINCOMPLIANCE-GZIP-BEGIN`nabc" -StdErr '').Status | Should -Be 'Failed'
        }
    }
}

Describe 'Invoke-WCRemoteScan -Transport SSH (transport mocked)' {
    BeforeAll {
        $script:out = Join-Path $TestDrive 'ssh-fleet'
        $text = if ($scan['linux-weak']) { $scan['linux-weak'] | ConvertTo-Json -Depth 12 } else { Invoke-WCScan -Provider (New-WCMockProvider -Path "$fixtures/weak.json") -Now $now | ConvertTo-Json -Depth 12 }
        $bytes = [Text.Encoding]::UTF8.GetBytes($text)
        $ms = [IO.MemoryStream]::new()
        $gz = [IO.Compression.GZipStream]::new($ms, [IO.Compression.CompressionMode]::Compress)
        $gz.Write($bytes, 0, $bytes.Length); $gz.Close()
        $weakJson = [Convert]::ToBase64String($ms.ToArray())
        Mock -ModuleName WinCompliance Invoke-WCSshTransport {
            [pscustomobject]@{ Target = 'root@lnx1:2222'; Status = 'Completed'; ExitCode = 1; JsonGzip = $weakJson; DurationSeconds = 12 }
            [pscustomobject]@{ Target = 'lnx2'; Status = 'Unreachable'; Message = 'Connection timed out'; DurationSeconds = 20 }
            [pscustomobject]@{ Target = 'mac1'; Status = 'Failed'; ExitCode = 2; Message = 'The scan failed on the target: unknown profile'; DurationSeconds = 2 }
        }.GetNewClosure()
        $script:fleet = Invoke-WCRemoteScan -ComputerName 'root@lnx1:2222', 'lnx2', 'mac1' -Transport SSH -SshUser ops -SshKey '~/.ssh/id_ed25519' `
            -SshOption 'StrictHostKeyChecking=accept-new' -Sudo -ProfileName baseline -OutputDirectory $out -Quiet
    }
    It 'passes the SSH settings and a remote command to the transport' {
        Should -Invoke -ModuleName WinCompliance Invoke-WCSshTransport -Times 1 -Exactly -Scope Describe -ParameterFilter {
            $User -eq 'ops' -and $IdentityFile -eq '~/.ssh/id_ed25519' -and $SshOption -contains 'StrictHostKeyChecking=accept-new' -and
            $RemoteCommand -match 'sudo -n' -and $RemoteCommand -match '--profile baseline' -and $Package.Length -gt 1000 -and $Target.Count -eq 3 -and
            $Package[0] -eq 0x1f -and $Package[1] -eq 0x8b
        }
    }
    It 'records each computer by host name with its status' {
        $hosts = @($fleet.Hosts)
        ($hosts | Where-Object Name -EQ 'lnx1').Status | Should -Be 'Completed'
        ($hosts | Where-Object Name -EQ 'lnx2').Status | Should -Be 'Unreachable'
        ($hosts | Where-Object Name -EQ 'mac1').Status | Should -Be 'Failed'
    }
    It 'shows the operating system family in the fleet summary' {
        ($fleet.Hosts | Where-Object Name -EQ 'lnx1').Family | Should -Be $(if (($PSVersionTable.PSEdition -eq 'Desktop' -or $IsWindows)) { 'Windows' } else { 'Linux' })
    }
}

Describe 'SSH scan end to end with a stand-in ssh client' -Skip:(($PSVersionTable.PSEdition -eq 'Desktop' -or $IsWindows)) {
    BeforeAll {
        # The stand-in runs the remote command locally, so everything except the network hop is exercised.
        $script:bin = Join-Path $TestDrive 'bin'
        $null = New-Item -ItemType Directory -Path $bin -Force
        $fake = Join-Path $bin 'ssh'
        Set-Content -LiteralPath $fake -Value "#!/bin/sh`nfor a in `"`$@`"; do last=`$a; done`nexec sh -c `"`$last`"`n" -NoNewline
        & chmod +x $fake
        $script:oldPath = $env:PATH
        $env:PATH = "$bin$([IO.Path]::PathSeparator)$env:PATH"
        $script:fleet = Invoke-WCRemoteScan -ComputerName 'localhost' -Transport SSH -ProfileName baseline -CheckId 'WC-LNX-SSH-*', 'WC-MAC-SYS-00*' `
            -OutputDirectory (Join-Path $TestDrive 'e2e') -HostTimeoutSeconds 600 -Quiet
    }
    AfterAll { $env:PATH = $oldPath }
    It 'unpacks the tool on the target, scans and returns the result' {
        $h = @($fleet.Hosts)[0]
        $h.Status | Should -Be 'Completed' -Because $h.Message
        $h.Family | Should -BeIn 'Linux', 'macOS'
    }
}

Describe 'register-wincompliance-scan.sh and wincompliance-host-scan.sh' -Skip:(($PSVersionTable.PSEdition -eq 'Desktop' -or $IsWindows)) {
    It '<File> is valid POSIX shell' -ForEach @(
        @{ File = 'deploy/register-wincompliance-scan.sh' }, @{ File = 'deploy/wincompliance-host-scan.sh' }
        @{ File = 'unix/wincompliance.sh' }, @{ File = 'unix/remote-scan.sh' }, @{ File = 'unix/lib/run.sh' }
    ) {
        & sh -n (Join-Path $root $File)
        $LASTEXITCODE | Should -Be 0
    }
    It 'delivers a result and a status file from a .tar.gz package' {
        $pkg = Join-Path $TestDrive 'tool.tar.gz'
        $null = New-WCToolPackage -Format TarGz -Path $pkg
        $res = Join-Path $TestDrive 'delivered'
        $out = & sh (Join-Path $root 'deploy/wincompliance-host-scan.sh') --tool $pkg --result-path $res --name pc1 --scan-args '--check WC-LNX-SSH-001,WC-MAC-SYS-001'
        $LASTEXITCODE | Should -BeIn 0, 1 -Because ($out -join ' ')
        Test-Path "$res/pc1.json" | Should -BeTrue
        Test-Path "$res/pc1.html" | Should -BeTrue
        (Get-Content -Raw "$res/pc1.status.json" | ConvertFrom-Json).HostStatus.Status | Should -Be 'Completed'
        @(Import-WCFleetResult -Path $res).Count | Should -Be 1
    }
    It 'prints its usage' {
        $text = & sh (Join-Path $root 'deploy/register-wincompliance-scan.sh') --help
        ($text -join "`n") | Should -Match '--result-path'
    }
}
