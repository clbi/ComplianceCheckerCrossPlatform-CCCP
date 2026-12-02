BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'WinCompliance.psd1') -Force
    $script:root = Split-Path -Parent $PSScriptRoot
    $script:fixtures = Join-Path $PSScriptRoot 'fixtures'
    $script:now = [datetime]'2026-12-01T12:00:00'
    $script:scan = @{}
    foreach ($n in 'linux-hardened', 'linux-weak', 'macos-hardened', 'macos-weak') {
        $script:scan[$n] = Invoke-WCScan -ProfileName iso27002 -Provider (New-WCMockProvider -Path "$fixtures/$n.json") -Now $now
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

Describe 'Scanning a hardened Linux server' {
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

Describe 'Scanning a weak Linux desktop' {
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

Describe 'Scanning a hardened Mac' {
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

Describe 'Scanning a weak Mac' {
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

Describe 'Unix parsers' {
    It 'parses sshd -T output' {
        InModuleScope WinCompliance {
            $h = ConvertFrom-WCSshdConfig -Lines @('PermitRootLogin no', 'ciphers aes256-gcm@openssh.com', 'Subsystem sftp internal', 'subsystem x y')
            $h.permitrootlogin | Should -Be 'no'
            $h.subsystem | Should -Be 'sftp internal, x y'
        }
    }
    It 'parses Linux and macOS mount tables' {
        InModuleScope WinCompliance {
            $m = @(ConvertFrom-WCMountTable -Lines @('tmpfs /tmp tmpfs rw,nosuid,nodev 0 0', '/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)', '/dev/sdb1 /mnt/my\040disk ext4 rw 0 0'))
            $m[0].Options | Should -Contain 'nosuid'
            $m[1].Target | Should -Be '/'
            $m[1].Options | Should -Contain 'read-only'
            $m[2].Target | Should -Be '/mnt/my disk'
        }
    }
    It 'turns systemctl show output into a service record' {
        InModuleScope WinCompliance {
            $s = ConvertFrom-WCSystemdService -Name 'ssh.service' -Lines @('LoadState=loaded', 'UnitFileState=enabled', 'ActiveState=active')
            $s.Enabled | Should -BeTrue; $s.InUse | Should -BeTrue; $s.Status | Should -Be 'Running'
            $m = ConvertFrom-WCSystemdService -Name 'x.socket' -Lines @('LoadState=masked', 'UnitFileState=masked', 'ActiveState=inactive')
            $m.StartType | Should -Be 'Masked'; $m.InUse | Should -BeFalse
            ConvertFrom-WCSystemdService -Name 'none' -Lines @('LoadState=not-found') | Should -BeNullOrEmpty
        }
    }
    It 'reads config values the way daemons do (last one wins, comments ignored)' {
        InModuleScope WinCompliance {
            Get-WCConfigValue -Lines @('PASS_MAX_DAYS 99999', '# PASS_MAX_DAYS 1', 'PASS_MAX_DAYS   90  # policy') -Key PASS_MAX_DAYS | Should -Be '90'
            Get-WCConfigValue -Lines @('minlen = 14') -Key minlen | Should -Be '14'
            Get-WCConfigValue -Lines @('Storage="persistent"') -Key Storage -Separator '=' | Should -Be 'persistent'
        }
    }
    It 'reads accounts and group members' {
        InModuleScope WinCompliance -Parameters @{ fx = $fixtures } {
            $p = New-WCMockProvider -Path "$fx/linux-weak.json"
            @(Get-WCUnixAccount $p | Where-Object Uid -EQ 0).Name | Should -Be @('root', 'toor')
            @(Get-WCUnixGroupMember $p 'sudo' | ForEach-Object { $_ }) | Should -Contain 'svc'
        }
    }
}

Describe 'Unix test types' {
    BeforeAll {
        $script:p = New-WCMockProvider -Data @{
            os          = @{ Family = 'Linux' }
            sysctl      = @{ 'kernel.randomize_va_space' = '2' }
            fileContent = @{ '/etc/ssh/sshd_config.d/10-a.conf' = 'PermitRootLogin no'; '/etc/ssh/sshd_config.d/20-b.conf' = "X11Forwarding yes`nMaxAuthTries 3" }
            files       = @{ '/etc/shadow' = @{ Mode = '0640'; Owner = 'root'; Group = 'shadow' }; '/etc/passwd' = @{ Mode = '0666'; Owner = 'root'; Group = 'root' } }
            mounts      = @(@{ Target = '/tmp'; FsType = 'tmpfs'; Options = @('rw', 'nosuid', 'nodev') })
            kernelModules = @{ cramfs = @{ InstallDisabled = $true }; usb_storage = @{ Loaded = $true } }
            software    = @(@{ Name = 'openssh-server'; Version = '9.6' })
            commands    = @{ 'mokutil --sb-state' = 'SecureBoot enabled'; 'pgrep -x ARDAgent' = @{ exitCode = 1; output = @() } }
            policies    = @{ chrome = @{ SafeBrowsingProtectionLevel = 1; ExtensionSettings = @{ '*' = @{ installation_mode = 'blocked' } } } }
            preferences = @{ 'com.apple.screensaver' = @{ idleTime = 600 } }
        }
    }
    It '<Name>' -ForEach @(
        @{ Name = 'sysctl matches'; Test = @{ type = 'sysctl'; name = 'kernel.randomize_va_space'; expected = 2 }; Status = 'Pass' }
        @{ Name = 'sysctl missing uses the default'; Test = @{ type = 'sysctl'; name = 'net.ipv4.ip_forward'; expected = 0; onMissing = 'pass' }; Status = 'Pass' }
        @{ Name = 'fileLine finds a line in a wildcard path'; Test = @{ type = 'fileLine'; path = '/etc/ssh/sshd_config.d/*.conf'; pattern = '^X11Forwarding\s+yes'; expected = $false }; Status = 'Fail' }
        @{ Name = 'configValue across files'; Test = @{ type = 'configValue'; path = '/etc/ssh/sshd_config.d/*.conf'; key = 'MaxAuthTries'; operator = 'le'; expected = 4 }; Status = 'Pass' }
        @{ Name = 'filePermission accepts a stricter mode'; Test = @{ type = 'filePermission'; path = '/etc/shadow'; maxMode = '0640'; owner = 'root'; group = @('root', 'shadow') }; Status = 'Pass' }
        @{ Name = 'filePermission rejects a looser mode'; Test = @{ type = 'filePermission'; path = '/etc/passwd'; maxMode = '0644' }; Status = 'Fail' }
        @{ Name = 'filePermission on a missing file'; Test = @{ type = 'filePermission'; path = '/etc/nothing'; maxMode = '0644' }; Status = 'NotApplicable' }
        @{ Name = 'mount options present'; Test = @{ type = 'mount'; target = '/tmp'; options = @('nosuid', 'nodev') }; Status = 'Pass' }
        @{ Name = 'mount option missing'; Test = @{ type = 'mount'; target = '/tmp'; options = @('noexec') }; Status = 'Fail' }
        @{ Name = 'separate mount missing'; Test = @{ type = 'mount'; target = '/var/log'; separate = $true }; Status = 'Fail' }
        @{ Name = 'kernel module disabled'; Test = @{ type = 'kernelModule'; name = 'cramfs' }; Status = 'Pass' }
        @{ Name = 'kernel module loaded'; Test = @{ type = 'kernelModule'; name = 'usb_storage' }; Status = 'Fail' }
        @{ Name = 'kernel module not present'; Test = @{ type = 'kernelModule'; name = 'hfs' }; Status = 'Pass' }
        @{ Name = 'package installed'; Test = @{ type = 'package'; name = '^openssh-server$'; installed = $true }; Status = 'Pass' }
        @{ Name = 'package must not be installed'; Test = @{ type = 'package'; name = '^telnetd$'; installed = $false }; Status = 'Pass' }
        @{ Name = 'command output'; Test = @{ type = 'command'; command = 'mokutil'; arguments = @('--sb-state'); operator = 'match'; expected = 'SecureBoot enabled' }; Status = 'Pass' }
        @{ Name = 'command exit code'; Test = @{ type = 'command'; command = 'pgrep'; arguments = @('-x', 'ARDAgent'); property = 'ExitCode'; expected = 1 }; Status = 'Pass' }
        @{ Name = 'command not available'; Test = @{ type = 'command'; command = 'nothing'; operator = 'match'; expected = 'x'; onMissing = 'notApplicable' }; Status = 'NotApplicable' }
        @{ Name = 'browser policy value'; Test = @{ type = 'browserPolicy'; product = 'chrome'; name = 'SafeBrowsingProtectionLevel'; expected = 1 }; Status = 'Pass' }
        @{ Name = 'browser policy nested value'; Test = @{ type = 'browserPolicy'; product = 'chrome'; name = 'ExtensionSettings/*/installation_mode'; expected = 'blocked' }; Status = 'Pass' }
        @{ Name = 'browser policy missing'; Test = @{ type = 'browserPolicy'; product = 'chrome'; name = 'PasswordManagerEnabled'; expected = $false }; Status = 'Fail' }
        @{ Name = 'macOS preference'; Test = @{ type = 'preference'; domain = 'com.apple.screensaver'; key = 'idleTime'; operator = 'between'; expected = @(1, 900) }; Status = 'Pass' }
    ) {
        (Invoke-WCTest -Test $Test -Provider $p -Context @{ Parameters = @{} }).Status | Should -Be $Status
    }
    It 'reports sshd settings as not applicable when OpenSSH server is missing' {
        $none = New-WCMockProvider -Data @{ os = @{ Family = 'Linux' }; sshd = $null }
        (Invoke-WCTest -Test @{ type = 'sshd'; key = 'permitrootlogin'; expected = 'no' } -Provider $none -Context @{}).Status | Should -Be 'NotApplicable'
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
            $c = New-WCSshRemoteCommand -ScanArguments '--profile', 'baseline' -TimeoutSeconds 600 -Sudo
            $c | Should -BeLike "sh -c '*'"
            $c | Should -Match 'trap "rm -rf \$d" EXIT'
            $c | Should -Match 'sudo -n "\$P" .*Invoke-WCHostScan\.ps1'
            $c | Should -Match '-PassThruJson -ScanArguments "--profile baseline"'
            $c.Substring(7, $c.Length - 8) | Should -Not -Match "'"
            New-WCSshRemoteCommand -ScanArguments @() | Should -Not -Match 'ScanArguments'
        }
    }
    It 'refuses arguments that could break out of the remote shell' {
        InModuleScope WinCompliance {
            { New-WCSshRemoteCommand -ScanArguments '--check', 'x;rm -rf /' } | Should -Throw '*Unsupported character*'
            { New-WCSshRemoteCommand -ScanArguments '--app', "a'b" } | Should -Throw '*Unsupported character*'
            { New-WCSshRemoteCommand -PwshPath '/opt/$(id)/pwsh' } | Should -Throw '*Unsupported character*'
        }
    }
    It 'reads the result line and maps failures to statuses' {
        InModuleScope WinCompliance {
            $ok = ConvertFrom-WCSshOutput -Target 'a' -ExitCode 1 -StdOut "noise`nWINCOMPLIANCE-RESULT:{`"Status`":`"Completed`",`"ExitCode`":1,`"ComputerName`":`"a`"}`n" -StdErr '' -DurationSeconds 3
            $ok.Status | Should -Be 'Completed'; $ok.ExitCode | Should -Be 1; $ok.DurationSeconds | Should -Be 3
            (ConvertFrom-WCSshOutput -Target 'a' -ExitCode 3 -StdOut 'WINCOMPLIANCE-NOPWSH' -StdErr '').Status | Should -Be 'NoPwsh'
            $u = ConvertFrom-WCSshOutput -Target 'a' -ExitCode 255 -StdOut '' -StdErr 'ssh: connect to host a port 22: Connection refused'
            $u.Status | Should -Be 'Unreachable'; $u.Message | Should -Match 'refused'
            (ConvertFrom-WCSshOutput -Target 'a' -ExitCode 1 -StdOut '' -StdErr 'sudo: a password is required').Message | Should -Match 'passwordless sudo'
            (ConvertFrom-WCSshOutput -Target 'a' -ExitCode 1 -StdOut 'WINCOMPLIANCE-RESULT:{bad' -StdErr '').Status | Should -Be 'Failed'
        }
    }
}

Describe 'Invoke-WCRemoteScan -Transport SSH (transport mocked)' {
    BeforeAll {
        $script:out = Join-Path $TestDrive 'ssh-fleet'
        $text = $scan['linux-weak'] | ConvertTo-Json -Depth 12
        $bytes = [Text.Encoding]::UTF8.GetBytes($text)
        $ms = [IO.MemoryStream]::new()
        $gz = [IO.Compression.GZipStream]::new($ms, [IO.Compression.CompressionMode]::Compress)
        $gz.Write($bytes, 0, $bytes.Length); $gz.Close()
        $weakJson = [Convert]::ToBase64String($ms.ToArray())
        Mock -ModuleName WinCompliance Invoke-WCSshTransport {
            [pscustomobject]@{ Target = 'root@lnx1:2222'; Status = 'Completed'; ExitCode = 1; JsonGzip = $weakJson; DurationSeconds = 12 }
            [pscustomobject]@{ Target = 'lnx2'; Status = 'Unreachable'; Message = 'Connection timed out'; DurationSeconds = 20 }
            [pscustomobject]@{ Target = 'mac1'; Status = 'NoPwsh'; ExitCode = 3; Message = 'PowerShell 7 (pwsh) was not found on the target.'; DurationSeconds = 2 }
        }.GetNewClosure()
        $script:fleet = Invoke-WCRemoteScan -ComputerName 'root@lnx1:2222', 'lnx2', 'mac1' -Transport SSH -SshUser ops -SshKey '~/.ssh/id_ed25519' `
            -SshOption 'StrictHostKeyChecking=accept-new' -Sudo -ProfileName baseline -OutputDirectory $out -Quiet
    }
    It 'passes the SSH settings and a remote command to the transport' {
        Should -Invoke -ModuleName WinCompliance Invoke-WCSshTransport -Times 1 -Exactly -Scope Describe -ParameterFilter {
            $User -eq 'ops' -and $IdentityFile -eq '~/.ssh/id_ed25519' -and $SshOption -contains 'StrictHostKeyChecking=accept-new' -and
            $RemoteCommand -match 'sudo -n' -and $RemoteCommand -match '--profile baseline' -and $Package.Length -gt 1000 -and $Target.Count -eq 3
        }
    }
    It 'records each computer by host name with its status' {
        $hosts = @($fleet.Hosts)
        ($hosts | Where-Object Name -EQ 'lnx1').Status | Should -Be 'Completed'
        ($hosts | Where-Object Name -EQ 'lnx2').Status | Should -Be 'Unreachable'
        ($hosts | Where-Object Name -EQ 'mac1').Status | Should -Be 'NoPwsh'
    }
    It 'shows the operating system family in the fleet summary' {
        ($fleet.Hosts | Where-Object Name -EQ 'lnx1').Family | Should -Be 'Linux'
    }
}

Describe 'SSH scan end to end with a stand-in ssh client' -Skip:($IsWindows) {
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

Describe 'register-wincompliance-scan.sh' -Skip:($IsWindows) {
    It 'is valid POSIX shell' {
        & sh -n (Join-Path $root 'deploy/register-wincompliance-scan.sh')
        $LASTEXITCODE | Should -Be 0
    }
    It 'prints its usage' {
        $text = & sh (Join-Path $root 'deploy/register-wincompliance-scan.sh') --help
        ($text -join "`n") | Should -Match '--result-path'
    }
}
