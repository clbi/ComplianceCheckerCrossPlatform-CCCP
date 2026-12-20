BeforeAll {
    Import-Module (Join-Path (Split-Path -Parent $PSScriptRoot) 'WinCompliance.psd1') -Force
    $script:root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
    $script:fx = Join-Path $PSScriptRoot 'fixtures'
    $script:hostScript = Join-Path $root 'deploy/Invoke-WCHostScan.ps1'
    $script:now = [datetime]'2026-12-01T12:00:00'
    $script:weak = Invoke-WCScan -Provider (New-WCMockProvider -Path "$fx/weak.json") -Now $now
    $script:hardened = Invoke-WCScan -Provider (New-WCMockProvider -Path "$fx/hardened.json") -Now $now
    function ConvertTo-Gzip([string]$Text) {
        $bytes = [Text.Encoding]::UTF8.GetBytes($Text)
        $ms = [IO.MemoryStream]::new()
        $gz = [IO.Compression.GZipStream]::new($ms, [IO.Compression.CompressionMode]::Compress)
        $gz.Write($bytes, 0, $bytes.Length); $gz.Close()
        [Convert]::ToBase64String($ms.ToArray())
    }
}

Describe 'Get-WCTargetList' {
    It 'combines names and files, skips comments and duplicates' {
        $txt = Join-Path $TestDrive 'servers.txt'
        Set-Content $txt "# servers`nSRV01`nsrv02  # web`n`nSRV03, srv01"
        $csv = Join-Path $TestDrive 'clients.csv'
        Set-Content $csv "ComputerName,Owner`nPC01,a`nPC02,b`nsrv02,c"
        $list = @(Get-WCTargetList -ComputerName $txt, $csv, 'EXTRA1,extra1')
        $list | Should -Be @('SRV01', 'srv02', 'SRV03', 'PC01', 'PC02', 'EXTRA1')
    }
    It 'accepts DNSHostName columns (AD exports)' {
        $csv = Join-Path $TestDrive 'ad.csv'
        Set-Content $csv "DNSHostName,Enabled`npc1.corp.example,True"
        Get-WCTargetList -ComputerName $csv | Should -Be 'pc1.corp.example'
    }
    It 'fails on a missing list file instead of treating it as a computer name' {
        { Get-WCTargetList -ComputerName (Join-Path $TestDrive 'nope.txt') } | Should -Throw '*not found*'
    }
}

Describe 'New-WCToolPackage' {
    BeforeAll {
        $script:extra = Join-Path $TestDrive 'mycontent'
        New-Item -ItemType Directory -Path (Join-Path $extra 'checks') -Force | Out-Null
        Set-Content (Join-Path $extra 'checks/my.json') '{"checks":[]}'
        $script:prof = Join-Path $TestDrive 'myprofile.json'
        Set-Content $prof '{"name":"mine","levels":["baseline"]}'
        $script:pkg = New-WCToolPackage -ContentPath $extra -ProfileFile $prof -Path (Join-Path $TestDrive 'pkg/tool.zip')
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $z = [IO.Compression.ZipFile]::OpenRead((Join-Path $TestDrive 'pkg/tool.zip'))
        try { $script:names = @($z.Entries.FullName) } finally { $z.Dispose() }
    }
    It 'contains the CLI, module, checks, data and deploy scripts but not tests' {
        foreach ($n in 'wincompliance.ps1', 'WinCompliance.psd1', 'src/Core/Engine.ps1', 'data/iso27002-2022.json', 'profiles/baseline.json', 'deploy/Invoke-WCHostScan.ps1') { $names | Should -Contain $n }
        @($names | Where-Object { $_ -like 'tests/*' -or $_ -like '.git*' }) | Should -BeNullOrEmpty
        @($names | Where-Object { $_ -like 'checks/*' }).Count | Should -BeGreaterThan 5
    }
    It 'uses forward slashes in entry names' { @($names | Where-Object { $_ -match '\\' }) | Should -BeNullOrEmpty }
    It 'bundles extra content and a profile file and points the scan at them' {
        $names | Should -Contain 'content/1/checks/my.json'
        $names | Should -Contain 'content/profile/myprofile.json'
        $pkg.ScanArguments | Should -Be @('--checks-path', 'content/1', '--profile', 'content/profile/myprofile.json')
    }
}

Describe 'ConvertTo-WCScanArgument' {
    It 'builds scan options' {
        $a = InModuleScope WinCompliance { ConvertTo-WCScanArgument -ProfileName baseline -App chrome, edge -Control 8.5 -MinSeverity High -SkipOS }
        $a | Should -Be @('--profile', 'baseline', '--app', 'chrome,edge', '--control', '8.5', '--severity', 'High', '--skip-os')
    }
}

Describe 'Invoke-WCHostScan.ps1 (the script that runs on each computer)' {
    It 'scans with a tool package and returns the JSON result (remote mode)' {
        $pkg = New-WCToolPackage
        $r = & $hostScript -PackageBase64 ([Convert]::ToBase64String($pkg.Bytes)) -ScanArguments '--data', "$fx/weak.json", '--profile', 'baseline' -PassThru
        $r.Status | Should -Be 'Completed'
        $r.ExitCode | Should -Be 1
        $json = & (Get-Module WinCompliance) { param($v) ConvertFrom-WCGzipBase64 $v } $r.JsonGzip
        $scan = $json | ConvertFrom-Json
        $scan.Host.ComputerName | Should -Be 'LAPTOP-WEAK'
        $scan.Scan.Profile | Should -Be 'baseline'
        $r.Output | Should -Not -Match 'ERROR'
    }
    It 'delivers result, HTML and status files to a folder (share mode)' {
        $res = Join-Path $TestDrive 'share'
        $out = & $hostScript -ToolPath $root -ResultPath $res -Name 'PC42' -ScanArguments "--data $fx/hardened.json --now 2026-12-01T12:00:00" -PassThru
        $out.Status | Should -Be 'Completed'
        $out.ExitCode | Should -Be 0
        foreach ($f in 'PC42.json', 'PC42.html', 'PC42.status.json') { Test-Path (Join-Path $res $f) | Should -BeTrue -Because $f }
        @(Get-ChildItem $res -Filter '*.tmp') | Should -BeNullOrEmpty
        (Get-Content (Join-Path $res 'PC42.status.json') -Raw | ConvertFrom-Json).HostStatus.Status | Should -Be 'Completed'
    }
    It 'reports NoPwsh when the given PowerShell path does not exist' {
        $r = & $hostScript -ToolPath $root -PwshPath (Join-Path $TestDrive 'missing/pwsh.exe') -PassThru
        $r.Status | Should -Be 'NoPwsh'
        $r.Message | Should -Match 'not found'
    }
    It 'stops a scan that runs longer than the time limit' {
        $r = & $hostScript -ToolPath $root -ScanArguments '--data', "$fx/weak.json" -TimeoutSeconds 0.05 -PassThru
        $r.Status | Should -Be 'Timeout'
    }
    It 'reports a failed scan with the tool output' {
        $r = & $hostScript -ToolPath $root -ScanArguments '--data', "$fx/weak.json", '--profile', 'does-not-exist' -PassThru
        $r.Status | Should -Be 'Failed'
        $r.ExitCode | Should -Be 2
        $r.Message | Should -Match 'does-not-exist'
    }
    It 'writes a status file when the scan fails' {
        $res = Join-Path $TestDrive 'share-fail'
        $null = & $hostScript -ToolPath $root -ResultPath $res -Name 'PC43' -PwshPath (Join-Path $TestDrive 'nope') -PassThru
        (Get-Content (Join-Path $res 'PC43.status.json') -Raw | ConvertFrom-Json).HostStatus.Status | Should -Be 'NoPwsh'
        Test-Path (Join-Path $res 'PC43.json') | Should -BeFalse
    }
}

Describe 'Invoke-WCRemoteScan (transport mocked)' {
    BeforeAll {
        $script:weakGz = ConvertTo-Gzip ($weak | ConvertTo-Json -Depth 12)
        $script:hardGz = ConvertTo-Gzip ($hardened | ConvertTo-Json -Depth 12)
        Mock -ModuleName WinCompliance Invoke-WCRemoteTransport {
            foreach ($c in $ComputerName) {
                switch -Wildcard ($c) {
                    'WEAK*' { [pscustomobject]@{ Target = $c; ComputerName = $c; Status = 'Completed'; ExitCode = 1; JsonGzip = $script:weakGz; DurationSeconds = 12.5 } }
                    'GOOD*' { [pscustomobject]@{ Target = $c; ComputerName = $c; Status = 'Completed'; ExitCode = 0; JsonGzip = $script:hardGz; DurationSeconds = 10 } }
                    'OLD*' { [pscustomobject]@{ Target = $c; ComputerName = $c; Status = 'NoPwsh'; Message = 'PowerShell 7 (pwsh) was not found.' } }
                    'SLOW*' { [pscustomobject]@{ Target = $c; Status = 'Timeout'; Message = 'No answer within the run time limit.' } }
                    'GONE*' { [pscustomobject]@{ Target = $c; Status = 'Unreachable'; Message = 'WinRM cannot complete the operation.' } }
                    'SILENT*' { }
                }
            }
        }
        $script:out = Join-Path $TestDrive 'remote'
        $script:fleet = Invoke-WCRemoteScan -ComputerName WEAK1, GOOD1, OLD1, SLOW1, GONE1, SILENT1 -ProfileName iso27002 -OutputDirectory $out -Quiet
    }
    It 'sends the host scan script and tool package to every computer' {
        Should -Invoke -ModuleName WinCompliance Invoke-WCRemoteTransport -Times 1 -Exactly -Scope Describe -ParameterFilter {
            $ComputerName.Count -eq 6 -and $ArgumentList[0] -match 'Invoke-WCHostScan|WinCompliance scan' -and $ArgumentList[1].PackageBase64 -and
            ($ArgumentList[1].ScanArguments -join ' ') -eq '--profile iso27002' -and $ArgumentList[1].PassThru
        }
    }
    It 'records a status for every computer' {
        $fleet.Summary.Hosts | Should -Be 6
        $st = @{}; foreach ($h in $fleet.Hosts) { $st[$h.Name] = $h.Status }
        $st.WEAK1 | Should -Be 'Completed'; $st.GOOD1 | Should -Be 'Completed'; $st.OLD1 | Should -Be 'NoPwsh'
        $st.SLOW1 | Should -Be 'Timeout'; $st.GONE1 | Should -Be 'Unreachable'; $st.SILENT1 | Should -Be 'Failed'
    }
    It 'evaluates compliance per computer' {
        ($fleet.Hosts | Where-Object Name -EQ 'WEAK1').Compliant | Should -BeFalse
        ($fleet.Hosts | Where-Object Name -EQ 'GOOD1').Compliant | Should -BeTrue
        $fleet.Summary.Compliant | Should -Be 1
        $fleet.Summary.NonCompliant | Should -Be 1
    }
    It 'writes per-computer reports and the fleet report' {
        foreach ($f in 'hosts/WEAK1.json', 'hosts/WEAK1.html', 'hosts/GOOD1.html', 'fleet-report.html', 'fleet-summary.json', 'fleet-hosts.csv', 'fleet-checks.csv', 'fleet-findings.csv') {
            Test-Path (Join-Path $fleet.OutputDirectory $f) | Should -BeTrue -Because $f
        }
        ($fleet.Hosts | Where-Object Name -EQ 'WEAK1').Report | Should -Be 'hosts/WEAK1.html'
    }
    It 'returns exit code 1 when a computer has findings' { Get-WCFleetExitCode -FleetSummary $fleet | Should -Be 1 }
}

Describe 'Fleet summary' {
    BeforeAll {
        $hosts = @(
            New-WCFleetHost -Name 'A' -Status Completed -ScanResult $weak
            New-WCFleetHost -Name 'B' -Status Completed -ScanResult $hardened
            New-WCFleetHost -Name 'C' -Status Unreachable -Message 'down'
        )
        $script:fs = ConvertTo-WCFleetSummary -Hosts $hosts
    }
    It 'counts computers by collection status' {
        $fs.Summary.ByStatus.Completed | Should -Be 2
        $fs.Summary.ByStatus.Unreachable | Should -Be 1
        $fs.Summary.WithResults | Should -Be 2
    }
    It 'lists failing computers per check, most common first' {
        $c = $fs.Checks | Where-Object Id -EQ 'WC-ACC-001'
        $c.Fail | Should -Be 1
        $c.Pass | Should -Be 1
        $c.FailedHosts | Should -Be @('A')
        $fs.Checks[0].Fail | Should -BeGreaterOrEqual $fs.Checks[-1].Fail
    }
    It 'has one finding row per failed check per computer' {
        @($fs.Findings).Count | Should -Be $weak.Summary.ByStatus.Fail
        @($fs.Findings | Where-Object Computer -NE 'A') | Should -BeNullOrEmpty
    }
    It 'summarises ISO controls across computers' {
        $fs.Controls.Count | Should -Be 93
        ($fs.Controls | Where-Object Id -EQ '8.5').NonCompliantHosts | Should -Contain 'A'
        $fs.Controls[0].Id | Should -Be '5.1'
    }
    It 'averages the scores of scanned computers' {
        $fs.Summary.AverageWeightedScore | Should -Be ([math]::Round(($weak.Summary.WeightedScore + 100) / 2, 1))
    }
    It 'returns exit code 2 when nothing failed but a computer was not scanned' {
        $only = ConvertTo-WCFleetSummary -Hosts @((New-WCFleetHost -Name B -Status Completed -ScanResult $hardened), (New-WCFleetHost -Name C -Status Timeout))
        Get-WCFleetExitCode -FleetSummary $only | Should -Be 2
        Get-WCFleetExitCode -FleetSummary (ConvertTo-WCFleetSummary -Hosts @(New-WCFleetHost -Name B -Status Completed -ScanResult $hardened)) | Should -Be 0
    }
    It 'writes a self-contained fleet HTML report with escaped data' {
        $evil = ConvertTo-WCFleetSummary -Hosts @(New-WCFleetHost -Name '</script><script>alert(1)</script>' -Status Failed -Message '</script>')
        $files = @(Export-WCFleetReport -FleetSummary $evil -OutputDirectory (Join-Path $TestDrive 'evil') -Format html)
        $h = Get-Content $files[0] -Raw
        $h | Should -Match 'const DATA = \{'
        $h | Should -Not -Match '<script[^>]+src='
        ([regex]::Matches($h, '</script>')).Count | Should -Be 1
    }
}

Describe 'Collecting results from a share (merge)' {
    BeforeAll {
        $script:share = Join-Path $TestDrive 'results'
        New-Item -ItemType Directory -Path $share -Force | Out-Null
        $weak | ConvertTo-Json -Depth 12 | Set-Content (Join-Path $share 'LAPTOP-WEAK.json')
        # An older result for the same computer in a sub folder must lose against the newer one.
        $old = $weak | ConvertTo-Json -Depth 12 | ConvertFrom-Json
        $old.Scan.StartedAt = '2026-01-01T08:00:00'; $old.Summary.WeightedScore = 1
        New-Item -ItemType Directory -Path (Join-Path $share 'archive') -Force | Out-Null
        $old | ConvertTo-Json -Depth 12 | Set-Content (Join-Path $share 'archive/LAPTOP-WEAK.json')
        $hardened | ConvertTo-Json -Depth 12 | Set-Content (Join-Path $share 'WS-HARDENED.json')
        # WS-HARDENED failed its latest run after the successful one.
        @{ Tool = @{ Name = 'WinCompliance'; Kind = 'HostStatus' }; HostStatus = @{ ComputerName = 'WS-HARDENED'; Status = 'Timeout'; Message = 'too slow'; FinishedAt = ([datetime]$hardened.Scan.FinishedAt).AddDays(7).ToString('o') } } |
            ConvertTo-Json -Depth 4 | Set-Content (Join-Path $share 'WS-HARDENED.status.json')
        @{ Tool = @{ Name = 'WinCompliance'; Kind = 'HostStatus' }; HostStatus = @{ ComputerName = 'PC-OLDPS'; Status = 'NoPwsh'; Message = 'no pwsh'; FinishedAt = '2026-11-30T10:00:00' } } |
            ConvertTo-Json -Depth 4 | Set-Content (Join-Path $share 'PC-OLDPS.status.json')
        Set-Content (Join-Path $share 'other.json') '{"something":"else"}'
        Set-Content (Join-Path $share 'broken.json') '{not json'
        $script:hosts = @(Import-WCFleetResult -Path $share -ComputerName 'LAPTOP-WEAK', 'pc-missing.corp.example' -WarningAction SilentlyContinue)
    }
    It 'keeps the newest result per computer and ignores unrelated files' {
        $w = $hosts | Where-Object Name -EQ 'LAPTOP-WEAK'
        $w.Status | Should -Be 'Completed'
        $w.ScanResult.Summary.WeightedScore | Should -Be $weak.Summary.WeightedScore
        @($hosts).Count | Should -Be 4
    }
    It 'uses a newer failure status but keeps the last result' {
        $h = $hosts | Where-Object Name -EQ 'WS-HARDENED'
        $h.Status | Should -Be 'Timeout'
        $h.Message | Should -Match 'last successful scan'
        $h.ScanResult | Should -Not -BeNullOrEmpty
        ($hosts | Where-Object Name -EQ 'PC-OLDPS').Status | Should -Be 'NoPwsh'
    }
    It 'reports expected computers without results as missing' {
        ($hosts | Where-Object Name -EQ 'PC-MISSING').Status | Should -Be 'Missing'
    }
    It 'marks old results as stale' {
        $stale = @(Import-WCFleetResult -Path $share -MaxAgeDays 30 -Now ([datetime]$weak.Scan.StartedAt).AddDays(60) -WarningAction SilentlyContinue)
        ($stale | Where-Object Name -EQ 'LAPTOP-WEAK').Status | Should -Be 'Stale'
    }
    It 'builds the fleet report with per-computer HTML reports' {
        $f = Invoke-WCFleetMerge -Path $share -OutputDirectory (Join-Path $TestDrive 'merged') -Quiet -WarningAction SilentlyContinue
        Test-Path (Join-Path $f.OutputDirectory 'fleet-report.html') | Should -BeTrue
        Test-Path (Join-Path $f.OutputDirectory 'hosts/LAPTOP-WEAK.html') | Should -BeTrue
        $f.Summary.Hosts | Should -Be 3
    }
}

Describe 'CLI fleet commands' {
    BeforeAll {
        $script:cli = Join-Path $root 'wincompliance.ps1'
        function Invoke-Cli { param([string[]]$CliArgs) $o = & (Get-Process -Id $PID).Path -NoProfile -File $cli @CliArgs 2>&1; [pscustomobject]@{ Code = $LASTEXITCODE; Out = ($o -join "`n") } }
    }
    It 'merge builds a fleet report and exits 1 when a computer has findings' {
        $share = Join-Path $TestDrive 'cli-share'
        New-Item -ItemType Directory -Path $share -Force | Out-Null
        $weak | ConvertTo-Json -Depth 12 | Set-Content (Join-Path $share 'w.json')
        $r = Invoke-Cli @('merge', '--input', $share, '--output', (Join-Path $TestDrive 'cli-out'))
        $r.Code | Should -Be 1
        $r.Out | Should -Match 'Fleet summary'
        @(Get-ChildItem (Join-Path $TestDrive 'cli-out') -Recurse -Filter 'fleet-report.html').Count | Should -Be 1
    }
    It 'package writes a zip' {
        $r = Invoke-Cli @('package', '--output', (Join-Path $TestDrive 'p.zip'))
        $r.Code | Should -Be 0
        Test-Path (Join-Path $TestDrive 'p.zip') | Should -BeTrue
    }
    It 'remote needs computers' {
        $r = Invoke-Cli @('remote')
        $r.Code | Should -Be 2
        $r.Out | Should -Match '--computers'
    }
    It 'help lists the fleet commands' { (Invoke-Cli @('help')).Out | Should -Match 'remote\s+Scan many computers' }
}

Describe 'Active Directory target lists (targets command)' {
    BeforeAll {
        $script:adNow = [datetime]'2026-12-01T12:00:00Z'
        $script:adRecords = @((Get-Content -Raw -LiteralPath "$fx/ad-computers.json" | ConvertFrom-Json) | ForEach-Object {  # () enumerates the array in 5.1 too
                $h = @{}; foreach ($p in $_.PSObject.Properties) { $h[$p.Name.ToLowerInvariant()] = $p.Value }; $h
            })
        $script:adSearcher = { param($f, $p) $script:lastFilter = $f; $script:adRecords }
        function Get-AD([hashtable]$Extra = @{}) { @(Get-WCADComputer -Searcher $adSearcher -Now $adNow @Extra) }
    }
    It 'returns enabled, recently active computers with an operating system and builds a safe LDAP filter' {
        $all = Get-AD @{ LdapFilter = '(description=*)' }
        $all.Target | Should -Not -Contain 'srv-old01.corp.example'   # inactive since 2025
        $all.Target | Should -Not -Contain 'pc0003.corp.example'      # disabled
        $all.Target | Should -Not -Contain 'sqlclu01.corp.example'    # no operatingSystem (cluster name)
        $all.Target | Should -Contain 'srv-pwd01.corp.example'        # no lastLogonTimestamp, but a recent pwdLastSet
        $all.Target | Should -Contain 'PC0002'                        # no DNS name: falls back to the account name
        $script:lastFilter | Should -Be '(&(objectCategory=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=2))(description=*))'
    }
    It 'classifies servers, clients, domain controllers and platforms' {
        $all = Get-AD
        ($all | Where-Object Target -EQ 'dc01.corp.example').Kind | Should -Be 'DomainController'
        ($all | Where-Object Target -EQ 'srv-app01.corp.example').Kind | Should -Be 'Server'
        ($all | Where-Object Target -EQ 'pc0001.corp.example').Kind | Should -Be 'Client'
        ($all | Where-Object Target -EQ 'lnx-web01.corp.example').Platform | Should -Be 'Linux'
        ($all | Where-Object Target -EQ 'mac-anna.corp.example').Platform | Should -Be 'macOS'
        @(Get-AD @{ Kind = 'Server'; Platform = 'Windows' }).Target | Sort-Object | Should -Be @('dc01.corp.example', 'srv-app01.corp.example', 'srv-pwd01.corp.example', 'test-srv9.corp.example')
        @(Get-AD @{ Kind = 'MemberServer'; Platform = 'Windows' }).Target | Should -Not -Contain 'dc01.corp.example'
        @(Get-AD @{ Kind = 'DomainController' }).Target | Should -Be 'dc01.corp.example'
        @(Get-AD @{ Kind = 'Client'; Platform = 'Windows' }).Target | Sort-Object | Should -Be @('pc0001.corp.example', 'PC0002')
    }
    It 'filters on activity, operating system and name, and counts what it left out' {
        $stats = @{}
        $r = Get-AD @{ ActiveDays = 30; OperatingSystem = '*Server*'; ExcludeOperatingSystem = '*2016*'; ExcludeName = 'TEST*'; Statistics = $stats }
        $r.Target | Sort-Object | Should -Be @('dc01.corp.example', 'srv-app01.corp.example')
        $stats.Name | Should -Be 1
        $stats.Inactive | Should -Be 2    # srv-old01 and PC0002 (last seen 2026-10-20)
        $stats.Disabled | Should -Be 1
        @(Get-AD @{ ActiveDays = 0 }).Target | Should -Contain 'srv-old01.corp.example'
        @(Get-AD @{ IncludeUnknownOS = $true }).Target | Should -Contain 'sqlclu01.corp.example'
    }
    It 'writes .txt lists that Get-WCTargetList reads back, and .csv lists' {
        $txt = Join-Path $TestDrive 'servers.txt'
        $c = Get-AD @{ Kind = 'Server'; Platform = 'Windows' }
        Export-WCTargetFile -Path $txt -Computer $c -Header 'test list'
        (Get-Content $txt)[0] | Should -Be '# test list'
        Get-Content $txt -Raw | Should -Match 'srv-app01\.corp\.example\s+# Windows Server 2019 Datacenter; Server; last seen 2026-11-25'
        @(Get-WCTargetList -ComputerName $txt) | Sort-Object | Should -Be @($c.Target | Sort-Object)
        $csv = Join-Path $TestDrive 'servers.csv'
        Export-WCTargetFile -Path $csv -Computer $c
        @(Import-Csv $csv).ComputerName | Sort-Object | Should -Be @($c.Target | Sort-Object)
        @(Get-WCTargetList -ComputerName $csv).Count | Should -Be $c.Count
    }
    It 'adds AD computers to --ad-searchbase lookups without RSAT' {
        Mock -ModuleName WinCompliance Invoke-WCADSearch { $script:adRecords }
        InModuleScope WinCompliance -Parameters @{ r = $adRecords } { param($r) $script:adRecords = $r }
        $extra = 'extra01'
        $list = @(Get-WCTargetList -ComputerName $extra -SearchBase 'OU=Servers,DC=corp,DC=example')
        $list | Should -Contain 'extra01'
        $list | Should -Contain 'srv-old01.corp.example'   # no activity filter here, as before
        Should -Invoke -ModuleName WinCompliance Invoke-WCADSearch -ParameterFilter { $SearchBase -contains 'OU=Servers,DC=corp,DC=example' }
    }
    It 'targets command writes the list and prints a summary' {
        $out = Join-Path $TestDrive 'cli-servers.txt'
        $env:WINCOMPLIANCE_AD_TEST = "$fx/ad-computers.json"
        try {
            $text = & (Get-Process -Id $PID).Path -NoProfile -File (Join-Path $root 'wincompliance.ps1') targets --kind servers --exclude 'TEST*' --output $out 2>&1 | Out-String
            $LASTEXITCODE | Should -Be 0
            @(Get-WCTargetList -ComputerName $out) | Sort-Object | Should -Be @('dc01.corp.example', 'srv-app01.corp.example', 'srv-pwd01.corp.example')
            $text | Should -Match '3 computer\(s\) written'
            $text | Should -Match '1 inactive'
            & (Get-Process -Id $PID).Path -NoProfile -File (Join-Path $root 'wincompliance.ps1') targets --kind clients --output $out --append | Out-Null
            @(Get-WCTargetList -ComputerName $out) | Should -Contain 'pc0001.corp.example'
            @(Get-WCTargetList -ComputerName $out) | Should -Contain 'dc01.corp.example'
        }
        finally { Remove-Item Env:WINCOMPLIANCE_AD_TEST -ErrorAction SilentlyContinue }
    }
}
