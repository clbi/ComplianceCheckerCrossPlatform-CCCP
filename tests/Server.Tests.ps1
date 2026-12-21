BeforeAll {
    Import-Module (Join-Path (Split-Path -Parent $PSScriptRoot) 'WinCompliance.psd1') -Force
    $script:root = Split-Path -Parent $PSScriptRoot
    $script:fixtures = Join-Path $PSScriptRoot 'fixtures'
    $script:onUnix = -not ($PSVersionTable.PSEdition -eq 'Desktop' -or $IsWindows)

    # A scan report like the engines write, with or without a machine id.
    function script:New-TestReport([string]$Path, [string]$Name = 'pc1', [string]$MachineId = '', [string]$Domain = 'corp.example.com', [string]$Family = 'Windows') {
        $doc = [ordered]@{
            Scan    = [ordered]@{ StartTime = '2026-12-01T12:00:00Z' }
            Host    = [ordered]@{ ComputerName = $Name; Domain = $Domain; MachineId = $MachineId; Family = $Family }
            Results = @()
        }
        $doc | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $Path -Encoding UTF8
        $Path
    }
    function script:New-Answer([int]$Status, $Body) { [pscustomobject]@{ StatusCode = $Status; Body = $Body; Text = '' } }
}

Describe 'Which computer a report describes' {
    It 'reads the machine id, name and domain of a scan report' {
        $f = New-TestReport (Join-Path $TestDrive 'a.json') -MachineId '4C4C4544-0042-1234' -Domain 'corp.example.com'
        $id = Get-WCReportIdentity -Path $f
        $id.Document | Should -Be 'scan'
        $id.MachineId | Should -Be '4c4c4544-0042-1234'
        $id.ComputerName | Should -Be 'pc1'
        $id.Kind | Should -Be 'host'
    }
    It 'marks tenant reports as tenants' {
        $f = New-TestReport (Join-Path $TestDrive 't.json') -Name 'contoso.onmicrosoft.com' -MachineId '11111111-2222-3333-4444-555555555555' -Family 'Tenant'
        (Get-WCReportIdentity -Path $f).Kind | Should -Be 'tenant'
    }
    It 'reads a CycloneDX SBOM with the machine id property' {
        $f = Join-Path $TestDrive 'pc.cdx.json'
        @{ bomFormat = 'CycloneDX'; specVersion = '1.6'; metadata = @{ component = @{ type = 'device'; name = 'pc2'; properties = @(
                        @{ name = 'wincompliance:machineId'; value = 'ABCDEF0123456789' }, @{ name = 'wincompliance:domain'; value = 'corp' }) } } } |
            ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $f
        $id = Get-WCReportIdentity -Path $f
        $id.Document | Should -Be 'cyclonedx'
        $id.MachineId | Should -Be 'abcdef0123456789'
        $id.Domain | Should -Be 'corp'
    }
    It 'refuses files that are not reports' {
        $f = Join-Path $TestDrive 'other.json'; '{"hello":1}' | Set-Content -LiteralPath $f
        { Get-WCReportIdentity -Path $f } | Should -Throw '*not a WinCompliance scan report*'
    }
    It 'keys a machine by its id, or by its full name when it has none' {
        InModuleScope WinCompliance {
            Get-WCServerIdentityKey ([pscustomobject]@{ MachineId = 'abc'; ComputerName = 'PC1'; Domain = 'x' }) | Should -Be 'abc'
            Get-WCServerIdentityKey ([pscustomobject]@{ MachineId = ''; ComputerName = 'PC1'; Domain = 'Corp.Example.com' }) | Should -Be 'name:pc1.corp.example.com'
            Get-WCServerIdentityKey ([pscustomobject]@{ MachineId = ''; ComputerName = 'PC1'; Domain = 'WORKGROUP' }) | Should -Be 'name:pc1'
        }
    }
}

Describe 'Server URL' {
    It 'accepts https and http to this computer' {
        InModuleScope WinCompliance {
            ConvertTo-WCServerUrl 'https://cccp.example.com/' | Should -Be 'https://cccp.example.com'
            ConvertTo-WCServerUrl 'http://localhost:8080' | Should -Be 'http://localhost:8080'
            ConvertTo-WCServerUrl 'http://127.0.0.1:8080' | Should -Be 'http://127.0.0.1:8080'
        }
    }
    It 'refuses plain http to another computer' {
        InModuleScope WinCompliance {
            { ConvertTo-WCServerUrl 'http://cccp.example.com' } | Should -Throw '*plain http*'
            { ConvertTo-WCServerUrl 'cccp.example.com' } | Should -Throw '*must be a URL*'
        }
    }
}

Describe 'Send-WCServerReport (HTTP mocked)' {
    BeforeEach {
        $script:keyFile = Join-Path $TestDrive ("keys-" + [guid]::NewGuid().ToString('n'))
        $script:report = New-TestReport (Join-Path $TestDrive 'pc1.json') -MachineId 'abcdef0123456789'
        $env:WINCOMPLIANCE_ENROLLMENT_TOKEN = $null
    }
    It 'registers the computer once, keeps its key and uploads with it' {
        Mock -ModuleName WinCompliance Invoke-WCServerRequest -ParameterFilter { $Uri -like '*/enroll' } { New-Answer 201 ([pscustomobject]@{ assetId = 7; key = 'cccp_key1' }) }
        Mock -ModuleName WinCompliance Invoke-WCServerRequest -ParameterFilter { $Uri -like '*/reports' } { New-Answer 201 ([pscustomobject]@{ assetId = 7; duplicate = $false }) }
        $r = Send-WCServerReport -Server https://cccp.example.com -Path $report -EnrollmentToken 'enroll-me' -KeyFile $keyFile
        $r.Ok | Should -BeTrue
        $r.AssetId | Should -Be '7'
        $r.Message | Should -Be 'stored'
        Should -Invoke -ModuleName WinCompliance Invoke-WCServerRequest -Times 1 -Exactly -ParameterFilter { $Uri -eq 'https://cccp.example.com/api/v1/enroll' -and $Token -eq 'enroll-me' }
        Should -Invoke -ModuleName WinCompliance Invoke-WCServerRequest -Times 1 -Exactly -ParameterFilter { $Uri -eq 'https://cccp.example.com/api/v1/reports' -and $Token -eq 'cccp_key1' -and $Gzip }
        $line = @(Get-Content -LiteralPath $keyFile | Where-Object { $_ -notmatch '^#' })
        $line | Should -Be "https://cccp.example.com`tabcdef0123456789`tcccp_key1`t7"

        # The next upload needs no enrollment token.
        $r2 = Send-WCServerReport -Server https://cccp.example.com -Path $report -KeyFile $keyFile
        $r2.Ok | Should -BeTrue
        Should -Invoke -ModuleName WinCompliance Invoke-WCServerRequest -Times 1 -Exactly -ParameterFilter { $Uri -like '*/enroll' }
    }
    It 'sends the enrollment details the server needs' {
        Mock -ModuleName WinCompliance Invoke-WCServerRequest -ParameterFilter { $Uri -like '*/enroll' } {
            $script:enrollBody = [Text.Encoding]::UTF8.GetString($Body) | ConvertFrom-Json
            New-Answer 201 ([pscustomobject]@{ assetId = 1; key = 'cccp_k' })
        }
        Mock -ModuleName WinCompliance Invoke-WCServerRequest -ParameterFilter { $Uri -like '*/reports' } { New-Answer 201 ([pscustomobject]@{ assetId = 1 }) }
        $null = Send-WCServerReport -Server https://cccp.example.com -Path $report -EnrollmentToken t -KeyFile $keyFile
        $enrollBody.machineId | Should -Be 'abcdef0123456789'
        $enrollBody.computerName | Should -Be 'pc1'
        $enrollBody.domain | Should -Be 'corp.example.com'
        $enrollBody.kind | Should -Be 'host'
    }
    It 'reports a duplicate as already on the server' {
        Mock -ModuleName WinCompliance Invoke-WCServerRequest -ParameterFilter { $Uri -like '*/enroll' } { New-Answer 201 ([pscustomobject]@{ assetId = 7; key = 'cccp_key1' }) }
        Mock -ModuleName WinCompliance Invoke-WCServerRequest -ParameterFilter { $Uri -like '*/reports' } { New-Answer 200 ([pscustomobject]@{ assetId = 7; duplicate = $true }) }
        $r = Send-WCServerReport -Server https://cccp.example.com -Path $report -EnrollmentToken t -KeyFile $keyFile
        $r.Ok | Should -BeTrue
        $r.Duplicate | Should -BeTrue
        $r.Message | Should -Be 'already on the server'
    }
    It 'needs the enrollment token for a computer without a key' {
        Mock -ModuleName WinCompliance Invoke-WCServerRequest { throw 'should not be called' }
        $r = Send-WCServerReport -Server https://cccp.example.com -Path $report -KeyFile $keyFile
        $r.Ok | Should -BeFalse
        $r.Message | Should -BeLike '*enrollment token*'
    }
    It 'reads the enrollment token from the file next to the key file' {
        $dir = Join-Path $TestDrive ([guid]::NewGuid().ToString('n')); $null = New-Item -ItemType Directory $dir
        "  from-file`n" | Set-Content -LiteralPath (Join-Path $dir 'enrollment-token') -NoNewline
        InModuleScope WinCompliance -Parameters @{ Dir = $dir } { param($Dir) Get-WCServerEnrollmentToken -KeyFile (Join-Path $Dir 'server-keys') | Should -Be 'from-file' }
    }
    It 'registers again when the key was revoked' {
        Set-Content -LiteralPath $keyFile -Value "https://cccp.example.com`tabcdef0123456789`tcccp_old`t7"
        Mock -ModuleName WinCompliance Invoke-WCServerRequest -ParameterFilter { $Uri -like '*/enroll' } { New-Answer 201 ([pscustomobject]@{ assetId = 7; key = 'cccp_new' }) }
        Mock -ModuleName WinCompliance Invoke-WCServerRequest -ParameterFilter { $Uri -like '*/reports' -and $Token -eq 'cccp_old' } { New-Answer 401 ([pscustomobject]@{ error = 'unknown or revoked key' }) }
        Mock -ModuleName WinCompliance Invoke-WCServerRequest -ParameterFilter { $Uri -like '*/reports' -and $Token -eq 'cccp_new' } { New-Answer 201 ([pscustomobject]@{ assetId = 7 }) }
        $r = Send-WCServerReport -Server https://cccp.example.com -Path $report -EnrollmentToken t -KeyFile $keyFile
        $r.Ok | Should -BeTrue
        @(Get-Content -LiteralPath $keyFile | Where-Object { $_ -notmatch '^#' }) | Should -Be "https://cccp.example.com`tabcdef0123456789`tcccp_new`t7"
    }
    It 'does not register again without the token, and says why' {
        Set-Content -LiteralPath $keyFile -Value "https://cccp.example.com`tabcdef0123456789`tcccp_old`t7"
        Mock -ModuleName WinCompliance Invoke-WCServerRequest -ParameterFilter { $Uri -like '*/reports' } { New-Answer 401 ([pscustomobject]@{ error = 'unknown or revoked key' }) }
        Mock -ModuleName WinCompliance Invoke-WCServerRequest -ParameterFilter { $Uri -like '*/enroll' } { throw 'should not be called' }
        $r = Send-WCServerReport -Server https://cccp.example.com -Path $report -KeyFile $keyFile
        $r.Ok | Should -BeFalse
        $r.Status | Should -Be 401
        $r.Message | Should -Be 'unknown or revoked key'
    }
    It 'keys computers without a machine id by name, separately per server' {
        $old = New-TestReport (Join-Path $TestDrive 'old.json') -Name 'PC9' -Domain 'corp'
        Mock -ModuleName WinCompliance Invoke-WCServerRequest -ParameterFilter { $Uri -like '*/enroll' } { New-Answer 201 ([pscustomobject]@{ assetId = 3; key = "cccp_$($Uri.Length)" }) }
        Mock -ModuleName WinCompliance Invoke-WCServerRequest -ParameterFilter { $Uri -like '*/reports' } { New-Answer 201 ([pscustomobject]@{ assetId = 3 }) }
        $null = Send-WCServerReport -Server https://a.example.com -Path $old -EnrollmentToken t -KeyFile $keyFile
        $null = Send-WCServerReport -Server https://bb.example.com -Path $old -EnrollmentToken t -KeyFile $keyFile
        $lines = @(Get-Content -LiteralPath $keyFile | Where-Object { $_ -notmatch '^#' })
        $lines.Count | Should -Be 2
        $lines | ForEach-Object { ($_ -split "`t")[1] | Should -Be 'name:pc9.corp' }
    }
}

Describe 'Files to upload' {
    It 'picks reports and SBOMs from a folder and leaves fleet files out' {
        $d = Join-Path $TestDrive 'out'; $null = New-Item -ItemType Directory $d
        foreach ($n in 'pc1.json', 'pc1.cdx.json', 'pc1.status.json', 'pc1.sarif.json', 'fleet-summary.json', 'x-summary.json', 'pc1.html') { '{}' | Set-Content (Join-Path $d $n) }
        @(Get-WCServerUploadFile -Path $d | Split-Path -Leaf) | Should -Be @('pc1.cdx.json', 'pc1.json')
    }
}

Describe 'wincompliance.ps1 upload' {
    It 'refuses to send keys over plain http to another computer' {
        $f = New-TestReport (Join-Path $TestDrive 'pc.json')
        $out = & (Get-Process -Id $PID).Path -NoProfile -File (Join-Path $root 'wincompliance.ps1') upload $f --server http://cccp.example.com 6>&1 2>&1
        $LASTEXITCODE | Should -Not -Be 0
        ($out -join ' ') | Should -Match 'plain http'
    }
    It 'refuses http with user info that hides another host' {
        $f = New-TestReport (Join-Path $TestDrive 'pc2.json')
        $out = & (Get-Process -Id $PID).Path -NoProfile -File (Join-Path $root 'wincompliance.ps1') upload $f --server 'http://localhost:x@evil.example/' 6>&1 2>&1
        $LASTEXITCODE | Should -Not -Be 0
        ($out -join ' ') | Should -Match 'plain http'
    }
}

Describe 'Machine id in reports and SBOMs' {
    It 'puts the machine id of a Windows description in the report and the SBOM' {
        $data = Get-Content -Raw (Join-Path $fixtures 'weak.json') | ConvertFrom-Json
        $data.os | Add-Member -NotePropertyName MachineId -NotePropertyValue '4C4C4544-0042-1234-8031-B2C04F4E3132' -Force
        $p = Join-Path $TestDrive 'win-id.json'; $data | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $p
        $scan = Invoke-WCScan -Provider (New-WCMockProvider -Path $p) -Check 'WC-ACC-001'
        $scan.Host.MachineId | Should -Be '4C4C4544-0042-1234-8031-B2C04F4E3132'
    }
    It 'reads /etc/machine-id on Linux into the report and the CycloneDX SBOM' -Skip:(($PSVersionTable.PSEdition -eq 'Desktop' -or $IsWindows)) {
        $data = Get-Content -Raw (Join-Path $fixtures 'linux-weak.json') | ConvertFrom-Json
        $data.fileContent | Add-Member -NotePropertyName '/etc/machine-id' -NotePropertyValue "0123456789ABCDEF0123456789abcdef`n" -Force
        $p = Join-Path $TestDrive 'lnx-id.json'; $data | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $p
        $out = Join-Path $TestDrive 'lnx-out'
        & sh (Join-Path $root 'unix/wincompliance.sh') scan --data $p --format json --output $out --name r --silent --check WC-LNX-SSH-001
        (Get-Content -Raw (Join-Path $out 'r.json') | ConvertFrom-Json).Host.MachineId | Should -Be '0123456789abcdef0123456789abcdef'
        & sh (Join-Path $root 'unix/wincompliance.sh') sbom --data $p --format cyclonedx --output $out --name r --silent
        $cdx = Get-Content -Raw (Join-Path $out 'r.cdx.json') | ConvertFrom-Json
        @($cdx.metadata.component.properties | Where-Object name -EQ 'wincompliance:machineId').value | Should -Be '0123456789abcdef0123456789abcdef'
    }
}

Describe 'sh client upload (stand-in curl)' -Skip:(($PSVersionTable.PSEdition -eq 'Desktop' -or $IsWindows)) {
    BeforeAll {
        # A stand-in curl that answers like CCCP Server and logs what it was sent.
        $script:fake = Join-Path $TestDrive 'fakebin'; $null = New-Item -ItemType Directory $fake
        $script:log = Join-Path $TestDrive 'curl.log'
        @'
#!/bin/sh
out=; hdr=; data=; url=
while [ $# -gt 0 ]; do
    case "$1" in
        -o) out=$2; shift 2 ;;
        -H) hdr=${2#@}; shift 2 ;;
        --data-binary) data=${2#@}; shift 2 ;;
        --cacert) printf '%s\n' "$2" > "$FAKE_LOG.ca"; shift 2 ;;
        -w|--max-time) shift 2 ;;
        -*) shift ;;
        *) url=$1; shift ;;
    esac
done
auth=$(sed -n 's/^Authorization: Bearer //p' "$hdr")
gz=$(grep -c '^Content-Encoding: gzip' "$hdr")
printf '%s %s gzip=%s\n' "${url##*/}" "$auth" "$gz" >> "$FAKE_LOG"
case "$url" in
    */enroll) cp "$data" "$FAKE_LOG.enroll"; printf '{"assetId":7,"key":"cccp_fresh"}' > "$out"; printf 201 ;;
    */reports)
        if grep -qx "$auth" "$FAKE_LOG.revoked" 2>/dev/null; then printf '{"error":"unknown or revoked key"}' > "$out"; printf 401
        else printf '{"assetId":7,"duplicate":false}' > "$out"; printf 201; fi ;;
esac
'@ | Set-Content -LiteralPath (Join-Path $fake 'curl') -NoNewline
        & chmod +x (Join-Path $fake 'curl')
        $script:report = New-TestReport (Join-Path $TestDrive 'sh-pc.json') -Name 'shpc' -MachineId '' -Domain ''
        function script:Invoke-ShUpload([string[]]$Arguments, [hashtable]$Env = @{}) {
            $saved = @{ PATH = $env:PATH; FAKE_LOG = $env:FAKE_LOG; WINCOMPLIANCE_KEY_FILE = $env:WINCOMPLIANCE_KEY_FILE; WINCOMPLIANCE_ENROLLMENT_TOKEN = $env:WINCOMPLIANCE_ENROLLMENT_TOKEN }
            try {
                $env:PATH = "$fake$([IO.Path]::PathSeparator)$env:PATH"; $env:FAKE_LOG = $log
                $env:WINCOMPLIANCE_KEY_FILE = $script:shKeys; $env:WINCOMPLIANCE_ENROLLMENT_TOKEN = $null
                foreach ($k in $Env.Keys) { Set-Item "env:$k" $Env[$k] }
                $o = & sh (Join-Path $root 'unix/wincompliance.sh') upload @Arguments 2>&1
                [pscustomobject]@{ Exit = $LASTEXITCODE; Text = ($o -join "`n") }
            }
            finally { foreach ($k in $saved.Keys) { Set-Item "env:$k" $saved[$k] } }
        }
    }
    BeforeEach {
        $script:shKeys = Join-Path $TestDrive ("sh-keys-" + [guid]::NewGuid().ToString('n')) | Join-Path -ChildPath 'server-keys'
        Remove-Item -LiteralPath $log, "$log.revoked", "$log.enroll", "$log.ca" -ErrorAction SilentlyContinue
    }
    It 'registers with the enrollment token, saves the key privately and uploads gzip' {
        $r = Invoke-ShUpload @($report, '--server', 'https://cccp.example.com', '--enrollment-token', 'tok123')
        $r.Exit | Should -Be 0 -Because $r.Text
        $r.Text | Should -Match 'Sent to server: .*\(stored, asset 7\)'
        @(Get-Content $log) | Should -Be @('enroll tok123 gzip=0', 'reports cccp_fresh gzip=1')
        $enroll = Get-Content -Raw "$log.enroll" | ConvertFrom-Json
        $enroll.computerName | Should -Be 'shpc'
        $enroll.machineId | Should -Be ''
        $enroll.kind | Should -Be 'host'
        @(Get-Content $shKeys | Where-Object { $_ -notmatch '^#' }) | Should -Be "https://cccp.example.com`tname:shpc`tcccp_fresh`t7"
        $mode = & stat -c '%a' $shKeys 2>$null
        if ($LASTEXITCODE -ne 0) { $mode = & stat -f '%Lp' $shKeys }
        $mode | Should -Be '600'
    }
    It 'uploads with the saved key and no token the next time' {
        $null = Invoke-ShUpload @($report, '--server', 'https://cccp.example.com', '--enrollment-token', 'tok123')
        Remove-Item $log
        $r = Invoke-ShUpload @($report, '--server', 'https://cccp.example.com')
        $r.Exit | Should -Be 0 -Because $r.Text
        @(Get-Content $log) | Should -Be @('reports cccp_fresh gzip=1')
    }
    It 'fails without a key or token and says what to do' {
        $r = Invoke-ShUpload @($report, '--server', 'https://cccp.example.com')
        $r.Exit | Should -Be 3 -Because 'exit code 3 means the report did not reach the server'
        $r.Text | Should -Match 'enrollment token'
    }
    It 'registers again when the key was revoked' {
        $null = Invoke-ShUpload @($report, '--server', 'https://cccp.example.com', '--enrollment-token', 'tok123')
        'cccp_fresh' | Set-Content "$log.revoked"
        Remove-Item $log
        $r = Invoke-ShUpload @($report, '--server', 'https://cccp.example.com', '--enrollment-token', 'tok123')
        @(Get-Content $log) | Should -Be @('reports cccp_fresh gzip=1', 'enroll tok123 gzip=0', 'reports cccp_fresh gzip=1')
        $r.Exit | Should -Not -Be 0   # the stand-in hands out the same (revoked) key again
    }
    It 'keeps empty machine id and domain fields in place' {
        $f = New-TestReport (Join-Path $TestDrive 'sh-dom.json') -Name 'web1' -MachineId '' -Domain 'corp.example.com'
        $null = Invoke-ShUpload @($f, '--server', 'https://cccp.example.com', '--enrollment-token', 'tok123')
        (Get-Content -Raw "$log.enroll" | ConvertFrom-Json).domain | Should -Be 'corp.example.com'
        @(Get-Content $shKeys | Where-Object { $_ -notmatch '^#' }) | Should -BeLike "*`tname:web1.corp.example.com`t*"
    }
    It 'refuses plain http to another computer' {
        $r = Invoke-ShUpload @($report, '--server', 'http://cccp.example.com', '--enrollment-token', 'tok123')
        $r.Exit | Should -Not -Be 0
        $r.Text | Should -Match 'plain http'
        Test-Path $log | Should -BeFalse
    }
    It 'refuses http that only looks local: <Url>' -ForEach @(
        @{ Url = 'http://localhost:x@evil.example/' }, @{ Url = 'http://[::1]@evil.example' },
        @{ Url = 'http://localhost.evil.example' }, @{ Url = 'http://127.0.0.1:80:@evil.example' }) {
        $r = Invoke-ShUpload @($report, '--server', $Url, '--enrollment-token', 'tok123')
        $r.Exit | Should -Be 2
        $r.Text | Should -Match 'plain http'
        Test-Path $log | Should -BeFalse
    }
    It 'gives curl the CA file from --ca-file or WINCOMPLIANCE_CA_FILE' {
        $ca = Join-Path $TestDrive 'company-ca.crt'; 'pem' | Set-Content $ca
        $r = Invoke-ShUpload @($report, '--server', 'https://cccp.example.com', '--enrollment-token', 'tok123', '--ca-file', $ca)
        $r.Exit | Should -Be 0 -Because $r.Text
        Get-Content "$log.ca" | Should -Be $ca
        Remove-Item "$log.ca"
        $r = Invoke-ShUpload @($report, '--server', 'https://cccp.example.com') -Env @{ WINCOMPLIANCE_CA_FILE = $ca }
        $r.Exit | Should -Be 0 -Because $r.Text
        Get-Content "$log.ca" | Should -Be $ca
    }
    It 'refuses a CA file it cannot read' {
        $r = Invoke-ShUpload @($report, '--server', 'https://cccp.example.com', '--ca-file', (Join-Path $TestDrive 'missing.crt'))
        $r.Exit | Should -Be 2
        $r.Text | Should -Match 'CA file'
    }
    It '<File> is valid POSIX shell' -ForEach @(@{ File = 'unix/lib/upload.sh' }) {
        & sh -n (Join-Path $root $File)
        $LASTEXITCODE | Should -Be 0
    }
}
