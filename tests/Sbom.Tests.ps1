BeforeAll {
    Import-Module (Join-Path (Split-Path -Parent $PSScriptRoot) 'WinCompliance.psd1') -Force
    $script:root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
    $script:fx = Join-Path $PSScriptRoot 'fixtures'
    $script:cli = Join-Path $root 'wincompliance.ps1'
    function Invoke-Cli { param([string[]]$CliArgs) $out = & (Get-Process -Id $PID).Path -NoProfile -File $cli @CliArgs 2>&1; [pscustomobject]@{ Code = $LASTEXITCODE; Out = ($out -join "`n") } }
    function ConvertTo-Gzip([string]$Text) {
        $bytes = [Text.Encoding]::UTF8.GetBytes($Text)
        $ms = [IO.MemoryStream]::new()
        $gz = [IO.Compression.GZipStream]::new($ms, [IO.Compression.CompressionMode]::Compress)
        $gz.Write($bytes, 0, $bytes.Length); $gz.Close()
        [Convert]::ToBase64String($ms.ToArray())
    }
    $script:provider = New-WCMockProvider -Data @{
        os       = @{ ComputerName = 'SRV-SBOM'; Caption = 'Microsoft Windows Server 2022 Standard'; Version = '10.0.20348'; UBR = 2849; ProductType = 3 }
        software = @(
            @{ Name = 'Zabbix Agent 2 (64-bit)'; Version = '7.0.5.0'; Publisher = 'Zabbix SIA'; Architecture = 'x64'; Scope = 'Machine'; InstallLocation = 'C:\Program Files\Zabbix Agent 2\' }
            @{ Name = '7-Zip 24.08 (x64)'; Version = '24.08'; Publisher = 'Igor Pavlov' }
            @{ Name = '7-Zip 24.08 (x64)'; Version = '24.08'; Publisher = 'Igor Pavlov' }
            @{ Name = 'Microsoft SQL Server 2019 (64-bit)'; Version = ''; Publisher = '' }
        )
    }
}

Describe 'SBOM (Windows, PowerShell)' {
    It 'collects the operating system and the installed programs, without duplicates, sorted by name' {
        $inv = Get-WCSoftwareInventory -Provider $provider
        $inv.ComputerName | Should -Be 'SRV-SBOM'
        $inv.OS.Version | Should -Be '10.0.20348.2849'
        @($inv.Components).Count | Should -Be 3
        @($inv.Components)[0].Name | Should -Be '7-Zip 24.08 (x64)'
        @($inv.Components)[2].Name | Should -Be 'Zabbix Agent 2 (64-bit)'
        $inv.SerialNumber | Should -Match '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
    }
    It 'builds a CycloneDX 1.6 document' {
        $bom = New-WCSbom -Provider $provider -Format CycloneDX | ConvertTo-Json -Depth 12 | ConvertFrom-Json
        $bom.bomFormat | Should -Be 'CycloneDX'
        $bom.specVersion | Should -Be '1.6'
        $bom.serialNumber | Should -Match '^urn:uuid:'
        $bom.metadata.component.type | Should -Be 'device'
        $bom.metadata.component.name | Should -Be 'SRV-SBOM'
        $bom.metadata.tools.components[0].name | Should -Be 'WinCompliance'
        @($bom.components).Count | Should -Be 4
        $bom.components[0].type | Should -Be 'operating-system'
        $bom.components[0].version | Should -Be '10.0.20348.2849'
        $z = $bom.components | Where-Object name -Like 'Zabbix*'
        $z.version | Should -Be '7.0.5.0'
        $z.publisher | Should -Be 'Zabbix SIA'
        ($z.properties | Where-Object name -EQ 'wincompliance:install-location').value | Should -Be 'C:\Program Files\Zabbix Agent 2\'
        # properties is always a JSON array, also with a single entry
        $sql = New-WCSbom -Provider $provider -Format CycloneDX | ConvertTo-Json -Depth 12
        $sql | Should -Match '"properties":\s*\[\s*\{\s*"name":\s*"wincompliance:source"'
        $s = $bom.components | Where-Object name -Like 'Microsoft SQL*'
        $s.PSObject.Properties['version'] | Should -BeNullOrEmpty
        $s.PSObject.Properties['publisher'] | Should -BeNullOrEmpty
    }
    It 'builds an SPDX 2.3 document' {
        $doc = New-WCSbom -Provider $provider -Format SPDX | ConvertTo-Json -Depth 12 | ConvertFrom-Json
        $doc.spdxVersion | Should -Be 'SPDX-2.3'
        $doc.dataLicense | Should -Be 'CC0-1.0'
        $doc.documentNamespace | Should -Match '^https://github.com/clbi/ComplianceCheckerCrossPlatform-CCCP/spdx/SRV-SBOM-'
        @($doc.packages).Count | Should -Be 5
        ($doc.packages | Where-Object SPDXID -EQ 'SPDXRef-OperatingSystem').primaryPackagePurpose | Should -Be 'OPERATING_SYSTEM'
        ($doc.packages | Where-Object name -Like 'Zabbix*').supplier | Should -Be 'Organization: Zabbix SIA'
        ($doc.packages | Where-Object name -Like 'Microsoft SQL*').supplier | Should -Be 'NOASSERTION'
        @($doc.relationships | Where-Object relationshipType -EQ 'CONTAINS').Count | Should -Be 4
        @($doc.relationships | Where-Object relationshipType -EQ 'DESCRIBES').Count | Should -Be 1
    }
    It 'writes .cdx.json and .spdx.json files without a byte order mark' {
        $files = @(Export-WCSbom -Provider $provider -Format 'cyclonedx,spdx' -OutputDirectory $TestDrive -BaseName 'srv')
        $files | ForEach-Object { Split-Path -Leaf $_ } | Should -Be @('srv.cdx.json', 'srv.spdx.json')
        foreach ($f in $files) { [IO.File]::ReadAllBytes($f)[0] | Should -Be ([byte][char]'{') }
        { Export-WCSbom -Provider $provider -Format 'pdf' -OutputDirectory $TestDrive } | Should -Throw '*not supported*'
    }
}

Describe 'wincompliance.ps1 sbom' {
    It 'writes a CycloneDX SBOM of a Windows machine description by default' {
        $out = Join-Path $TestDrive 'cli'
        $r = Invoke-Cli @('sbom', '--data', "$fx/weak.json", '--output', $out, '--name', 'weak')
        $r.Code | Should -Be 0 -Because $r.Out
        $r.Out | Should -Match 'SBOM written'
        Test-Path (Join-Path $out 'weak.cdx.json') | Should -BeTrue
        Test-Path (Join-Path $out 'weak.spdx.json') | Should -BeFalse
        $bom = Get-Content -Raw (Join-Path $out 'weak.cdx.json') | ConvertFrom-Json
        $bom.metadata.component.name | Should -Be 'LAPTOP-WEAK'
        @($bom.components | Where-Object name -EQ 'Microsoft Edge').Count | Should -Be 1
    }
    It 'hands a Linux machine description over to the sh engine (package URLs)' {
        $out = Join-Path $TestDrive 'cli-linux'
        $r = Invoke-Cli @('sbom', '--data', "$fx/linux-weak.json", '--format', 'all', '--output', $out, '--name', 'lnx')
        $r.Code | Should -Be 0 -Because $r.Out
        $bom = Get-Content -Raw (Join-Path $out 'lnx.cdx.json') | ConvertFrom-Json
        ($bom.components | Where-Object name -EQ 'openssh-server').purl | Should -Be 'pkg:deb/ubuntu/openssh-server@1:9.6p1-3ubuntu13?distro=ubuntu-24.04'
        (Get-Content -Raw (Join-Path $out 'lnx.spdx.json') | ConvertFrom-Json).spdxVersion | Should -Be 'SPDX-2.3'
    }
}

Describe 'SBOM in fleet scans' {
    It 'finds the SBOM formats in a report format list' {
        InModuleScope WinCompliance { Get-WCSbomFormat -Format @('json,html', 'CDX', 'spdx', 'cyclonedx') } | Should -Be @('cyclonedx', 'spdx')
        InModuleScope WinCompliance { @(Get-WCSbomFormat -Format @('json', 'html')).Count } | Should -Be 0
    }
    It 'asks remote-scan.sh for an SBOM over SSH' {
        $cmd = InModuleScope WinCompliance { New-WCSshRemoteCommand -ScanArguments @('--profile', 'baseline') -SbomFormat @('cyclonedx', 'spdx') }
        $cmd | Should -Match 'unix/remote-scan\.sh --sbom cyclonedx,spdx --profile baseline'
        InModuleScope WinCompliance { New-WCSshRemoteCommand -ScanArguments @('--profile', 'baseline') } | Should -Not -Match '--sbom'
    }
    It 'reads SBOM files from the SSH output and saves them next to the host report' {
        $scan = Invoke-WCScan -Provider (New-WCMockProvider -Path "$fx/weak.json") -NoManual
        $json = $scan | ConvertTo-Json -Depth 12
        $bom = '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}'
        $stdout = @(
            'WINCOMPLIANCE-EXIT:1', 'WINCOMPLIANCE-HOST:lnx1', 'WINCOMPLIANCE-GZIP-BEGIN', (ConvertTo-Gzip $json), 'WINCOMPLIANCE-GZIP-END',
            'WINCOMPLIANCE-SBOM-GZIP-BEGIN:cdx.json', (ConvertTo-Gzip $bom), 'WINCOMPLIANCE-SBOM-END',
            'WINCOMPLIANCE-SBOM-JSON-BEGIN:spdx.json', '{"spdxVersion":"SPDX-2.3"}', 'WINCOMPLIANCE-SBOM-END'
        ) -join "`n"
        $hostDir = Join-Path $TestDrive 'hosts'
        $null = New-Item -ItemType Directory -Path $hostDir -Force
        $rec = InModuleScope WinCompliance -Parameters @{ Out = $stdout; Dir = $hostDir } {
            param($Out, $Dir)
            $r = ConvertFrom-WCSshOutput -Target 'audit@lnx1' -ExitCode 1 -StdOut $Out -StdErr '' -DurationSeconds 2
            @($r.Sbom).Count | Should -Be 2
            Save-WCRemoteResult -Result $r -Target 'lnx1' -HostDirectory $Dir -Format @('json', 'html', 'cyclonedx', 'spdx')
        }
        $rec.Status | Should -Be 'Completed'
        (Get-Content -Raw (Join-Path $hostDir 'lnx1.cdx.json') | ConvertFrom-Json).bomFormat | Should -Be 'CycloneDX'
        (Get-Content -Raw (Join-Path $hostDir 'lnx1.spdx.json') | ConvertFrom-Json).spdxVersion | Should -Be 'SPDX-2.3'
        Test-Path (Join-Path $hostDir 'lnx1.html') | Should -BeTrue
    }
    It 'does not mistake SBOM files on a result share for scan results' {
        $share = Join-Path $TestDrive 'share'
        $null = New-Item -ItemType Directory -Path $share -Force
        $scan = Invoke-WCScan -Provider (New-WCMockProvider -Path "$fx/weak.json") -NoManual
        [IO.File]::WriteAllText((Join-Path $share 'LAPTOP-WEAK.json'), ($scan | ConvertTo-Json -Depth 12))
        $null = Export-WCSbom -Provider (New-WCMockProvider -Path "$fx/weak.json") -Format all -OutputDirectory $share -BaseName 'LAPTOP-WEAK'
        $hosts = @(Import-WCFleetResult -Path $share -WarningVariable w -WarningAction SilentlyContinue)
        $hosts.Count | Should -Be 1
        $hosts[0].Status | Should -Be 'Completed'
        @($w).Count | Should -Be 0
    }
}
