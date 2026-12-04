# Software bill of materials (SBOM) of a Windows computer: "wincompliance.ps1 sbom".
#
# Lists the operating system and every installed program (the same inventory the end-of-life check uses:
# the Uninstall keys of the registry, machine-wide 64- and 32-bit plus the current user) and writes it as
#   CycloneDX 1.6 JSON  <name>.cdx.json   (default; Dependency-Track, Grype, Trivy ...)
#   SPDX 2.3 JSON       <name>.spdx.json
# Read-only. macOS and Linux SBOMs are written by unix/lib/sbom.awk in the same layout.

function Get-WCSoftwareInventory {
    <#
    .SYNOPSIS
    Collects the host, the operating system and the installed software for an SBOM.
    #>
    [CmdletBinding()]
    param($Provider)
    if (-not $Provider) { $Provider = New-WCLocalProvider }
    $os = $Provider.GetOSInfo()
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $items = foreach ($sw in @($Provider.GetInstalledSoftware())) {
        if (-not $sw) { continue }
        $name = ([string](Get-WCValue $sw 'Name')).Trim()
        if (-not $name) { continue }
        $c = [ordered]@{
            Name            = $name
            Version         = ([string](Get-WCValue $sw 'Version')).Trim()
            Publisher       = ([string](Get-WCValue $sw 'Publisher')).Trim()
            Architecture    = [string](Get-WCValue $sw 'Architecture')
            Scope           = [string](Get-WCValue $sw 'Scope')
            InstallLocation = ([string](Get-WCValue $sw 'InstallLocation')).Trim()
            InstallDate     = [string](Get-WCValue $sw 'InstallDate')
            Source          = 'windows-registry'
        }
        # The same product is often registered more than once (machine and user, or by two installers).
        if ($seen.Add(($c.Name, $c.Version, $c.Publisher, $c.Architecture) -join [string][char]1)) { [pscustomobject]$c }
    }
    $version = [string](Get-WCValue $os 'Version')
    $ubr = Get-WCValue $os 'UBR'
    if ($version -and $ubr -and [int]$ubr -gt 0 -and ($version -split '\.').Count -eq 3) { $version = "$version.$ubr" }
    [pscustomobject]@{
        ComputerName = [string](Get-WCValue $os 'ComputerName')
        MachineId    = [string](Get-WCValue $os 'MachineId')
        OS           = [pscustomobject]@{
            Name           = [string](Get-WCValue $os 'Caption')
            Version        = $version
            DisplayVersion = [string](Get-WCValue $os 'DisplayVersion')
            Edition        = [string](Get-WCValue $os 'EditionId')
            Architecture   = [string](Get-WCValue $os 'Architecture')
            Domain         = [string](Get-WCValue $os 'Domain')
        }
        Provider     = [string]$Provider.Name
        Components   = @($items | Sort-Object -Property @{ Expression = { $_.Name.ToLowerInvariant() } }, Version, Architecture)
        Timestamp    = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
        SerialNumber = [guid]::NewGuid().ToString()
    }
}

function ConvertTo-WCCycloneDxProperty {
    param([System.Collections.IDictionary]$Values)
    @(foreach ($k in $Values.Keys) { if ($Values[$k]) { [ordered]@{ name = "wincompliance:$k"; value = [string]$Values[$k] } } })
}

function New-WCSbom {
    <#
    .SYNOPSIS
    Builds an SBOM document (CycloneDX 1.6 or SPDX 2.3) of this computer or of a machine description.
    .DESCRIPTION
    Returns an ordered dictionary ready for ConvertTo-Json. Export-WCSbom writes it to files.
    .EXAMPLE
    New-WCSbom -Format CycloneDX | ConvertTo-Json -Depth 10
    #>
    [CmdletBinding()]
    param($Provider, [ValidateSet('CycloneDX', 'SPDX')][string]$Format = 'CycloneDX', $Inventory)
    if (-not $Inventory) { $Inventory = Get-WCSoftwareInventory -Provider $Provider }
    $inv = $Inventory
    $osName = if ($inv.OS.Name) { $inv.OS.Name } else { 'Microsoft Windows' }
    if ($Format -eq 'SPDX') {
        $safe = $inv.ComputerName -replace '[^A-Za-z0-9.-]', '-'
        $packages = [System.Collections.Generic.List[object]]::new()
        $rels = [System.Collections.Generic.List[object]]::new()
        $packages.Add([ordered]@{ SPDXID = 'SPDXRef-Host'; name = $inv.ComputerName; supplier = 'NOASSERTION'; downloadLocation = 'NOASSERTION'; filesAnalyzed = $false; primaryPackagePurpose = 'DEVICE'; comment = $osName })
        $osPkg = [ordered]@{ SPDXID = 'SPDXRef-OperatingSystem'; name = $osName }
        if ($inv.OS.Version) { $osPkg.versionInfo = $inv.OS.Version }
        $osPkg.supplier = 'Organization: Microsoft Corporation'; $osPkg.downloadLocation = 'NOASSERTION'; $osPkg.filesAnalyzed = $false; $osPkg.primaryPackagePurpose = 'OPERATING_SYSTEM'
        $packages.Add($osPkg)
        $rels.Add([ordered]@{ spdxElementId = 'SPDXRef-DOCUMENT'; relationshipType = 'DESCRIBES'; relatedSpdxElement = 'SPDXRef-Host' })
        $rels.Add([ordered]@{ spdxElementId = 'SPDXRef-Host'; relationshipType = 'CONTAINS'; relatedSpdxElement = 'SPDXRef-OperatingSystem' })
        $n = 0
        foreach ($c in $inv.Components) {
            $n++
            $p = [ordered]@{ SPDXID = "SPDXRef-Package-$n"; name = $c.Name }
            if ($c.Version) { $p.versionInfo = $c.Version }
            $p.supplier = if ($c.Publisher) { "Organization: $($c.Publisher)" } else { 'NOASSERTION' }
            $p.downloadLocation = 'NOASSERTION'; $p.filesAnalyzed = $false; $p.primaryPackagePurpose = 'APPLICATION'
            $notes = @("Source: $($c.Source)")
            if ($c.Architecture) { $notes += "architecture: $($c.Architecture)" }
            if ($c.Scope) { $notes += "scope: $($c.Scope)" }
            if ($c.InstallLocation) { $notes += "location: $($c.InstallLocation)" }
            $p.comment = $notes -join '; '
            $packages.Add($p)
            $rels.Add([ordered]@{ spdxElementId = 'SPDXRef-Host'; relationshipType = 'CONTAINS'; relatedSpdxElement = "SPDXRef-Package-$n" })
        }
        return [ordered]@{
            spdxVersion       = 'SPDX-2.3'
            dataLicense       = 'CC0-1.0'
            SPDXID            = 'SPDXRef-DOCUMENT'
            name              = "$($inv.ComputerName) installed software"
            documentNamespace = "https://github.com/clbi/ComplianceCheckerCrossPlatform-CCCP/spdx/$safe-$($inv.SerialNumber)"
            creationInfo      = [ordered]@{ created = $inv.Timestamp; creators = @("Tool: WinCompliance-$script:WCVersion") }
            packages          = $packages.ToArray()
            relationships     = $rels.ToArray()
        }
    }

    $components = [System.Collections.Generic.List[object]]::new()
    $osComp = [ordered]@{ type = 'operating-system'; 'bom-ref' = 'os'; name = $osName }
    if ($inv.OS.Version) { $osComp.version = $inv.OS.Version }
    $osComp.publisher = 'Microsoft Corporation'
    $osComp.properties = @(ConvertTo-WCCycloneDxProperty ([ordered]@{ family = 'Windows'; 'display-version' = $inv.OS.DisplayVersion; edition = $inv.OS.Edition; architecture = $inv.OS.Architecture }))
    $components.Add($osComp)
    $n = 0
    foreach ($c in $inv.Components) {
        $n++
        $comp = [ordered]@{ type = 'application'; 'bom-ref' = "pkg-$n"; name = $c.Name }
        if ($c.Version) { $comp.version = $c.Version }
        if ($c.Publisher) { $comp.publisher = $c.Publisher }
        $props = @(ConvertTo-WCCycloneDxProperty ([ordered]@{ source = $c.Source; architecture = $c.Architecture; scope = $c.Scope; 'install-location' = $c.InstallLocation; 'install-date' = $c.InstallDate }))
        if ($props.Count) { $comp.properties = $props }
        $components.Add($comp)
    }
    $hostComp = [ordered]@{ type = 'device'; 'bom-ref' = 'host'; name = $inv.ComputerName }
    $hostComp.properties = @(ConvertTo-WCCycloneDxProperty ([ordered]@{ os = $osName; architecture = $inv.OS.Architecture; domain = $inv.OS.Domain; machineId = $inv.MachineId; engine = 'powershell'; provider = $inv.Provider }))
    [ordered]@{
        '$schema'    = 'http://cyclonedx.org/schema/bom-1.6.schema.json'
        bomFormat    = 'CycloneDX'
        specVersion  = '1.6'
        serialNumber = "urn:uuid:$($inv.SerialNumber)"
        version      = 1
        metadata     = [ordered]@{
            timestamp  = $inv.Timestamp
            lifecycles = @([ordered]@{ phase = 'operations' })
            tools      = [ordered]@{ components = @([ordered]@{ type = 'application'; name = 'WinCompliance'; version = $script:WCVersion; externalReferences = @([ordered]@{ type = 'vcs'; url = 'https://github.com/clbi/ComplianceCheckerCrossPlatform-CCCP' }) }) }
            component  = $hostComp
        }
        components   = $components.ToArray()
    }
}

function Export-WCSbom {
    <#
    .SYNOPSIS
    Writes the SBOM of this computer (or a machine description) as CycloneDX and/or SPDX JSON files.
    .DESCRIPTION
    Files: <OutputDirectory>/<BaseName>.cdx.json (CycloneDX 1.6) and <BaseName>.spdx.json (SPDX 2.3), UTF-8
    without a byte order mark. Returns the paths of the written files.
    .EXAMPLE
    Export-WCSbom -Format cyclonedx,spdx -OutputDirectory C:\Reports
    #>
    [CmdletBinding()]
    param($Provider, [string[]]$Format = @('cyclonedx'), [string]$OutputDirectory = (Join-Path (Get-Location) 'reports'), [string]$BaseName, $Inventory)
    if (-not $Inventory) { $Inventory = Get-WCSoftwareInventory -Provider $Provider }
    $formats = @($Format | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim().ToLowerInvariant() -replace '^cdx$', 'cyclonedx' } | Where-Object { $_ })
    if ($formats -contains 'all') { $formats = @('cyclonedx', 'spdx') }
    foreach ($f in $formats) { if ($f -notin 'cyclonedx', 'spdx') { throw "SBOM format '$f' is not supported (use cyclonedx, spdx or all)." } }
    if (-not $BaseName) { $BaseName = 'sbom-{0}-{1}' -f (Get-WCSafeFileName $Inventory.ComputerName), (Get-Date -Format 'yyyyMMdd-HHmmss') }
    if (-not (Test-Path -LiteralPath $OutputDirectory)) { $null = New-Item -ItemType Directory -Path $OutputDirectory -Force }
    foreach ($f in @($formats | Select-Object -Unique)) {
        $kind = if ($f -eq 'spdx') { 'SPDX' } else { 'CycloneDX' }
        $ext = if ($f -eq 'spdx') { 'spdx.json' } else { 'cdx.json' }
        $path = Join-Path $OutputDirectory "$BaseName.$ext"
        Write-WCTextFile -Path $path -Value (New-WCSbom -Inventory $Inventory -Format $kind | ConvertTo-Json -Depth 12)
        $path
    }
}
