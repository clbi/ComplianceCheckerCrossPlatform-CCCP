# Target lists and the tool package that is sent to remote computers.

function Get-WCTargetList {
    <#
    .SYNOPSIS
    Builds a de-duplicated list of computer names from names, text/CSV files and Active Directory.
    .DESCRIPTION
    -ComputerName accepts names and file paths. A text file has one name per line ('#' starts a comment).
    A CSV file needs a ComputerName, DNSHostName, Name or Computer column. -SearchBase / -LdapFilter query
    Active Directory (needs the ActiveDirectory module from RSAT) and return enabled computer accounts.
    .EXAMPLE
    Get-WCTargetList -ComputerName servers.txt, extra01
    .EXAMPLE
    Get-WCTargetList -SearchBase 'OU=Servers,DC=corp,DC=example' -LdapFilter '(operatingSystem=*Server*)'
    #>
    [CmdletBinding()]
    param([string[]]$ComputerName, [string]$SearchBase, [string]$LdapFilter)
    $names = [System.Collections.Generic.List[string]]::new()
    foreach ($entry in @($ComputerName | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
        $file = $entry.TrimStart('@')
        if ((Test-Path -LiteralPath $file -PathType Leaf)) {
            if ($file -match '\.csv$') {
                foreach ($row in Import-Csv -LiteralPath $file) {
                    $col = @('ComputerName', 'DNSHostName', 'Name', 'Computer', 'Host') | Where-Object { $row.PSObject.Properties[$_] -and $row.$_ } | Select-Object -First 1
                    if (-not $col) { throw "CSV file '$file' needs a ComputerName, DNSHostName, Name or Computer column." }
                    $names.Add($row.$col.Trim())
                }
            }
            else {
                foreach ($line in Get-Content -LiteralPath $file) {
                    $l = ($line -replace '#.*$', '').Trim()
                    if ($l) { foreach ($n in $l -split '[,;\s]+') { if ($n) { $names.Add($n) } } }
                }
            }
        }
        elseif ($entry -match '[\\/]|\.(txt|csv|list)$') { throw "Computer list file not found: $entry" }
        else { $names.Add($entry) }
    }
    if ($SearchBase -or $LdapFilter) {
        if (-not (Get-Command Get-ADComputer -ErrorAction SilentlyContinue)) {
            throw 'Active Directory lookup needs the ActiveDirectory module (RSAT: "Add-WindowsCapability -Online -Name Rsat.ActiveDirectory*").'
        }
        $filter = '(&(objectCategory=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=2))' + $LdapFilter + ')'
        $adArgs = @{ LDAPFilter = $filter; Properties = 'DNSHostName' }
        if ($SearchBase) { $adArgs.SearchBase = $SearchBase }
        foreach ($c in Get-ADComputer @adArgs) { $names.Add($(if ($c.DNSHostName) { $c.DNSHostName } else { $c.Name })) }
    }
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($n in $names) { if ($seen.Add($n)) { $n } }
}

function New-WCToolPackage {
    <#
    .SYNOPSIS
    Creates a .zip with what a target needs to run a scan (CLI, module, checks, apps, profiles, data).
    .DESCRIPTION
    Extra content folders (--checks-path) are added under content/1, content/2 ... and a custom profile file
    under content/profile/. Returns the zip bytes plus the scan arguments that point to the packaged copies.
    deploy/ is included so the same zip can be used for file shares, GPO and Intune. Tests, docs and git
    metadata are not included.
    #>
    [CmdletBinding()]
    param([string[]]$ContentPath, [string]$ProfileFile, [string]$Path)
    $root = $script:WCModuleRoot
    $entries = [System.Collections.Generic.List[object]]::new()
    foreach ($item in 'wincompliance.ps1', 'WinCompliance.psd1', 'WinCompliance.psm1') { $entries.Add(@{ Source = (Join-Path $root $item); Name = $item }) }
    foreach ($dir in 'src', 'checks', 'apps', 'profiles', 'data', 'deploy') {
        $full = Join-Path $root $dir
        foreach ($f in Get-ChildItem -LiteralPath $full -Recurse -File) {
            $entries.Add(@{ Source = $f.FullName; Name = ($dir + '/' + [IO.Path]::GetRelativePath($full, $f.FullName).Replace('\', '/')) })
        }
    }
    $extraArgs = [System.Collections.Generic.List[string]]::new()
    $contentDirs = @()
    $i = 0
    foreach ($cp in @($ContentPath | Where-Object { $_ })) {
        $i++
        $full = (Resolve-Path -LiteralPath $cp).Path
        foreach ($f in Get-ChildItem -LiteralPath $full -Recurse -File | Where-Object { $_.FullName -notmatch '[\\/]\.git[\\/]' }) {
            $entries.Add(@{ Source = $f.FullName; Name = "content/$i/" + [IO.Path]::GetRelativePath($full, $f.FullName).Replace('\', '/') })
        }
        $contentDirs += "content/$i"
    }
    if ($contentDirs) { $extraArgs.Add('--checks-path'); $extraArgs.Add($contentDirs -join ',') }
    if ($ProfileFile) {
        $pf = (Resolve-Path -LiteralPath $ProfileFile).Path
        $entries.Add(@{ Source = $pf; Name = 'content/profile/' + (Split-Path -Leaf $pf) })
        $extraArgs.Add('--profile'); $extraArgs.Add('content/profile/' + (Split-Path -Leaf $pf))
    }

    $ms = [IO.MemoryStream]::new()
    $zip = [IO.Compression.ZipArchive]::new($ms, [IO.Compression.ZipArchiveMode]::Create, $true)
    try {
        foreach ($e in $entries) {
            # Entry names always use '/', which both .NET Framework (Windows PowerShell 5.1) and .NET extract correctly.
            $z = $zip.CreateEntry($e.Name, [IO.Compression.CompressionLevel]::Optimal)
            $w = $z.Open()
            try { $bytes = [IO.File]::ReadAllBytes($e.Source); $w.Write($bytes, 0, $bytes.Length) } finally { $w.Dispose() }
        }
    }
    finally { $zip.Dispose() }
    $bytes = $ms.ToArray()
    if ($Path) {
        $dir = Split-Path -Parent $Path
        if ($dir -and -not (Test-Path -LiteralPath $dir)) { $null = New-Item -ItemType Directory -Path $dir -Force }
        [IO.File]::WriteAllBytes($Path, $bytes)
    }
    [pscustomobject]@{ Bytes = $bytes; ScanArguments = @($extraArgs); Files = $entries.Count; Path = $Path }
}

function ConvertTo-WCScanArgument {
    <#
    .SYNOPSIS
    Turns scan filter parameters into "wincompliance.ps1 scan" options.
    #>
    param(
        [string]$ProfileName, [string[]]$App, [string[]]$CheckId, [string[]]$Control, [string[]]$Category,
        [string]$MinSeverity, [switch]$SkipOS, [switch]$NoManual, [string]$FailOn
    )
    $a = [System.Collections.Generic.List[string]]::new()
    if ($ProfileName) { $a.Add('--profile'); $a.Add($ProfileName) }
    foreach ($pair in @(@('--app', $App), @('--check', $CheckId), @('--control', $Control), @('--category', $Category))) {
        $v = @($pair[1] | Where-Object { $_ })
        if ($v.Count) { $a.Add($pair[0]); $a.Add($v -join ',') }
    }
    if ($MinSeverity) { $a.Add('--severity'); $a.Add($MinSeverity) }
    if ($FailOn) { $a.Add('--fail-on'); $a.Add($FailOn) }
    if ($SkipOS) { $a.Add('--skip-os') }
    if ($NoManual) { $a.Add('--no-manual') }
    , $a.ToArray()
}
