# Target lists and the tool package that is sent to remote computers.

function Get-WCTargetList {
    <#
    .SYNOPSIS
    Builds a de-duplicated list of computer names from names, text/CSV files and Active Directory.
    .DESCRIPTION
    -ComputerName accepts names and file paths. A text file has one name per line ('#' starts a comment).
    A CSV file needs a ComputerName, DNSHostName, Name or Computer column. -SearchBase / -LdapFilter query
    Active Directory over ADSI (no RSAT needed) and return enabled computer accounts; several OUs are separated
    with ';'. See Get-WCADComputer for filters on activity, servers/clients and operating system.
    .EXAMPLE
    Get-WCTargetList -ComputerName servers.txt, extra01
    .EXAMPLE
    Get-WCTargetList -SearchBase 'OU=Servers,DC=corp,DC=example' -LdapFilter '(operatingSystem=*Server*)'
    #>
    [CmdletBinding()]
    param([string[]]$ComputerName, [string]$SearchBase, [string]$LdapFilter, [string]$Server, [pscredential]$Credential)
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
        # ADSI lookup (no RSAT needed): every enabled computer account below the OU. Use the "targets" command /
        # Get-WCADComputer for filters on activity, servers/clients and operating system.
        $adArgs = @{ SearchBase = @($SearchBase -split ';' | Where-Object { $_ }); LdapFilter = $LdapFilter; ActiveDays = 0; IncludeUnknownOS = $true }
        if ($Server) { $adArgs.Server = $Server }
        if ($Credential) { $adArgs.Credential = $Credential }
        foreach ($c in Get-WCADComputer @adArgs) { $names.Add($c.Target) }
    }
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($n in $names) { if ($seen.Add($n)) { $n } }
}

function New-WCToolPackage {
    <#
    .SYNOPSIS
    Creates a .zip (or .tar.gz) with what a target needs to run a scan (CLI, module, checks, apps, profiles, data,
    and unix/ - the POSIX sh engine for macOS and Linux).
    .DESCRIPTION
    Extra content folders (--checks-path) are added under content/1, content/2 ... and a custom profile file
    under content/profile/. Returns the zip bytes plus the scan arguments that point to the packaged copies.
    deploy/ is included so the same zip can be used for file shares, GPO and Intune. Tests, docs and git
    metadata are not included.
    #>
    [CmdletBinding()]
    param(
        [string[]]$ContentPath, [string]$ProfileFile, [string]$Path,
        # Zip (default; Windows) or TarGz (macOS / Linux: unpacks with "gzip -dc | tar -xf -").
        [ValidateSet('Zip', 'TarGz')][string]$Format = 'Zip'
    )
    $root = $script:WCModuleRoot
    $entries = [System.Collections.Generic.List[object]]::new()
    foreach ($item in 'wincompliance.ps1', 'WinCompliance.psd1', 'WinCompliance.psm1') { $entries.Add(@{ Source = (Join-Path $root $item); Name = $item }) }
    foreach ($dir in 'src', 'checks', 'apps', 'profiles', 'data', 'deploy', 'unix') {
        $full = Join-Path $root $dir
        foreach ($f in Get-ChildItem -LiteralPath $full -Recurse -File) {
            $entries.Add(@{ Source = $f.FullName; Name = ($dir + '/' + (Get-WCRelativePath -Base $full -Path $f.FullName).Replace('\', '/')) })
        }
    }
    $extraArgs = [System.Collections.Generic.List[string]]::new()
    $contentDirs = @()
    $i = 0
    foreach ($cp in @($ContentPath | Where-Object { $_ })) {
        $i++
        $full = (Resolve-Path -LiteralPath $cp).Path
        foreach ($f in Get-ChildItem -LiteralPath $full -Recurse -File | Where-Object { $_.FullName -notmatch '[\\/]\.git[\\/]' }) {
            $entries.Add(@{ Source = $f.FullName; Name = "content/$i/" + (Get-WCRelativePath -Base $full -Path $f.FullName).Replace('\', '/') })
        }
        $contentDirs += "content/$i"
    }
    if ($contentDirs) { $extraArgs.Add('--checks-path'); $extraArgs.Add($contentDirs -join ',') }
    if ($ProfileFile) {
        $pf = (Resolve-Path -LiteralPath $ProfileFile).Path
        $entries.Add(@{ Source = $pf; Name = 'content/profile/' + (Split-Path -Leaf $pf) })
        $extraArgs.Add('--profile'); $extraArgs.Add('content/profile/' + (Split-Path -Leaf $pf))
    }

    if ($Format -eq 'TarGz') { $bytes = ConvertTo-WCTarGz -Entries $entries }
    else {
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
    }
    if ($Path) {
        $dir = Split-Path -Parent $Path
        if ($dir -and -not (Test-Path -LiteralPath $dir)) { $null = New-Item -ItemType Directory -Path $dir -Force }
        [IO.File]::WriteAllBytes($Path, $bytes)
    }
    [pscustomobject]@{ Bytes = $bytes; ScanArguments = @($extraArgs); Files = $entries.Count; Path = $Path }
}

function ConvertTo-WCTarGz {
    <#
    .SYNOPSIS
    Packs files into a gzip-compressed POSIX (ustar) tar archive, readable by GNU tar, bsdtar (macOS) and busybox.
    .DESCRIPTION
    Written out by hand so it works on every PowerShell 7 version (System.Formats.Tar needs .NET 7).
    Entries: @{ Source = <file path>; Name = <path in the archive, '/' separated> }.
    #>
    param([Parameter(Mandatory)][object[]]$Entries)
    $enc = [Text.Encoding]::UTF8
    $mtime = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    $out = [IO.MemoryStream]::new()
    $gz = [IO.Compression.GZipStream]::new($out, [IO.Compression.CompressionLevel]::Optimal, $true)
    $writeHeader = {
        param([string]$Name, [long]$Size, [char]$Type, [string]$Mode)
        $h = [byte[]]::new(512)
        $put = { param([int]$Offset, [int]$Length, [string]$Text) $b = $enc.GetBytes($Text); [Array]::Copy($b, 0, $h, $Offset, [math]::Min($b.Length, $Length)) }
        $prefix = ''
        if ($enc.GetByteCount($Name) -gt 100) {
            $cut = $Name.LastIndexOf('/', [math]::Min($Name.Length - 1, 155))
            if ($cut -le 0 -or $enc.GetByteCount($Name.Substring($cut + 1)) -gt 100) { throw "Path too long for a tar archive: $Name" }
            $prefix = $Name.Substring(0, $cut); $Name = $Name.Substring($cut + 1)
        }
        & $put 0 100 $Name
        & $put 100 8 ($Mode + [char]0)
        & $put 108 8 "0000000$([char]0)"
        & $put 116 8 "0000000$([char]0)"
        & $put 124 12 ([Convert]::ToString($Size, 8).PadLeft(11, '0') + [char]0)
        & $put 136 12 ([Convert]::ToString($mtime, 8).PadLeft(11, '0') + [char]0)
        & $put 148 8 '        '
        $h[156] = [byte]$Type
        & $put 257 6 "ustar$([char]0)"
        & $put 263 2 '00'
        & $put 265 32 'root'
        & $put 297 32 'root'
        & $put 345 155 $prefix
        $sum = 0; foreach ($x in $h) { $sum += $x }
        & $put 148 8 ([Convert]::ToString($sum, 8).PadLeft(6, '0') + [char]0 + ' ')
        $gz.Write($h, 0, 512)
    }
    try {
        $dirs = [System.Collections.Generic.SortedSet[string]]::new([StringComparer]::Ordinal)
        foreach ($e in $Entries) {
            $parts = $e.Name.Split('/')
            for ($i = 1; $i -lt $parts.Count; $i++) { $null = $dirs.Add((($parts[0..($i - 1)]) -join '/') + '/') }
        }
        foreach ($d in $dirs) { & $writeHeader $d 0 '5' '0000755' }
        foreach ($e in $Entries) {
            $bytes = [IO.File]::ReadAllBytes($e.Source)
            # Shell and awk scripts must have Unix line ends, also when the package is built from a Windows checkout.
            if ($e.Name -match '\.(sh|awk)$' -and [Array]::IndexOf($bytes, [byte]13) -ge 0) {
                $bytes = [Text.Encoding]::UTF8.GetBytes([Text.Encoding]::UTF8.GetString($bytes).Replace("`r", ''))
            }
            $mode = if ($e.Name -like '*.sh') { '0000755' } else { '0000644' }
            & $writeHeader $e.Name $bytes.Length '0' $mode
            $gz.Write($bytes, 0, $bytes.Length)
            $pad = (512 - ($bytes.Length % 512)) % 512
            if ($pad) { $gz.Write([byte[]]::new($pad), 0, $pad) }
        }
        $gz.Write([byte[]]::new(1024), 0, 1024)
    }
    finally { $gz.Dispose() }
    $out.ToArray()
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
