# Loading of checks, applications, profiles and the ISO/IEC 27002 control catalogue.
#
# A "content root" is a folder that may contain:
#   checks/**.json|.ps1       OS checks
#   apps/<name>/app.json      application definition (detection etc.)
#   apps/<name>/checks/**     application checks
#   profiles/*.json           scan profiles
# The module folder is always a content root; more can be added with -ContentPath /
# --checks-path or the WINCOMPLIANCE_PATH environment variable (';'-separated).

$script:WCModuleRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)

function Get-WCContentRoot {
    param([string[]]$ContentPath)
    $roots = [System.Collections.Generic.List[string]]::new()
    $roots.Add($script:WCModuleRoot)
    if ($env:WINCOMPLIANCE_PATH) { foreach ($p in $env:WINCOMPLIANCE_PATH.Split([IO.Path]::PathSeparator)) { if ($p) { $roots.Add($p) } } }
    foreach ($p in @($ContentPath)) { if ($p) { $roots.Add((Resolve-Path -LiteralPath $p).Path) } }
    return @($roots | Select-Object -Unique)
}

$script:WCCheckDefaults = [ordered]@{
    severity    = 'Medium'
    level       = 'baseline'
    category    = 'General'
    platforms   = @('Client', 'Server', 'DomainController')
    description = ''
    rationale   = ''
}

# Operating system families a check or application can target ("os" field). Content without "os" is
# Windows content, except checks under checks/macos/, checks/linux/ and checks/tenant/, which default to that family.
# "Tenant" is not an operating system but a Microsoft 365 / Entra ID / Azure tenant, scanned over its APIs
# (wincompliance.ps1 tenant); it is handled like one more family so tenant results look like any other host.
$script:WCOSFamilies = @('Windows', 'macOS', 'Linux', 'Tenant')

function ConvertTo-WCOSFamily {
    <# Normalises an "os" value (string or list, any case) to the canonical family names. #>
    param($Value, [string[]]$Default = @('Windows'), [string]$Source)
    $list = @($Value | ForEach-Object { $_ -split ',' } | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ })
    if ($list.Count -eq 0) { return , @($Default) }
    $out = foreach ($v in $list) {
        $f = $script:WCOSFamilies | Where-Object { $_ -eq $v -or ($v -eq 'mac' -and $_ -eq 'macOS') -or ($v -eq 'osx' -and $_ -eq 'macOS') } | Select-Object -First 1
        if (-not $f) { throw "Invalid os '$v' in '$Source' (use $($script:WCOSFamilies -join ', '))." }
        $f
    }
    return , @($out | Select-Object -Unique)
}

function Expand-WCMatrix {
    <# Expands {{var}} placeholders for every combination of matrix values. #>
    param([System.Collections.IDictionary]$Check, [System.Collections.IDictionary]$Matrix)
    if (-not $Matrix -or $Matrix.Count -eq 0) { return , @($Check) }
    $combos = @([ordered]@{})
    foreach ($var in $Matrix.Keys) {
        $next = @()
        foreach ($c in $combos) {
            foreach ($val in @($Matrix[$var])) {
                $n = [ordered]@{} + $c
                $n[$var] = $val
                $next += $n
            }
        }
        $combos = $next
    }
    $json = $Check | ConvertTo-Json -Depth 50 -Compress
    $out = foreach ($c in $combos) {
        $j = $json
        foreach ($k in $c.Keys) {
            $v = $c[$k]
            if ($v -is [System.Collections.IDictionary]) {
                foreach ($sub in $v.Keys) { $j = $j.Replace("{{$k.$sub}}", ([string]$v[$sub] | ConvertTo-Json).Trim('"')) }
            }
            else { $j = $j.Replace("{{$k}}", ([string]$v | ConvertTo-Json).Trim('"')) }
        }
        ConvertFrom-WCJson $j
    }
    return , @($out)
}

function ConvertTo-WCCheck {
    <#
    .SYNOPSIS
    Validates a raw check definition and fills in defaults.
    #>
    param([System.Collections.IDictionary]$Definition, [string]$Source, [string]$App, [string[]]$DefaultOS = @('Windows'))
    $c = [ordered]@{}
    foreach ($k in $script:WCCheckDefaults.Keys) { $c[$k] = $script:WCCheckDefaults[$k] }
    foreach ($k in $Definition.Keys) { $c[$k] = $Definition[$k] }
    foreach ($required in 'id', 'title') {
        if (-not $c[$required]) { throw "Check in '$Source' is missing '$required'." }
    }
    if (-not $c.test -and -not $c.script) { throw "Check '$($c.id)' in '$Source' has neither 'test' nor a script block." }
    if ($c.severity -notin $script:WCSeverityRank.Keys) { throw "Check '$($c.id)' has invalid severity '$($c.severity)'." }
    if ($c.level -notin 'baseline', 'high') { throw "Check '$($c.id)' has invalid level '$($c.level)' (baseline|high)." }
    if (-not $c.references) { $c.references = [ordered]@{} }
    $iso = @($c.references.iso27002 | Where-Object { $_ })
    if ($iso.Count -eq 0) { throw "Check '$($c.id)' must map to at least one ISO/IEC 27002 control (references.iso27002)." }
    $c.references.iso27002 = $iso
    if ($c.remediation -is [string]) { $c.remediation = [ordered]@{ text = $c.remediation } }
    if (-not $c.remediation) { $c.remediation = [ordered]@{ text = '' } }
    if ($App) { $c.app = $App }
    elseif (-not $c.app) { $c.app = $null }
    $c.os = ConvertTo-WCOSFamily -Value $c.os -Default $DefaultOS -Source $Source
    # Checks for a cloud tenant run on the "Tenant" platform instead of Client/Server/DomainController.
    if (@($c.os).Count -eq 1 -and $c.os[0] -eq 'Tenant' -and -not $Definition.Contains('platforms')) { $c.platforms = @('Tenant') }
    $c.source = $Source
    $c.requiresAdmin = if ($c.Contains('requiresAdmin')) { [bool]$c.requiresAdmin } else { Test-WCRequiresElevation $c.test }
    return $c
}

function Import-WCCheckFile {
    param([Parameter(Mandatory)][string]$Path, [string]$App, [string]$Root, [string[]]$DefaultOS = @('Windows'))
    $rel = if ($Root) { (Get-WCRelativePath -Base $Root -Path $Path) -replace '\\', '/' } else { $Path }
    if ($rel -match '(^|/)checks/macos/') { $DefaultOS = @('macOS') }
    elseif ($rel -match '(^|/)checks/linux/') { $DefaultOS = @('Linux') }
    elseif ($rel -match '(^|/)checks/tenant/') { $DefaultOS = @('Tenant') }
    $defs = @()
    if ($Path -like '*.ps1') {
        # Script checks: the file returns one or more hashtables with a 'Test' scriptblock.
        $raw = @(& $Path)
        foreach ($r in $raw) {
            if ($r -isnot [System.Collections.IDictionary]) { continue }
            $h = [ordered]@{}
            foreach ($k in $r.Keys) { $h[([string]$k).Substring(0, 1).ToLowerInvariant() + ([string]$k).Substring(1)] = $r[$k] }
            $h = ConvertTo-WCCaseInsensitive $h
            if ($r.Test -is [scriptblock]) { $h.script = $r.Test; $h.Remove('test') }
            if ($r.AppliesTo -is [scriptblock]) { $h.appliesToScript = $r.AppliesTo; $h.Remove('appliesTo') }
            $defs += $h
        }
    }
    else {
        $json = Read-WCJsonFile -Path $Path
        if ($json -is [System.Collections.IDictionary] -and $json.Contains('checks')) {
            $defaults = $json.defaults
            foreach ($chk in @($json.checks)) {
                $merged = [ordered]@{}
                if ($defaults) { foreach ($k in $defaults.Keys) { $merged[$k] = $defaults[$k] } }
                foreach ($k in $chk.Keys) {
                    if ($k -eq 'references' -and $merged.references) {
                        $r = [ordered]@{} + $merged.references
                        foreach ($rk in $chk.references.Keys) { $r[$rk] = $chk.references[$rk] }
                        $merged.references = $r
                    }
                    else { $merged[$k] = $chk[$k] }
                }
                $matrix = if ($merged.matrix) { $merged.matrix } else { $json.matrix }
                $merged.Remove('matrix')
                $defs += Expand-WCMatrix -Check $merged -Matrix $matrix
            }
        }
        elseif ($json -is [System.Collections.IDictionary]) { $defs += $json }
        else { $defs += @($json) }
    }
    foreach ($d in $defs) { ConvertTo-WCCheck -Definition $d -Source $rel -App $App -DefaultOS $DefaultOS }
}

function Get-WCApp {
    <#
    .SYNOPSIS
    Lists the application modules (apps/<name>/app.json) from all content roots.
    #>
    [CmdletBinding()]
    param([string[]]$ContentPath)
    foreach ($root in Get-WCContentRoot -ContentPath $ContentPath) {
        $appsDir = Join-Path $root 'apps'
        if (-not (Test-Path $appsDir)) { continue }
        foreach ($dir in Get-ChildItem -LiteralPath $appsDir -Directory | Sort-Object Name) {
            $file = Join-Path $dir.FullName 'app.json'
            if (-not (Test-Path $file)) { continue }
            $a = Read-WCJsonFile -Path $file
            if (-not $a.name) { $a.name = $dir.Name }
            if (-not $a.displayName) { $a.displayName = $a.name }
            $a.os = ConvertTo-WCOSFamily -Value $a.os -Source $file
            $a.path = $dir.FullName
            $a.root = $root
            [pscustomobject]$a
        }
    }
}

function Get-WCCheck {
    <#
    .SYNOPSIS
    Loads every check definition (OS + application modules).
    .EXAMPLE
    Get-WCCheck | Where-Object { $_.references.iso27002 -contains '8.5' }
    #>
    [CmdletBinding()]
    param([string[]]$ContentPath, [string[]]$App, [switch]$SkipOS)
    $seen = @{}
    $all = [System.Collections.Generic.List[object]]::new()
    $add = {
        param($chk)
        # The same id may be used once per operating system (e.g. WC-EOL-001: a PowerShell check for Windows
        # and an awk check for macOS and Linux), but never twice for the same system.
        foreach ($prev in @($seen[$chk.id])) {
            if ($prev -and @($prev.os | Where-Object { $_ -in @($chk.os) }).Count) {
                throw "Duplicate check id '$($chk.id)' in '$($chk.source)' (already defined in '$($prev.source)')."
            }
        }
        $seen[$chk.id] = @(@($seen[$chk.id]) + [pscustomobject]@{ source = $chk.source; os = @($chk.os) } | Where-Object { $_ })
        $all.Add($chk)
    }
    foreach ($root in Get-WCContentRoot -ContentPath $ContentPath) {
        $checksDir = Join-Path $root 'checks'
        if (-not $SkipOS -and (Test-Path $checksDir)) {
            foreach ($f in Get-ChildItem -LiteralPath $checksDir -Recurse -File | Where-Object { $_.Extension -in '.json', '.ps1' } | Sort-Object FullName) {
                foreach ($chk in Import-WCCheckFile -Path $f.FullName -Root $root) { & $add $chk }
            }
        }
    }
    foreach ($a in Get-WCApp -ContentPath $ContentPath) {
        if ($App -and -not ($App | Where-Object { $a.name -like $_ })) { continue }
        $dir = Join-Path $a.path 'checks'
        if (-not (Test-Path $dir)) { continue }
        foreach ($f in Get-ChildItem -LiteralPath $dir -Recurse -File | Where-Object { $_.Extension -in '.json', '.ps1' } | Sort-Object FullName) {
            # Modules for a cloud tenant (os: Tenant) give their checks that family by default.
            $appOS = if (@($a.os).Count -eq 1 -and $a.os[0] -eq 'Tenant') { @('Tenant') } else { @('Windows') }
            foreach ($chk in Import-WCCheckFile -Path $f.FullName -App $a.name -Root $a.root -DefaultOS $appOS) { & $add $chk }
        }
    }
    foreach ($c in $all) { [pscustomobject]$c }
}

function Get-WCProfile {
    <#
    .SYNOPSIS
    Lists the available scan profiles, or returns one by name.
    #>
    [CmdletBinding()]
    param([string]$Name, [string[]]$ContentPath)
    $profiles = foreach ($root in Get-WCContentRoot -ContentPath $ContentPath) {
        $dir = Join-Path $root 'profiles'
        if (-not (Test-Path $dir)) { continue }
        foreach ($f in Get-ChildItem -LiteralPath $dir -Filter '*.json' | Sort-Object Name) {
            $p = Read-WCJsonFile -Path $f.FullName
            if (-not $p.name) { $p.name = $f.BaseName }
            if (-not $p.levels) { $p.levels = @('baseline') }
            if (-not $p.parameters) { $p.parameters = [ordered]@{} }
            $p.path = $f.FullName
            [pscustomobject]$p
        }
    }
    if ($Name) {
        if (Test-Path -LiteralPath $Name -PathType Leaf) {
            $p = Read-WCJsonFile -Path $Name
            if (-not $p.name) { $p.name = [IO.Path]::GetFileNameWithoutExtension($Name) }
            if (-not $p.levels) { $p.levels = @('baseline') }
            if (-not $p.parameters) { $p.parameters = [ordered]@{} }
            $p.path = (Resolve-Path $Name).Path
            return [pscustomobject]$p
        }
        $match = @($profiles | Where-Object name -EQ $Name) | Select-Object -Last 1
        if (-not $match) { throw "Unknown profile '$Name'. Available: $((@($profiles.name) | Select-Object -Unique) -join ', ')" }
        return $match
    }
    return $profiles
}

function Get-WCControl {
    <#
    .SYNOPSIS
    Returns the ISO/IEC 27002:2022 control catalogue with assessment type and guidance.
    #>
    [CmdletBinding()]
    param([string[]]$Id)
    if (-not $script:WCControls) {
        $data = Read-WCJsonFile -Path (Join-Path $script:WCModuleRoot 'data/iso27002-2022.json')
        $script:WCControls = @($data.controls | ForEach-Object { [pscustomobject]$_ })
    }
    if ($Id) { return @($script:WCControls | Where-Object { $_.id -in $Id }) }
    return $script:WCControls
}

function Get-WCDataFile {
    <#
    .SYNOPSIS
    Reads a JSON data file from data/ in the first content root that has it (later roots override).
    #>
    param([Parameter(Mandatory)][string]$Name, [string[]]$ContentPath)
    $found = $null
    foreach ($root in Get-WCContentRoot -ContentPath $ContentPath) {
        $f = Join-Path (Join-Path $root 'data') $Name
        if (Test-Path -LiteralPath $f) { $found = $f }
    }
    if (-not $found) { throw "Data file '$Name' not found." }
    return Read-WCJsonFile -Path $found
}

function Get-WCBitLockerVolume {
    <# Helper for BitLocker script checks: throws when BitLocker state is unavailable. #>
    param($Provider)
    $v = $Provider.GetBitLockerVolumes()
    if ($null -eq $v) { throw 'BitLocker status could not be read (run elevated; on servers the BitLocker feature may be missing)' }
    # Unrolled so callers can pipe the volumes into Where-Object.
    return @($v)
}

function Get-WCServiceImage {
    <# Helper for service script checks: splits a Win32_Service PathName into the executable and whether it was quoted. #>
    param([string]$PathName)
    $p = $PathName.Trim()
    if (-not $p) { return $null }
    if ($p.StartsWith('"')) {
        $end = $p.IndexOf('"', 1)
        $exe = if ($end -gt 0) { $p.Substring(1, $end - 1) } else { $p.Trim('"') }
        return [pscustomobject]@{ Path = $exe; Quoted = $true }
    }
    $m = [regex]::Match($p, '^(.+?\.(exe|com|bat|cmd|sys))(\s|$)', 'IgnoreCase')
    $exe = if ($m.Success) { $m.Groups[1].Value } else { ($p -split '\s+')[0] }
    [pscustomobject]@{ Path = $exe; Quoted = $false }
}

function Get-WCServiceList {
    <# Helper for service script checks: Win32_Service entries with their executable path. #>
    param($Provider)
    @($Provider.GetCimInstance('root\cimv2', 'Win32_Service', $null) | Where-Object { $_ -and (Get-WCValue $_ 'PathName') } | ForEach-Object {
            $img = Get-WCServiceImage ([string](Get-WCValue $_ 'PathName'))
            [pscustomobject]@{
                Name      = [string](Get-WCValue $_ 'Name')
                PathName  = [string](Get-WCValue $_ 'PathName')
                StartMode = [string](Get-WCValue $_ 'StartMode')
                Image     = $img.Path
                Quoted    = $img.Quoted
            }
        })
}
