# Common helpers shared by the engine, test types, providers and reporters.

# The module runs in Windows PowerShell 5.1 (Desktop edition, Windows only) and in PowerShell 7 (Core).
# $IsWindows / $IsLinux / $IsMacOS do not exist in 5.1, so use these instead.
$script:WCIsDesktopEdition = $PSVersionTable.PSEdition -ne 'Core'
$script:WCIsWindows = $script:WCIsDesktopEdition -or [bool](Get-Variable -Name IsWindows -ValueOnly -ErrorAction SilentlyContinue)
$script:WCIsMacOS = (-not $script:WCIsDesktopEdition) -and [bool](Get-Variable -Name IsMacOS -ValueOnly -ErrorAction SilentlyContinue)
$script:WCIsLinux = (-not $script:WCIsDesktopEdition) -and [bool](Get-Variable -Name IsLinux -ValueOnly -ErrorAction SilentlyContinue)

$script:WCSeverityRank = [ordered]@{ Info = 0; Low = 1; Medium = 2; High = 3; Critical = 4 }
$script:WCStatuses = @('Pass', 'Fail', 'Error', 'Skipped', 'NotApplicable', 'Manual')

function Get-WCSeverityRank {
    param([string]$Severity)
    if ($Severity -and $script:WCSeverityRank.Contains($Severity)) { return [int]$script:WCSeverityRank[$Severity] }
    return 0
}

function New-WCTestResult {
    <#
    .SYNOPSIS
    Creates the result object every test type and script check returns.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('Pass', 'Fail', 'Error', 'NotApplicable', 'Skipped')][string]$Status,
        $Actual,
        $Expected,
        [string]$Message,
        $Evidence
    )
    [pscustomobject]@{
        Status   = $Status
        Actual   = $Actual
        Expected = $Expected
        Message  = $Message
        Evidence = $Evidence
    }
}

function ConvertTo-WCCaseInsensitive {
    <#
    .SYNOPSIS
    Deep-converts dictionaries / PSCustomObjects into case-insensitive ordered dictionaries.
    #>
    param($InputObject)
    if ($null -eq $InputObject) { return $null }
    if ($InputObject -is [System.Collections.IDictionary]) {
        $h = [ordered]@{}
        foreach ($k in @($InputObject.Keys)) { $h[[string]$k] = ConvertTo-WCCaseInsensitive $InputObject[$k] }
        return $h
    }
    if ($InputObject -is [System.Management.Automation.PSCustomObject]) {
        $h = [ordered]@{}
        foreach ($p in $InputObject.PSObject.Properties) { $h[$p.Name] = ConvertTo-WCCaseInsensitive $p.Value }
        return $h
    }
    if ($InputObject -is [System.Collections.IEnumerable] -and $InputObject -isnot [string]) {
        $list = [System.Collections.Generic.List[object]]::new()
        foreach ($i in $InputObject) { $list.Add((ConvertTo-WCCaseInsensitive $i)) }
        return , $list.ToArray()
    }
    return $InputObject
}

function ConvertFrom-WCJson {
    <#
    .SYNOPSIS
    Parses JSON text into case-insensitive ordered dictionaries and arrays (Windows PowerShell 5.1 and PowerShell 7).
    .DESCRIPTION
    PowerShell 7 parses straight to hashtables (-AsHashtable). Windows PowerShell 5.1 has no -AsHashtable, so the
    PSCustomObjects it returns are converted instead. Either way the result has the same shape.
    #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Json)
    if ($script:WCIsDesktopEdition) {
        # 5.1 returns a top-level array as one object (no enumeration), which is what we want here.
        return ConvertTo-WCCaseInsensitive (ConvertFrom-Json -InputObject $Json)
    }
    return ConvertTo-WCCaseInsensitive (ConvertFrom-Json -InputObject $Json -AsHashtable -Depth 100)
}

function Read-WCJsonFile {
    param([Parameter(Mandatory)][string]$Path)
    try {
        $raw = Get-Content -LiteralPath $Path -Raw -Encoding UTF8
        return ConvertFrom-WCJson $raw
    }
    catch {
        throw "Invalid JSON in '$Path': $($_.Exception.Message)"
    }
}

function Write-WCTextFile {
    <#
    .SYNOPSIS
    Writes text as UTF-8 without a byte order mark, the same in Windows PowerShell 5.1 and PowerShell 7
    (Set-Content -Encoding UTF8 adds a BOM in 5.1, which breaks some JSON readers).
    #>
    param([Parameter(Mandatory)][string]$Path, [AllowEmptyString()][AllowNull()][string]$Value, [switch]$NoNewline)
    $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    $text = if ($NoNewline) { [string]$Value } else { [string]$Value + [Environment]::NewLine }
    [IO.File]::WriteAllText($full, $text, [Text.UTF8Encoding]::new($false))
}

function Get-WCRelativePath {
    <#
    .SYNOPSIS
    Path of $Path relative to the folder $Base (.NET Framework has no Path.GetRelativePath).
    Returns $Path unchanged when it is not below $Base.
    #>
    param([Parameter(Mandatory)][string]$Base, [Parameter(Mandatory)][string]$Path)
    $b = [IO.Path]::GetFullPath($Base).TrimEnd('\', '/')
    $p = [IO.Path]::GetFullPath($Path)
    $cmp = if ($script:WCIsWindows -or $script:WCIsMacOS) { [StringComparison]::OrdinalIgnoreCase } else { [StringComparison]::Ordinal }
    if ($p.Length -gt $b.Length -and $p.StartsWith($b, $cmp) -and $p[$b.Length] -in '\', '/') { return $p.Substring($b.Length + 1) }
    if ([string]::Equals($p.TrimEnd('\', '/'), $b, $cmp)) { return '.' }
    return $Path
}

function Invoke-WCParallel {
    <#
    .SYNOPSIS
    Runs a script block for every input item, ThrottleLimit at a time, and streams the output as items finish.
    .DESCRIPTION
    Works in Windows PowerShell 5.1 and PowerShell 7 (the -Parallel switch of ForEach-Object is 7 only). The script block runs
    in its own runspace and gets param($Item, $Arguments): it cannot see module functions or variables, so pass
    what it needs in -Arguments.
    #>
    param([object[]]$InputObject, [Parameter(Mandatory)][scriptblock]$ScriptBlock, [hashtable]$Arguments = @{}, [int]$ThrottleLimit = 32)
    $items = @($InputObject | Where-Object { $null -ne $_ })
    if (-not $items.Count) { return }
    $pool = [runspacefactory]::CreateRunspacePool(1, [math]::Max(1, [math]::Min($ThrottleLimit, $items.Count)))
    $pool.Open()
    $running = [System.Collections.Generic.List[object]]::new()
    try {
        foreach ($item in $items) {
            $ps = [powershell]::Create()
            $ps.RunspacePool = $pool
            $null = $ps.AddScript($ScriptBlock.ToString()).AddArgument($item).AddArgument($Arguments)
            $running.Add([pscustomobject]@{ PowerShell = $ps; Handle = $ps.BeginInvoke() })
        }
        while ($running.Count) {
            $done = @($running | Where-Object { $_.Handle.IsCompleted })
            if (-not $done.Count) { Start-Sleep -Milliseconds 100; continue }
            foreach ($r in $done) {
                $null = $running.Remove($r)
                try { foreach ($o in $r.PowerShell.EndInvoke($r.Handle)) { $o } }
                finally { $r.PowerShell.Dispose() }
            }
        }
    }
    finally {
        foreach ($r in $running) { try { $null = $r.PowerShell.Stop() } catch { Write-Verbose 'stop failed' }; $r.PowerShell.Dispose() }
        $pool.Close(); $pool.Dispose()
    }
}

function Get-WCValue {
    <# Returns a property / key from a dictionary or object, $null when absent. #>
    param($Object, [string]$Name)
    if ($null -eq $Object -or [string]::IsNullOrEmpty($Name)) { return $null }
    if ($Object -is [System.Collections.IDictionary]) {
        if ($Object.Contains($Name)) { return $Object[$Name] }
        foreach ($k in $Object.Keys) { if ([string]::Equals([string]$k, $Name, [StringComparison]::OrdinalIgnoreCase)) { return $Object[$k] } }
        return $null
    }
    $p = $Object.PSObject.Properties[$Name]
    if ($p) { return $p.Value }
    return $null
}

function Format-WCValue {
    param($Value)
    if ($null -eq $Value) { return '(not set)' }
    if ($Value -is [string]) { return $Value }
    if ($Value -is [bool]) { return $Value.ToString() }
    if ($Value -is [datetime]) { return $Value.ToString('yyyy-MM-dd HH:mm') }
    if ($Value -is [System.Collections.IDictionary]) {
        return (($Value.Keys | ForEach-Object { "$_=$(Format-WCValue $Value[$_])" }) -join '; ')
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        $items = @($Value | ForEach-Object { Format-WCValue $_ })
        if ($items.Count -eq 0) { return '(empty)' }
        return ($items -join ', ')
    }
    return [string]$Value
}

function Format-WCExpected {
    param([string]$Operator, $Expected)
    $e = Format-WCValue $Expected
    switch ($Operator.ToLowerInvariant()) {
        'eq' { return $e }
        'ne' { return "not $e" }
        'ge' { return ">= $e" }
        'gt' { return "> $e" }
        'le' { return "<= $e" }
        'lt' { return "< $e" }
        'in' { return "one of: $e" }
        'notin' { return "none of: $e" }
        'between' { $a = @($Expected); return "between $($a[0]) and $($a[1])" }
        'contains' { return "contains: $e" }
        'notcontains' { return "does not contain: $e" }
        'subsetof' { return "only: $e" }
        'match' { return "matches /$e/" }
        'notmatch' { return "does not match /$e/" }
        'empty' { return '(empty)' }
        'notempty' { return '(any value)' }
        'exists' { return '(present)' }
        'notexists' { return '(absent)' }
        'modemax' { return "mode $e or stricter" }
        default { return "$Operator $e" }
    }
}

function Get-WCWellKnownSidName {
    param([string]$Sid)
    $map = @{
        'S-1-0-0' = 'Nobody'; 'S-1-1-0' = 'Everyone'; 'S-1-5-4' = 'INTERACTIVE'; 'S-1-5-6' = 'SERVICE'
        'S-1-5-7' = 'ANONYMOUS LOGON'; 'S-1-5-9' = 'Enterprise Domain Controllers'; 'S-1-5-11' = 'Authenticated Users'
        'S-1-5-13' = 'Terminal Server Users'; 'S-1-5-14' = 'Remote Interactive Logon'
        'S-1-5-18' = 'SYSTEM'; 'S-1-5-19' = 'LOCAL SERVICE'; 'S-1-5-20' = 'NETWORK SERVICE'
        'S-1-5-32-544' = 'Administrators'; 'S-1-5-32-545' = 'Users'; 'S-1-5-32-546' = 'Guests'
        'S-1-5-32-547' = 'Power Users'; 'S-1-5-32-551' = 'Backup Operators'; 'S-1-5-32-555' = 'Remote Desktop Users'
        'S-1-5-32-568' = 'IIS_IUSRS'; 'S-1-5-113' = 'Local account'; 'S-1-5-114' = 'Local account and member of Administrators group'
        'S-1-5-83-0' = 'NT VIRTUAL MACHINE\Virtual Machines'; 'S-1-5-90-0' = 'Window Manager\Window Manager Group'
    }
    $s = $Sid.TrimStart('*')
    if ($map.ContainsKey($s)) { return "$($map[$s]) ($s)" }
    if ($s -match '^S-1-5-80-') { return "NT SERVICE ($s)" }
    return $s
}

function Resolve-WCParameter {
    <#
    .SYNOPSIS
    Replaces '$param:Name' references in expected values with profile parameters.
    #>
    param($Value, $Context)
    if ($Value -is [string] -and $Value -match '^\$param:(?<n>[A-Za-z0-9_]+)$') {
        $name = $Matches['n']
        $params = if ($Context) { $Context.Parameters } else { $null }
        if ($params -and $params.Contains($name)) { return $params[$name] }
        throw "Unknown profile parameter '$name'."
    }
    if ($Value -is [array]) { return , @($Value | ForEach-Object { Resolve-WCParameter $_ $Context }) }
    return $Value
}

function Get-WCParameter {
    <# Convenience accessor for script checks. #>
    param($Context, [string]$Name, $Default)
    if ($Context -and $Context.Parameters -and $Context.Parameters.Contains($Name)) { return $Context.Parameters[$Name] }
    return $Default
}

function ConvertTo-WCCanonicalRegistryPath {
    <#
    .SYNOPSIS
    Normalises HKLM:\X, HKEY_LOCAL_MACHINE\X, Registry::HKLM\X ... to 'HKLM:\X'.
    #>
    param([Parameter(Mandatory)][string]$Path)
    $p = $Path.Trim() -replace '^Registry::', '' -replace '/', '\'
    $map = [ordered]@{
        '^(HKEY_LOCAL_MACHINE|HKLM:?)(\\|$)' = 'HKLM:\'
        '^(HKEY_CURRENT_USER|HKCU:?)(\\|$)'  = 'HKCU:\'
        '^(HKEY_USERS|HKU:?)(\\|$)'          = 'HKU:\'
        '^(HKEY_CLASSES_ROOT|HKCR:?)(\\|$)'  = 'HKCR:\'
    }
    foreach ($k in $map.Keys) {
        if ($p -match $k) { return ($map[$k] + ($p -replace $k, '')).TrimEnd('\') }
    }
    return $p.TrimEnd('\')
}
