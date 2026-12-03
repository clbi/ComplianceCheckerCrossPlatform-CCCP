# Active Directory lookup of computers to scan (the "targets" command and --ad-searchbase).
# Uses ADSI (System.DirectoryServices), which is built into Windows PowerShell 5.1 and PowerShell 7 on Windows,
# so neither RSAT nor the ActiveDirectory module is needed. Only reads from the directory.

# userAccountControl bits
$script:WCUacDisabled = 0x2          # ACCOUNTDISABLE
$script:WCUacServerTrust = 0x2000    # SERVER_TRUST_ACCOUNT (domain controller)

function Get-WCADPlatform {
    # Windows / Linux / macOS / Other / Unknown from the operatingSystem attribute.
    param([string]$OperatingSystem)
    if (-not $OperatingSystem) { return 'Unknown' }
    if ($OperatingSystem -match 'Windows') { return 'Windows' }
    if ($OperatingSystem -match 'mac\s?OS|OS X|Darwin') { return 'macOS' }
    if ($OperatingSystem -match 'Linux|Ubuntu|Debian|Red Hat|RHEL|CentOS|Rocky|Alma|SUSE|SLES|Fedora|Oracle|Amazon|Mint|Arch') { return 'Linux' }
    return 'Other'
}

function Get-WCADKind {
    # DomainController / Server / Client / Other. Linux computers joined to AD (realmd, sssd, adcli) are counted as
    # servers and Macs as clients, since the directory does not say what they are used for.
    param([string]$OperatingSystem, [long]$UserAccountControl)
    if ($UserAccountControl -band $script:WCUacServerTrust) { return 'DomainController' }
    switch (Get-WCADPlatform -OperatingSystem $OperatingSystem) {
        'Windows' { if ($OperatingSystem -match 'Server') { return 'Server' } else { return 'Client' } }
        'Linux' { return 'Server' }
        'macOS' { return 'Client' }
        default { return 'Other' }
    }
}

function ConvertFrom-WCADFileTime {
    param($Value)
    if ($null -eq $Value -or "$Value" -eq '') { return $null }
    $ft = [long]0
    if (-not [long]::TryParse("$Value", [ref]$ft) -or $ft -le 0 -or $ft -ge [datetime]::MaxValue.ToFileTimeUtc()) { return $null }
    [datetime]::FromFileTimeUtc($ft)
}

function Invoke-WCADSearch {
    <#
    Runs a paged LDAP search with ADSI and returns one hashtable per object (lower-case attribute names, first
    value of each attribute). Windows only.
    #>
    [CmdletBinding()]
    param([string[]]$SearchBase, [string]$Server, [pscredential]$Credential, [string]$LdapFilter, [string[]]$Property)
    if (-not ('System.DirectoryServices.DirectorySearcher' -as [type])) {
        try { Add-Type -AssemblyName System.DirectoryServices -ErrorAction Stop } catch { $null = $_ }
    }
    if (-not ('System.DirectoryServices.DirectorySearcher' -as [type])) {
        throw 'The Active Directory lookup uses ADSI (System.DirectoryServices) and needs Windows. Run it on a domain-joined Windows computer, or give the computers with --computers.'
    }
    $prefix = if ($Server) { "LDAP://$Server/" } else { 'LDAP://' }
    function New-Entry([string]$Path) {
        if ($Credential) { [System.DirectoryServices.DirectoryEntry]::new($Path, $Credential.UserName, $Credential.GetNetworkCredential().Password) }
        else { [System.DirectoryServices.DirectoryEntry]::new($Path) }
    }
    $bases = @($SearchBase | Where-Object { $_ })
    if (-not $bases.Count) {
        $rootDse = New-Entry ($prefix + 'RootDSE')
        try { $bases = @([string]$rootDse.Properties['defaultNamingContext'].Value) }
        catch { throw "Could not reach Active Directory ($($prefix)RootDSE): $($_.Exception.Message). Run on a domain-joined computer, or give --ad-server and --credential." }
        finally { $rootDse.Dispose() }
        if (-not $bases[0]) { throw 'Could not read the domain name from Active Directory (RootDSE). Give --ad-searchbase or --ad-server.' }
    }
    foreach ($base in $bases) {
        $entry = New-Entry ($prefix + $base)
        $searcher = [System.DirectoryServices.DirectorySearcher]::new($entry, $LdapFilter)
        $searcher.PageSize = 1000
        $searcher.SearchScope = 'Subtree'
        foreach ($p in $Property) { $null = $searcher.PropertiesToLoad.Add($p) }
        try {
            $found = $searcher.FindAll()
            try {
                foreach ($r in $found) {
                    $h = @{}
                    foreach ($p in $Property) {
                        $v = $r.Properties[$p.ToLowerInvariant()]
                        if ($v -and $v.Count) { $h[$p.ToLowerInvariant()] = $v[0] }
                    }
                    $h
                }
            }
            finally { $found.Dispose() }
        }
        catch { throw "Active Directory search in '$base' failed: $($_.Exception.Message)" }
        finally { $searcher.Dispose(); $entry.Dispose() }
    }
}

function Get-WCADComputer {
    <#
    .SYNOPSIS
    Finds computers to scan in Active Directory: enabled, recently active computer accounts, with filters for
    servers/clients/domain controllers, platform, operating system, name and OU. Needs no RSAT.
    .DESCRIPTION
    Reads computer objects over LDAP with ADSI (built into Windows PowerShell 5.1 and PowerShell 7 on Windows) and
    returns one object per computer with Target (DNS name, or the account name when it has none), Name, Kind,
    Platform, OperatingSystem, LastLogon and DistinguishedName. Disabled accounts are never returned.

    A computer counts as active when lastLogonTimestamp or pwdLastSet (computers change their password every 30
    days by default) is newer than -ActiveDays days; lastLogonTimestamp is only replicated every 9-14 days, so
    keep -ActiveDays well above 14. -ActiveDays 0 turns the check off.

    Objects without an operatingSystem attribute (failover cluster names, placeholders, accounts that never joined)
    are left out unless -IncludeUnknownOS is given.
    .EXAMPLE
    Get-WCADComputer -Kind Server -Platform Windows | Select-Object -ExpandProperty Target | Set-Content servers.txt
    .EXAMPLE
    Get-WCADComputer -SearchBase 'OU=Servers,DC=corp,DC=example' -OperatingSystem '*2016*','*2019*' -ActiveDays 30
    #>
    [CmdletBinding()]
    param(
        # Distinguished names of OUs/containers to search (default: the whole domain).
        [string[]]$SearchBase,
        # Domain controller or domain name to ask (default: the computer's own domain).
        [string]$Server,
        [pscredential]$Credential,
        [ValidateSet('All', 'Server', 'MemberServer', 'Client', 'DomainController')][string[]]$Kind = 'All',
        [ValidateSet('All', 'Windows', 'Linux', 'macOS', 'Other')][string[]]$Platform = 'All',
        # Wildcards matched against operatingSystem, e.g. '*Server 2022*'.
        [string[]]$OperatingSystem,
        [string[]]$ExcludeOperatingSystem,
        # Wildcards matched against the computer name and DNS name, e.g. 'TEST*', '*-old'.
        [string[]]$ExcludeName,
        [int]$ActiveDays = 90,
        # Extra LDAP filter that is AND-ed with the built-in one, e.g. '(description=*prod*)'.
        [string]$LdapFilter,
        [switch]$IncludeUnknownOS,
        [datetime]$Now = [datetime]::UtcNow,
        # Test seam: a script block that returns attribute hashtables instead of searching AD.
        [scriptblock]$Searcher,
        # Receives counts of what was left out and why (hashtable).
        [hashtable]$Statistics
    )
    $filter = '(&(objectCategory=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=2))' + $LdapFilter + ')'
    $props = 'name', 'dNSHostName', 'operatingSystem', 'operatingSystemVersion', 'lastLogonTimestamp', 'pwdLastSet', 'userAccountControl', 'distinguishedName', 'description'
    $records = if ($Searcher) { & $Searcher $filter $props } else {
        Invoke-WCADSearch -SearchBase $SearchBase -Server $Server -Credential $Credential -LdapFilter $filter -Property $props
    }
    $stats = if ($PSBoundParameters.ContainsKey('Statistics')) { $Statistics } else { @{} }
    foreach ($k in 'Found', 'Disabled', 'Inactive', 'UnknownOS', 'Kind', 'Platform', 'OperatingSystem', 'Name', 'Returned') { $stats[$k] = 0 }
    $cutoff = if ($ActiveDays -gt 0) { $Now.AddDays(-$ActiveDays) } else { $null }
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($r in @($records)) {
        if (-not $r) { continue }
        $stats.Found++
        $os = [string]$r['operatingsystem']
        $uac = if ($r['useraccountcontrol']) { [long]$r['useraccountcontrol'] } else { 0 }
        if ($uac -band $script:WCUacDisabled) { $stats.Disabled++; continue }
        $lastLogon = ConvertFrom-WCADFileTime $r['lastlogontimestamp']
        $pwdLastSet = ConvertFrom-WCADFileTime $r['pwdlastset']
        $lastSeen = @($lastLogon, $pwdLastSet | Where-Object { $_ } | Sort-Object -Descending | Select-Object -First 1)[0]
        if ($cutoff -and (-not $lastSeen -or $lastSeen -lt $cutoff)) { $stats.Inactive++; continue }
        if (-not $os -and -not $IncludeUnknownOS) { $stats.UnknownOS++; continue }
        $k = Get-WCADKind -OperatingSystem $os -UserAccountControl $uac
        if ($Kind -notcontains 'All') {
            # Server includes domain controllers; MemberServer does not.
            $okKind = @(switch ($Kind) { 'Server' { $k -in 'Server', 'DomainController' } 'MemberServer' { $k -eq 'Server' } default { $k -eq $_ } }) -contains $true
            if (-not $okKind) { $stats.Kind++; continue }
        }
        $plat = Get-WCADPlatform -OperatingSystem $os
        if ($Platform -notcontains 'All' -and $Platform -notcontains $plat -and -not ($plat -eq 'Unknown' -and $IncludeUnknownOS)) { $stats.Platform++; continue }
        if ($OperatingSystem -and -not @($OperatingSystem | Where-Object { $os -like $_ }).Count) { $stats.OperatingSystem++; continue }
        if ($ExcludeOperatingSystem -and @($ExcludeOperatingSystem | Where-Object { $os -like $_ }).Count) { $stats.OperatingSystem++; continue }
        $name = [string]$r['name']
        $dns = [string]$r['dnshostname']
        if ($ExcludeName -and @($ExcludeName | Where-Object { $name -like $_ -or ($dns -and $dns -like $_) }).Count) { $stats.Name++; continue }
        $target = if ($dns) { $dns } else { $name }
        if (-not $target -or -not $seen.Add($target)) { continue }
        $stats.Returned++
        [pscustomobject]@{
            Target                 = $target
            Name                   = $name
            DNSHostName            = $dns
            Kind                   = $k
            Platform               = $plat
            OperatingSystem        = $os
            OperatingSystemVersion = [string]$r['operatingsystemversion']
            LastLogon              = $lastSeen
            Description            = [string]$r['description']
            DistinguishedName      = [string]$r['distinguishedname']
        }
    }
}

function Export-WCTargetFile {
    <#
    .SYNOPSIS
    Writes computers from Get-WCADComputer to a target list for "remote --computers" / "merge --computers":
    a .txt file (one name per line, with the operating system and last logon as a # comment) or a .csv file.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [AllowEmptyCollection()][object[]]$Computer,
        # Lines written at the top of a .txt file as # comments.
        [string[]]$Header
    )
    $Path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { $null = New-Item -ItemType Directory -Path $dir -Force }
    $sorted = @($Computer | Sort-Object Kind, Target)
    $enc = [Text.UTF8Encoding]::new($false)
    if ($Path -match '\.csv$') {
        $rows = $sorted | Select-Object @{ n = 'ComputerName'; e = { $_.Target } }, Name, Kind, Platform, OperatingSystem, OperatingSystemVersion,
        @{ n = 'LastLogon'; e = { if ($_.LastLogon) { $_.LastLogon.ToString('yyyy-MM-dd') } } }, Description, DistinguishedName
        $text = if ($rows) { ($rows | ConvertTo-Csv -NoTypeInformation) -join "`r`n" } else { '"ComputerName","Name","Kind","Platform","OperatingSystem","OperatingSystemVersion","LastLogon","Description","DistinguishedName"' }
        [IO.File]::WriteAllText($Path, $text + "`r`n", $enc)
        return
    }
    $width = [Math]::Max(20, (@($sorted | ForEach-Object { $_.Target.Length }) + 0 | Measure-Object -Maximum).Maximum + 2)
    $lines = [System.Collections.Generic.List[string]]::new()
    foreach ($h in $Header) { $lines.Add("# $h") }
    foreach ($c in $sorted) {
        $info = @($c.OperatingSystem, $c.Kind, $(if ($c.LastLogon) { 'last seen ' + $c.LastLogon.ToString('yyyy-MM-dd') })) | Where-Object { $_ }
        $lines.Add($c.Target.PadRight($width) + '# ' + ($info -join '; '))
    }
    [IO.File]::WriteAllText($Path, ($lines -join "`r`n") + "`r`n", $enc)
}
