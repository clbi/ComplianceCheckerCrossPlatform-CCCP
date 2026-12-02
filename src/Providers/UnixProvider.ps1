# Providers for macOS and Linux. Like the Windows provider they are the ONLY place that touches the real
# system, and they only read. Every method has a counterpart in MockProvider.ps1 so checks can be tested
# with machine descriptions (tests/fixtures/linux-*.json, macos-*.json) on any OS.
#
# Shared methods (macOS and Linux):
#   IsElevated, GetOSInfo, RunCommand(cmd, args), GetFileInfo(path), GetFileContent(path),
#   GetDirectoryEntries(path), GetSysctl(name), GetService(name), GetInstalledSoftware(), GetSshdConfig(),
#   GetMounts(), GetManagedPolicies(product)
# Linux only: GetKernelModule(name).  macOS only: GetPreference(domain, key).
# Windows-only methods (registry ...) answer "not present" so mixed detection rules keep working.
#
# The parsers (ConvertFrom-WC*) are plain functions so they can be unit tested with captured output.

function Invoke-WCNativeCommand {
    <#
    .SYNOPSIS
    Runs a program with arguments (no shell) and returns ExitCode, Output (lines) and Error.
    Returns $null when the program does not exist. LC_ALL=C keeps the output parseable.
    #>
    param([Parameter(Mandatory)][string]$Command, [string[]]$Arguments = @(), [int]$TimeoutSeconds = 120)
    $exe = Get-Command -Name $Command -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $exe) {
        foreach ($dir in '/usr/sbin', '/sbin', '/usr/bin', '/bin', '/usr/libexec', '/usr/local/bin', '/opt/homebrew/bin') {
            $candidate = Join-Path $dir $Command
            if (Test-Path -LiteralPath $candidate -PathType Leaf) { $exe = [pscustomobject]@{ Source = $candidate }; break }
        }
    }
    if (-not $exe) { return $null }
    $psi = [System.Diagnostics.ProcessStartInfo]::new($exe.Source)
    foreach ($a in $Arguments) { $psi.ArgumentList.Add([string]$a) }
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.RedirectStandardInput = $true
    $psi.UseShellExecute = $false
    $psi.Environment['LC_ALL'] = 'C'
    $psi.Environment['LANG'] = 'C'
    $psi.Environment['SYSTEMD_PAGER'] = ''
    $p = [System.Diagnostics.Process]::Start($psi)
    $p.StandardInput.Close()
    $out = $p.StandardOutput.ReadToEndAsync()
    $err = $p.StandardError.ReadToEndAsync()
    if (-not $p.WaitForExit($TimeoutSeconds * 1000)) {
        try { $p.Kill($true) } catch { Write-Verbose "Could not stop $Command" }
        throw "'$Command $($Arguments -join ' ')' did not finish within $TimeoutSeconds seconds"
    }
    $p.WaitForExit()
    [pscustomobject]@{
        ExitCode = $p.ExitCode
        Output   = @($out.Result -split "`r?`n" | Where-Object { $_ -ne '' })
        Error    = $err.Result.Trim()
    }
}

function ConvertFrom-WCKeyValueText {
    <# Parses KEY=value / KEY="value" lines (os-release, systemctl show, sw_vers with ':'). #>
    param([string[]]$Lines, [string]$Separator = '=')
    $h = [ordered]@{}
    foreach ($l in $Lines) {
        $i = $l.IndexOf($Separator)
        if ($i -lt 1 -or $l.TrimStart().StartsWith('#')) { continue }
        $k = $l.Substring(0, $i).Trim()
        $v = $l.Substring($i + $Separator.Length).Trim()
        if ($v.Length -ge 2 -and (($v[0] -eq '"' -and $v[-1] -eq '"') -or ($v[0] -eq "'" -and $v[-1] -eq "'"))) { $v = $v.Substring(1, $v.Length - 2) }
        $h[$k] = $v
    }
    return $h
}

function ConvertFrom-WCSshdConfig {
    <# Parses "sshd -T" output into a dictionary (lower-case keys; repeated keys are joined with ', '). #>
    param([string[]]$Lines)
    $h = [ordered]@{}
    foreach ($l in $Lines) {
        $t = $l.Trim()
        if (-not $t -or $t.StartsWith('#')) { continue }
        $parts = $t -split '\s+', 2
        $k = $parts[0].ToLowerInvariant()
        $v = if ($parts.Count -gt 1) { $parts[1] } else { '' }
        if ($h.Contains($k)) { $h[$k] = "$($h[$k]), $v" } else { $h[$k] = $v }
    }
    return $h
}

function ConvertFrom-WCMountTable {
    <# Parses /proc/self/mounts (Linux) or the output of "mount" (macOS) into Device/Target/FsType/Options records. #>
    param([string[]]$Lines)
    foreach ($l in $Lines) {
        if ($l -match '^(?<dev>\S+) on (?<target>.+?) \((?<type>[^,)]+)(, (?<opts>[^)]*))?\)\s*$') {
            # macOS: /dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)
            [pscustomobject]@{ Device = $Matches.dev; Target = $Matches.target; FsType = $Matches.type; Options = @($Matches.opts -split ',\s*' | Where-Object { $_ }) }
        }
        elseif ($l -match '^(?<dev>\S+)\s+(?<target>\S+)\s+(?<type>\S+)\s+(?<opts>\S+)') {
            $target = $Matches.target -replace '\\040', ' '
            [pscustomobject]@{ Device = $Matches.dev; Target = $target; FsType = $Matches.type; Options = @($Matches.opts -split ',') }
        }
    }
}

function ConvertFrom-WCSystemdService {
    <# Turns "systemctl show -p LoadState,UnitFileState,ActiveState" output into a service record ($null = not installed). #>
    param([string]$Name, [string[]]$Lines)
    $s = ConvertFrom-WCKeyValueText -Lines $Lines
    if (-not $s.LoadState -or $s.LoadState -in 'not-found', 'error') { return $null }
    $state = [string]$s.UnitFileState
    $startType = switch -Regex ($state) {
        '^masked' { 'Masked' } '^enabled|^generated|^alias|^linked' { 'Enabled' } '^static' { 'Static' } '^indirect' { 'Indirect' }
        '^disabled' { 'Disabled' } default { if ($s.LoadState -eq 'masked') { 'Masked' } else { 'Unknown' } }
    }
    $active = $s.ActiveState -in 'active', 'activating', 'reloading'
    $enabled = $startType -in 'Enabled', 'Static', 'Indirect'
    [ordered]@{
        Name = $Name; Status = $(if ($active) { 'Running' } else { 'Stopped' }); StartType = $startType
        Enabled = $enabled; Active = $active; InUse = ($enabled -and $startType -ne 'Static') -or $active; UnitFileState = $state
    }
}

function ConvertFrom-WCPasswd {
    <# /etc/passwd lines -> Name, Uid, Gid, Home, Shell records. #>
    param([string[]]$Lines)
    foreach ($l in $Lines) {
        if (-not $l -or $l.StartsWith('#')) { continue }
        $f = $l.Split(':')
        if ($f.Count -lt 7) { continue }
        [pscustomobject]@{ Name = $f[0]; Password = $f[1]; Uid = [int64]$f[2]; Gid = [int64]$f[3]; Home = $f[5]; Shell = $f[6] }
    }
}

function ConvertFrom-WCShadow {
    <# /etc/shadow lines -> Name, Hash, LastChange, MinDays, MaxDays, WarnDays, Inactive records. #>
    param([string[]]$Lines)
    $toInt = { param($v) if ($v -match '^-?\d+$') { [int64]$v } else { $null } }
    foreach ($l in $Lines) {
        if (-not $l -or $l.StartsWith('#')) { continue }
        $f = $l.Split(':')
        if ($f.Count -lt 8) { continue }
        [pscustomobject]@{
            Name = $f[0]; Hash = $f[1]; LastChange = & $toInt $f[2]; MinDays = & $toInt $f[3]; MaxDays = & $toInt $f[4]
            WarnDays = & $toInt $f[5]; Inactive = & $toInt $f[6]
        }
    }
}

function Get-WCConfigValue {
    <#
    .SYNOPSIS
    Reads "key value" / "key = value" settings from config file lines (last match wins, like most daemons).
    #>
    param([string[]]$Lines, [Parameter(Mandatory)][string]$Key, [string]$Separator)
    $value = $null
    $sep = if ($Separator) { '\s*' + [regex]::Escape($Separator) + '\s*' } else { '(\s*=\s*|\s+)' }
    $rx = '^\s*' + [regex]::Escape($Key) + $sep + '(?<v>.*?)\s*$'
    foreach ($l in $Lines) {
        if ($l -match '^\s*[#;]') { continue }
        if ($l -match $rx) { $value = $Matches.v -replace '\s+#.*$', '' }
    }
    if ($null -ne $value -and $value.Length -ge 2 -and $value[0] -eq '"' -and $value[-1] -eq '"') { $value = $value.Substring(1, $value.Length - 2) }
    return $value
}

function Get-WCPolicyPath {
    <# Walks a policy document with a "/"-separated path (e.g. "EnableTrackingProtection/Value"). #>
    param($Document, [string]$Path)
    $cur = $Document
    foreach ($seg in $Path.Split('/')) {
        if ($null -eq $cur) { return $null }
        $cur = Get-WCValue $cur $seg
    }
    return $cur
}

function Add-WCUnixCommonMethods {
    param([Parameter(Mandatory)]$Provider)
    Add-WCProviderMethods $Provider @{
        RunCommand          = {
            param([string]$Command, [string[]]$Arguments)
            $key = "cmd:$Command $($Arguments -join ' ')"
            Get-WCProviderCached $this $key { Invoke-WCNativeCommand -Command $Command -Arguments $Arguments }
        }
        IsElevated          = {
            Get-WCProviderCached $this 'elevated' { $r = Invoke-WCNativeCommand -Command 'id' -Arguments '-u'; [bool]($r -and $r.Output -and $r.Output[0].Trim() -eq '0') }
        }
        GetFileInfo         = {
            param([string]$Path)
            if (-not (Test-Path -LiteralPath $Path)) { return $null }
            $i = Get-Item -LiteralPath $Path -Force
            $mode = $null
            try { $mode = [int]$i.UnixFileMode } catch { $mode = ConvertTo-WCFileMode $i.UnixMode }
            [ordered]@{
                Path = $Path; Exists = $true; Type = $(if ($i.PSIsContainer) { 'Directory' } elseif ($i.LinkType) { 'Link' } else { 'File' })
                Mode = $(if ($null -ne $mode) { [Convert]::ToString($mode -band 0xFFF, 8).PadLeft(4, '0') } else { $null })
                Owner = [string]$i.User; Group = [string]$i.Group; Size = $(if ($i.PSIsContainer) { $null } else { $i.Length })
                LastWriteTime = $i.LastWriteTime; Target = $i.Target
            }
        }
        GetFileContent      = {
            param([string]$Path)
            if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
            try { return , @(Get-Content -LiteralPath $Path -ErrorAction Stop) }
            catch [System.UnauthorizedAccessException] { throw "Permission denied reading $Path (run as root)" }
            catch { if ($_.Exception.Message -match 'denied') { throw "Permission denied reading $Path (run as root)" } else { throw } }
        }
        GetDirectoryEntries = {
            param([string]$Path)
            if (-not (Test-Path -LiteralPath $Path -PathType Container)) { return @() }
            return @(Get-ChildItem -LiteralPath $Path -Force -ErrorAction SilentlyContinue | Sort-Object Name | ForEach-Object Name)
        }
        GetSshdConfig       = {
            Get-WCProviderCached $this 'sshd' {
                $sshd = @('/usr/sbin/sshd', '/usr/local/sbin/sshd') | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
                if (-not $sshd) { return $null }
                $r = Invoke-WCNativeCommand -Command $sshd -Arguments '-T'
                if (-not $r -or $r.ExitCode -ne 0 -or -not $r.Output) { throw "sshd -T failed (run as root): $($r.Error)" }
                ConvertFrom-WCSshdConfig -Lines $r.Output
            }
        }
        GetRegistryValue    = { param([string]$Path, [string]$Name) $null }
        TestRegistryKey     = { param([string]$Path) $false }
        GetRegistrySubKeys  = { param([string]$Path) @() }
        GetEventLog         = { param([string]$Name) $null }
        GetHotFixes         = { @() }
    }
}

function New-WCLinuxProvider {
    <#
    .SYNOPSIS
    Creates the provider that reads configuration from the local Linux computer (read-only).
    #>
    [CmdletBinding()]
    param()
    $p = [pscustomobject]@{ Name = 'Linux'; Cache = @{} }
    Add-WCUnixCommonMethods $p
    Add-WCProviderMethods $p @{
        GetOSInfo            = {
            Get-WCProviderCached $this 'os' {
                $rel = if (Test-Path /etc/os-release) { ConvertFrom-WCKeyValueText -Lines (Get-Content /etc/os-release) } else { [ordered]@{} }
                $kernel = (Invoke-WCNativeCommand -Command 'uname' -Arguments '-r').Output | Select-Object -First 1
                $arch = (Invoke-WCNativeCommand -Command 'uname' -Arguments '-m').Output | Select-Object -First 1
                $target = Invoke-WCNativeCommand -Command 'systemctl' -Arguments 'get-default'
                $graphical = [bool]($target -and $target.Output -and $target.Output[0] -match 'graphical')
                $domain = $null
                if (Test-Path /etc/sssd/sssd.conf -ErrorAction SilentlyContinue) {
                    try { $domain = Get-WCConfigValue -Lines (Get-Content /etc/sssd/sssd.conf -ErrorAction Stop) -Key 'domains' } catch { $domain = 'sssd' }
                }
                [ordered]@{
                    Family = 'Linux'; ComputerName = [Environment]::MachineName
                    Caption = $(if ($rel.PRETTY_NAME) { $rel.PRETTY_NAME } else { 'Linux' }); Version = $rel.VERSION_ID; Build = $kernel
                    DisplayVersion = $rel.VERSION_CODENAME; EditionId = $rel.ID; Distribution = $rel.ID; DistributionLike = $rel.ID_LIKE
                    Kernel = $kernel; Architecture = $arch; IsServer = -not $graphical; IsDomainController = $false
                    PartOfDomain = [bool]$domain; Domain = $domain; ProductType = $(if ($graphical) { 1 } else { 3 })
                }
            }
        }
        GetSysctl            = {
            param([string]$Name)
            $path = '/proc/sys/' + ($Name -replace '\.', '/')
            if (-not (Test-Path -LiteralPath $path)) { return $null }
            try { return ((Get-Content -LiteralPath $path -Raw -ErrorAction Stop).Trim() -replace '\s+', ' ') } catch { return $null }
        }
        GetService           = {
            param([string]$Name)
            $r = Invoke-WCNativeCommand -Command 'systemctl' -Arguments 'show', $Name, '--property=LoadState,UnitFileState,ActiveState,SubState', '--no-pager'
            if (-not $r -or $r.ExitCode -ne 0) { return $null }
            ConvertFrom-WCSystemdService -Name $Name -Lines $r.Output
        }
        GetInstalledSoftware = {
            Get-WCProviderCached $this 'software' {
                $list = [System.Collections.Generic.List[object]]::new()
                $dpkg = Invoke-WCNativeCommand -Command 'dpkg-query' -Arguments '-W', '-f=${db:Status-Abbrev}\t${binary:Package}\t${Version}\t${Maintainer}\n'
                if ($dpkg -and $dpkg.ExitCode -eq 0) {
                    foreach ($l in $dpkg.Output) {
                        $f = $l.Split("`t")
                        if ($f.Count -ge 3 -and $f[0].StartsWith('ii')) { $list.Add([ordered]@{ Name = ($f[1] -replace ':\w+$', ''); Version = $f[2]; Publisher = $(if ($f.Count -gt 3) { $f[3] } else { '' }); Source = 'dpkg' }) }
                    }
                }
                $rpm = Invoke-WCNativeCommand -Command 'rpm' -Arguments '-qa', '--qf', '%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\n'
                if ($rpm -and $rpm.ExitCode -eq 0 -and $list.Count -eq 0) {
                    foreach ($l in $rpm.Output) { $f = $l.Split("`t"); if ($f.Count -ge 2 -and $f[0] -ne 'gpg-pubkey') { $list.Add([ordered]@{ Name = $f[0]; Version = $f[1]; Publisher = $(if ($f.Count -gt 2) { $f[2] } else { '' }); Source = 'rpm' }) } }
                }
                $pacman = if ($list.Count -eq 0) { Invoke-WCNativeCommand -Command 'pacman' -Arguments '-Q' } else { $null }
                if ($pacman -and $pacman.ExitCode -eq 0) {
                    foreach ($l in $pacman.Output) { $f = $l -split '\s+'; if ($f.Count -ge 2) { $list.Add([ordered]@{ Name = $f[0]; Version = $f[1]; Publisher = ''; Source = 'pacman' }) } }
                }
                $apk = if ($list.Count -eq 0) { Invoke-WCNativeCommand -Command 'apk' -Arguments 'info', '-v' } else { $null }
                if ($apk -and $apk.ExitCode -eq 0) {
                    foreach ($l in $apk.Output) { if ($l -match '^(?<n>.+)-(?<v>\d[^-]*-r\d+)$') { $list.Add([ordered]@{ Name = $Matches.n; Version = $Matches.v; Publisher = ''; Source = 'apk' }) } }
                }
                , $list.ToArray()
            }
        }
        GetMounts            = { Get-WCProviderCached $this 'mounts' { , @(ConvertFrom-WCMountTable -Lines (Get-Content /proc/self/mounts)) } }
        GetKernelModule      = {
            param([string]$Name)
            $config = Get-WCProviderCached $this 'modprobe' {
                $r = Invoke-WCNativeCommand -Command 'modprobe' -Arguments '--showconfig'
                $cfg = @{ Blacklist = [System.Collections.Generic.HashSet[string]]::new(); Install = @{} }
                if ($r -and $r.ExitCode -eq 0) {
                    foreach ($l in $r.Output) {
                        if ($l -match '^blacklist\s+(\S+)') { $null = $cfg.Blacklist.Add(($Matches[1] -replace '-', '_')) }
                        elseif ($l -match '^install\s+(\S+)\s+(.+)$') { $cfg.Install[($Matches[1] -replace '-', '_')] = $Matches[2].Trim() }
                    }
                }
                $cfg
            }
            $n = $Name -replace '-', '_'
            $loaded = $false
            if (Test-Path /proc/modules) { $loaded = [bool](Get-Content /proc/modules | Where-Object { ($_ -split '\s+')[0] -eq $n }) }
            $info = Invoke-WCNativeCommand -Command 'modinfo' -Arguments '-n', $Name
            $available = [bool]($info -and $info.ExitCode -eq 0 -and $info.Output -and $info.Output[0] -notmatch '^\(builtin\)$')
            $builtin = [bool]($info -and $info.ExitCode -eq 0 -and $info.Output -and $info.Output[0] -match 'builtin')
            $install = $config.Install[$n]
            [ordered]@{
                Name = $Name; Loaded = $loaded; Available = $available; BuiltIn = $builtin; Blacklisted = $config.Blacklist.Contains($n)
                InstallCommand = $install; InstallDisabled = [bool]($install -match '^/(usr/)?bin/(true|false)\b')
            }
        }
        GetManagedPolicies   = {
            param([string]$Product)
            Get-WCProviderCached $this "policy:$Product" {
                $dirs = switch ($Product) {
                    'chrome' { @('/etc/opt/chrome/policies/managed') }
                    'chromium' { @('/etc/chromium/policies/managed', '/etc/chromium-browser/policies/managed') }
                    'edge' { @('/etc/opt/edge/policies/managed') }
                    default { @() }
                }
                $files = foreach ($d in $dirs) { if (Test-Path -LiteralPath $d) { Get-ChildItem -LiteralPath $d -Filter '*.json' -File | Sort-Object Name | ForEach-Object FullName } }
                $wrapped = $false
                if ($Product -eq 'firefox') {
                    $wrapped = $true
                    $files = @('/etc/firefox/policies/policies.json', '/usr/lib/firefox/distribution/policies.json', '/usr/lib64/firefox/distribution/policies.json',
                        '/usr/lib/firefox-esr/distribution/policies.json', '/opt/firefox/distribution/policies.json') | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
                }
                if (-not $files) { return $null }
                $merged = [ordered]@{}
                foreach ($f in @($files)) {
                    $doc = Read-WCJsonFile -Path $f
                    if ($wrapped) { $doc = $doc.policies }
                    if ($doc -is [System.Collections.IDictionary]) { foreach ($k in $doc.Keys) { $merged[$k] = $doc[$k] } }
                }
                $merged
            }
        }
    }
    return $p
}

function New-WCMacProvider {
    <#
    .SYNOPSIS
    Creates the provider that reads configuration from the local Mac (read-only).
    #>
    [CmdletBinding()]
    param()
    $p = [pscustomobject]@{ Name = 'macOS'; Cache = @{} }
    Add-WCUnixCommonMethods $p
    Add-WCProviderMethods $p @{
        GetOSInfo            = {
            Get-WCProviderCached $this 'os' {
                $sw = ConvertFrom-WCKeyValueText -Lines (Invoke-WCNativeCommand -Command 'sw_vers').Output -Separator ':'
                $ver = [string]$sw.ProductVersion
                $major = [int](($ver -split '\.')[0])
                $names = @{ 11 = 'Big Sur'; 12 = 'Monterey'; 13 = 'Ventura'; 14 = 'Sonoma'; 15 = 'Sequoia'; 26 = 'Tahoe' }
                $kernel = (Invoke-WCNativeCommand -Command 'uname' -Arguments '-r').Output | Select-Object -First 1
                $arch = (Invoke-WCNativeCommand -Command 'uname' -Arguments '-m').Output | Select-Object -First 1
                $ad = Invoke-WCNativeCommand -Command 'dsconfigad' -Arguments '-show'
                $domain = if ($ad -and $ad.Output) { (ConvertFrom-WCKeyValueText -Lines $ad.Output -Separator '=')['Active Directory Domain'] } else { $null }
                $model = (Invoke-WCNativeCommand -Command 'sysctl' -Arguments '-n', 'hw.model').Output | Select-Object -First 1
                [ordered]@{
                    Family = 'macOS'; ComputerName = [Environment]::MachineName; Caption = "macOS $ver"; Version = $ver; Build = $sw.BuildVersion
                    DisplayVersion = $names[$major]; EditionId = $model; Distribution = 'macos'; Kernel = $kernel; Architecture = $arch
                    IsServer = $false; IsDomainController = $false; PartOfDomain = [bool]$domain; Domain = $domain; ProductType = 1
                }
            }
        }
        GetSysctl            = {
            param([string]$Name)
            $r = Invoke-WCNativeCommand -Command 'sysctl' -Arguments '-n', $Name
            if (-not $r -or $r.ExitCode -ne 0 -or -not $r.Output) { return $null }
            return $r.Output[0].Trim()
        }
        GetService           = {
            # launchd job label, e.g. com.openssh.sshd. StartType Disabled when "launchctl print-disabled" says so.
            param([string]$Name)
            $disabled = Get-WCProviderCached $this 'launchd-disabled' {
                $h = @{}
                $r = Invoke-WCNativeCommand -Command 'launchctl' -Arguments 'print-disabled', 'system'
                if ($r) { foreach ($l in $r.Output) { if ($l -match '"(?<l>[^"]+)"\s*=>\s*(?<v>\w+)') { $h[$Matches.l] = $Matches.v -in 'disabled', 'true' } } }
                $h
            }
            $r = Invoke-WCNativeCommand -Command 'launchctl' -Arguments 'print', "system/$Name"
            $loaded = [bool]($r -and $r.ExitCode -eq 0)
            $running = $loaded -and [bool]($r.Output | Where-Object { $_ -match '^\s*state = running' })
            $plist = @("/System/Library/LaunchDaemons/$Name.plist", "/Library/LaunchDaemons/$Name.plist") | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
            if (-not $loaded -and -not $plist -and -not $disabled.ContainsKey($Name)) { return $null }
            $isDisabled = $disabled.ContainsKey($Name) -and $disabled[$Name]
            $enabled = $loaded -or ($plist -and -not $isDisabled -and $disabled.ContainsKey($Name))
            [ordered]@{
                Name = $Name; Status = $(if ($running) { 'Running' } else { 'Stopped' }); StartType = $(if ($isDisabled) { 'Disabled' } elseif ($loaded) { 'Enabled' } else { 'NotLoaded' })
                Enabled = [bool]$enabled; Active = $running; InUse = [bool]($loaded -or $running)
            }
        }
        GetInstalledSoftware = {
            Get-WCProviderCached $this 'software' {
                $list = [System.Collections.Generic.List[object]]::new()
                foreach ($dir in '/Applications', '/Applications/Utilities', '/Library/Application Support') {
                    if (-not (Test-Path -LiteralPath $dir)) { continue }
                    foreach ($app in Get-ChildItem -LiteralPath $dir -Filter '*.app' -Directory -ErrorAction SilentlyContinue) {
                        $plist = Join-Path $app.FullName 'Contents/Info.plist'
                        if (-not (Test-Path -LiteralPath $plist)) { continue }
                        $j = Invoke-WCNativeCommand -Command 'plutil' -Arguments '-convert', 'json', '-o', '-', $plist
                        $info = $null
                        if ($j -and $j.ExitCode -eq 0) { try { $info = ($j.Output -join "`n") | ConvertFrom-Json -AsHashtable } catch { $info = $null } }
                        $ver = if ($info) { $info['CFBundleShortVersionString'] } else { $null }
                        if (-not $ver -and $info) { $ver = $info['CFBundleVersion'] }
                        $list.Add([ordered]@{ Name = $app.BaseName; Version = [string]$ver; Publisher = $(if ($info) { [string]$info['CFBundleIdentifier'] } else { '' }); Path = $app.FullName; Source = 'app' })
                    }
                }
                , $list.ToArray()
            }
        }
        GetMounts            = { Get-WCProviderCached $this 'mounts' { , @(ConvertFrom-WCMountTable -Lines (Invoke-WCNativeCommand -Command 'mount').Output) } }
        GetPreference        = {
            # Managed (MDM profile) value first, then /Library/Preferences. $Domain can also be a full plist path.
            param([string]$Domain, [string]$Key)
            $files = if ($Domain -like '/*') { @($Domain) } else { @("/Library/Managed Preferences/$Domain.plist", "/Library/Preferences/$Domain.plist") }
            foreach ($f in $files) {
                if (-not (Test-Path -LiteralPath $f)) { continue }
                $r = Invoke-WCNativeCommand -Command 'plutil' -Arguments '-extract', $Key, 'json', '-o', '-', $f
                if ($r -and $r.ExitCode -eq 0 -and $r.Output) {
                    $v = ($r.Output -join "`n") | ConvertFrom-Json -AsHashtable -NoEnumerate
                    return , $v
                }
                # Dates and data cannot be converted to JSON: read them as raw text instead.
                $raw = Invoke-WCNativeCommand -Command 'plutil' -Arguments '-extract', $Key, 'raw', '-o', '-', $f
                if ($raw -and $raw.ExitCode -eq 0 -and $raw.Output) { return ($raw.Output -join "`n").Trim() }
            }
            return $null
        }
        GetManagedPolicies   = {
            param([string]$Product)
            Get-WCProviderCached $this "policy:$Product" {
                $domain = switch ($Product) { 'chrome' { 'com.google.Chrome' } 'chromium' { 'org.chromium.Chromium' } 'edge' { 'com.microsoft.Edge' } 'firefox' { 'org.mozilla.firefox' } }
                $merged = $null
                $plist = "/Library/Managed Preferences/$domain.plist"
                if ($domain -and (Test-Path -LiteralPath $plist)) {
                    $r = Invoke-WCNativeCommand -Command 'plutil' -Arguments '-convert', 'json', '-o', '-', $plist
                    if ($r -and $r.ExitCode -eq 0) { $merged = ConvertTo-WCCaseInsensitive (($r.Output -join "`n") | ConvertFrom-Json -AsHashtable) }
                }
                if ($Product -eq 'firefox') {
                    $json = '/Applications/Firefox.app/Contents/Resources/distribution/policies.json'
                    if (Test-Path -LiteralPath $json) {
                        $doc = (Read-WCJsonFile -Path $json).policies
                        if ($doc) { if (-not $merged) { $merged = [ordered]@{} }; foreach ($k in $doc.Keys) { if (-not $merged.Contains($k)) { $merged[$k] = $doc[$k] } } }
                    }
                }
                $merged
            }
        }
    }
    return $p
}

# ---------------------------------------------------------------------------------------------
# Helpers for macOS / Linux script checks (read through the provider, so they work with the mock).

function Get-WCUnixAccount {
    <# Accounts from /etc/passwd as Name/Uid/Gid/Home/Shell records. #>
    param([Parameter(Mandatory)]$Provider)
    $lines = $Provider.GetFileContent('/etc/passwd')
    if ($null -eq $lines) { throw '/etc/passwd could not be read' }
    @(ConvertFrom-WCPasswd -Lines $lines)
}

function Get-WCUnixShadow {
    <# Entries from /etc/shadow (needs root). #>
    param([Parameter(Mandatory)]$Provider)
    $lines = $Provider.GetFileContent('/etc/shadow')
    if ($null -eq $lines) { throw '/etc/shadow could not be read' }
    @(ConvertFrom-WCShadow -Lines $lines)
}

function Get-WCUnixGroupMember {
    <# Members of a group in /etc/group (explicit members plus users whose primary group it is). #>
    param([Parameter(Mandatory)]$Provider, [Parameter(Mandatory)][string]$Group)
    $lines = $Provider.GetFileContent('/etc/group')
    if ($null -eq $lines) { return $null }
    $entry = $lines | Where-Object { $_ -match "^$([regex]::Escape($Group)):" } | Select-Object -First 1
    if (-not $entry) { return $null }
    $f = $entry.Split(':')
    $members = @($f[3].Split(',') | Where-Object { $_ })
    $gid = [int64]$f[2]
    $primary = @(Get-WCUnixAccount $Provider | Where-Object { $_.Gid -eq $gid } | ForEach-Object Name)
    , @(@($members) + @($primary) | Select-Object -Unique)
}

function Get-WCLoginDefsValue {
    <# A value from /etc/login.defs with a default. #>
    param([Parameter(Mandatory)]$Provider, [Parameter(Mandatory)][string]$Key, $Default)
    $lines = $Provider.GetFileContent('/etc/login.defs')
    $v = if ($lines) { Get-WCConfigValue -Lines $lines -Key $Key } else { $null }
    if ($null -eq $v) { return $Default }
    return $v
}

function Get-WCActiveService {
    <# Returns the names of the given services that are active (running). #>
    param([Parameter(Mandatory)]$Provider, [Parameter(Mandatory)][string[]]$Name)
    foreach ($n in $Name) { $s = $Provider.GetService($n); if ($s -and (Get-WCValue $s 'Active')) { $n } }
}

function Get-WCInstalledPackage {
    <# Installed packages / applications whose name matches a regular expression. #>
    param([Parameter(Mandatory)]$Provider, [Parameter(Mandatory)][string]$Pattern)
    @($Provider.GetInstalledSoftware() | Where-Object { $_ -and ([string](Get-WCValue $_ 'Name')) -match $Pattern })
}

function Test-WCLinuxFamily {
    <# True when the distribution (ID / ID_LIKE) belongs to a family: debian, redhat or suse. #>
    param($OS, [ValidateSet('debian', 'redhat', 'suse')][string]$Family)
    $ids = "$(Get-WCValue $OS 'Distribution') $(Get-WCValue $OS 'DistributionLike')"
    switch ($Family) {
        'debian' { return $ids -match '\b(debian|ubuntu)\b' }
        'redhat' { return $ids -match '\b(rhel|fedora|centos|rocky|almalinux|ol|amzn)\b' }
        'suse' { return $ids -match '\b(suse|sles|opensuse)' }
    }
}

function Get-WCLinuxFirewall {
    <#
    .SYNOPSIS
    Detects the active Linux host firewall (ufw, firewalld, nftables, iptables) and its default incoming policy.
    #>
    param([Parameter(Mandatory)]$Provider)
    $o = [ordered]@{ Active = $false; DefaultDeny = $false; Product = $null; Policy = $null; Detail = '' }
    $notes = @()
    $ufw = $Provider.RunCommand('ufw', [string[]]@('status', 'verbose'))
    if ($ufw) {
        $text = (@($ufw.Output) -join "`n")
        if ($text -match 'Status:\s*active') {
            $o.Active = $true; $o.Product = 'ufw'
            if ($text -match 'Default:\s*(\w+)\s*\(incoming\)') { $o.Policy = $Matches[1]; $o.DefaultDeny = $Matches[1] -in 'deny', 'reject' }
            $o.Detail = 'ufw status: active'
            return [pscustomobject]$o
        }
        $notes += "ufw: $(if ($text -match 'inactive') { 'inactive' } else { 'unknown' })"
    }
    $fwd = $Provider.GetService('firewalld.service')
    if ($fwd -and (Get-WCValue $fwd 'Active')) {
        $zone = @($Provider.RunCommand('firewall-cmd', [string[]]@('--get-default-zone')).Output) | Select-Object -First 1
        $target = @($Provider.RunCommand('firewall-cmd', [string[]]@('--permanent', "--zone=$zone", '--get-target')).Output) | Select-Object -First 1
        $o.Active = $true; $o.Product = 'firewalld'; $o.Policy = "zone $zone, target $target"
        $o.DefaultDeny = [bool]$target -and $target -ne 'ACCEPT'
        $o.Detail = 'firewalld is running'
        return [pscustomobject]$o
    }
    elseif ($fwd) { $notes += 'firewalld: not running' }
    $nft = $Provider.RunCommand('nft', [string[]]@('list', 'ruleset'))
    if ($nft -and $nft.ExitCode -eq 0) {
        $inputChains = @($nft.Output | Where-Object { $_ -match 'hook\s+input\b' })
        if ($inputChains.Count) {
            $o.Active = $true; $o.Product = 'nftables'
            $drop = @($inputChains | Where-Object { $_ -match 'policy\s+drop' })
            $o.DefaultDeny = $drop.Count -gt 0
            $o.Policy = if ($o.DefaultDeny) { 'input chain policy drop' } else { 'input chain policy accept' }
            $o.Detail = "$($inputChains.Count) nftables input chain(s)"
            return [pscustomobject]$o
        }
        $notes += 'nftables: no input chain'
    }
    $ipt = $Provider.RunCommand('iptables', [string[]]@('-S', 'INPUT'))
    if ($ipt -and $ipt.ExitCode -eq 0) {
        $policy = @($ipt.Output | Where-Object { $_ -match '^-P INPUT' }) | Select-Object -First 1
        $rules = @($ipt.Output | Where-Object { $_ -match '^-A INPUT' }).Count
        if ($policy -match 'DROP|REJECT' -or $rules -gt 0) {
            $o.Active = $true; $o.Product = 'iptables'; $o.Policy = "$policy ($rules rule(s))"
            $o.DefaultDeny = $policy -match 'DROP|REJECT'
            $o.Detail = 'iptables INPUT rules'
            return [pscustomobject]$o
        }
        $notes += 'iptables: INPUT accepts everything'
    }
    if (-not $ufw -and -not $fwd -and -not $nft -and -not $ipt) { $notes += 'no firewall tools found' }
    $o.Detail = $notes -join '; '
    [pscustomobject]$o
}

function Get-WCMacPasswordPolicy {
    <#
    .SYNOPSIS
    The effective macOS password policy from a configuration profile (com.apple.mobiledevice.passwordpolicy)
    and the local account policy ("pwpolicy -getaccountpolicies"). Missing settings are $null.
    #>
    param([Parameter(Mandatory)]$Provider)
    $p = [ordered]@{ MinLength = $null; MaxFailedAttempts = $null; MaxAgeDays = $null; History = $null; Source = @() }
    $domain = 'com.apple.mobiledevice.passwordpolicy'
    foreach ($k in @(@('MinLength', 'minLength'), @('MaxFailedAttempts', 'maxFailedAttempts'), @('MaxAgeDays', 'maxPINAgeInDays'), @('History', 'pinHistory'))) {
        $v = $Provider.GetPreference($domain, $k[1])
        if ($null -ne $v) { $p[$k[0]] = [int]$v; if ($p.Source -notcontains 'profile') { $p.Source += 'profile' } }
    }
    $r = $Provider.RunCommand('pwpolicy', [string[]]@('-getaccountpolicies'))
    if ($r -and $r.ExitCode -eq 0) {
        $text = @($r.Output) -join "`n"
        $found = $false
        if ($null -eq $p.MinLength -and $text -match "matches\s+'\.\{(\d+),") { $p.MinLength = [int]$Matches[1]; $found = $true }
        if ($null -eq $p.MaxFailedAttempts -and $text -match '<key>policyAttributeMaximumFailedAuthentications</key>\s*<integer>(\d+)') { $p.MaxFailedAttempts = [int]$Matches[1]; $found = $true }
        if ($null -eq $p.MaxAgeDays -and $text -match '<key>policyAttributeExpiresEveryNDays</key>\s*<integer>(\d+)') { $p.MaxAgeDays = [int]$Matches[1]; $found = $true }
        if ($null -eq $p.History -and $text -match '<key>policyAttributePasswordHistoryDepth</key>\s*<integer>(\d+)') { $p.History = [int]$Matches[1]; $found = $true }
        if ($found) { $p.Source += 'pwpolicy' }
    }
    [pscustomobject]$p
}
