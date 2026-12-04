# The Windows provider is the ONLY place that touches the real system.
# Every method has a counterpart in MockProvider.ps1 so the engine and checks can be
# unit tested on any OS. Read methods never change the system; the Set* methods are only
# called by Invoke-WCRemediation when the user passes --remediate --apply.

function Add-WCProviderMethods {
    param([Parameter(Mandatory)]$Provider, [Parameter(Mandatory)][hashtable]$Methods)
    foreach ($name in $Methods.Keys) {
        $Provider | Add-Member -MemberType ScriptMethod -Name $name -Value $Methods[$name] -Force
    }
}

function Get-WCProviderCached {
    <# Simple per-provider memoisation helper used inside provider methods. #>
    param($Provider, [string]$Key, [scriptblock]$Factory)
    if (-not $Provider.Cache.ContainsKey($Key)) { $Provider.Cache[$Key] = & $Factory }
    return $Provider.Cache[$Key]
}

function ConvertTo-WCNativeRegistryPath {
    param([string]$Path)
    $c = ConvertTo-WCCanonicalRegistryPath $Path
    $c = $c -replace '^HKLM:', 'HKEY_LOCAL_MACHINE' -replace '^HKCU:', 'HKEY_CURRENT_USER' -replace '^HKU:', 'HKEY_USERS' -replace '^HKCR:', 'HKEY_CLASSES_ROOT'
    return "Registry::$c"
}

function Get-WCWindowsMachineId {
    <#
    .SYNOPSIS
    Stable id of this computer for CCCP Server: the SMBIOS system UUID, or the Windows MachineGuid when the
    firmware gives none (all zeros or all F's on some virtual machines and white-box computers). Lower case.
    #>
    $uuid = try { [string](Get-CimInstance -ClassName Win32_ComputerSystemProduct -ErrorAction Stop).UUID } catch { '' }
    if ($uuid -and $uuid -notmatch '^[0-]+$' -and $uuid -notmatch '^[Ff-]+$') { return $uuid.ToLowerInvariant() }
    $guid = try { [string](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name MachineGuid -ErrorAction Stop).MachineGuid } catch { '' }
    return $guid.ToLowerInvariant()
}

function New-WCWindowsProvider {
    <#
    .SYNOPSIS
    Creates the provider that reads configuration from the local Windows machine.
    #>
    [CmdletBinding()]
    param()
    $p = [pscustomobject]@{ Name = 'Windows'; Cache = @{} }

    Add-WCProviderMethods $p @{
        IsElevated     = {
            if (-not $script:WCIsWindows) { return $false }
            $id = [Security.Principal.WindowsIdentity]::GetCurrent()
            return ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        }

        GetOSInfo      = {
            Get-WCProviderCached $this 'os' {
                $os = Get-CimInstance -ClassName Win32_OperatingSystem
                $cs = Get-CimInstance -ClassName Win32_ComputerSystem
                $cv = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
                $machineId = Get-WCWindowsMachineId
                $display = if ($cv.PSObject.Properties['DisplayVersion']) { $cv.DisplayVersion } elseif ($cv.PSObject.Properties['ReleaseId']) { $cv.ReleaseId } else { '' }
                [ordered]@{
                    ComputerName       = $env:COMPUTERNAME
                    MachineId          = $machineId
                    Caption            = $os.Caption
                    Version            = $os.Version
                    Build              = [int]$os.BuildNumber
                    UBR                = if ($cv.PSObject.Properties['UBR']) { [int]$cv.UBR } else { 0 }
                    DisplayVersion     = $display
                    EditionId          = $cv.EditionID
                    InstallationType   = $cv.InstallationType
                    ProductType        = [int]$os.ProductType
                    IsServer           = ([int]$os.ProductType -ne 1)
                    IsDomainController = ([int]$os.ProductType -eq 2)
                    PartOfDomain       = [bool]$cs.PartOfDomain
                    Domain             = $cs.Domain
                    Architecture       = $os.OSArchitecture
                    LastBootUpTime     = $os.LastBootUpTime
                }
            }
        }

        GetRegistryValue = {
            param([string]$Path, [string]$Name)
            $native = ConvertTo-WCNativeRegistryPath $Path
            try { $key = Get-Item -LiteralPath $native -ErrorAction Stop } catch { return $null }
            try {
                $names = $key.GetValueNames()
                if ($Name -notin $names) { return $null }
                return $key.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            }
            finally { $key.Close() }
        }

        TestRegistryKey = {
            param([string]$Path)
            return [bool](Test-Path -LiteralPath (ConvertTo-WCNativeRegistryPath $Path))
        }

        GetRegistrySubKeys = {
            param([string]$Path)
            $native = ConvertTo-WCNativeRegistryPath $Path
            if (-not (Test-Path -LiteralPath $native)) { return @() }
            return @(Get-ChildItem -LiteralPath $native -ErrorAction SilentlyContinue | ForEach-Object { $_.PSChildName })
        }

        GetSecurityPolicy = {
            Get-WCProviderCached $this 'secpol' {
                $tmp = Join-Path ([IO.Path]::GetTempPath()) ("wc-secpol-{0}.inf" -f [guid]::NewGuid())
                try {
                    $null = & secedit.exe /export /cfg $tmp /areas SECURITYPOLICY USER_RIGHTS /quiet 2>&1
                    if (-not (Test-Path $tmp)) { throw 'secedit export failed (is the session elevated?)' }
                    ConvertFrom-WCSecurityTemplate -Lines (Get-Content -LiteralPath $tmp)
                }
                finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
            }
        }

        GetAuditPolicy = {
            Get-WCProviderCached $this 'auditpol' {
                $csv = & auditpol.exe /get /category:* /r 2>$null
                if ($LASTEXITCODE -ne 0 -or -not $csv) { throw 'auditpol failed (is the session elevated?)' }
                $rows = @($csv | Where-Object { $_ -and $_.Trim() } | ConvertFrom-Csv)
                $backup = $null
                foreach ($r in $rows) {
                    $guid = $r.'Subcategory GUID'
                    $setting = $null
                    if ($r.PSObject.Properties['Setting Value'] -and "$($r.'Setting Value')" -match '^\d+$') { $setting = [int]$r.'Setting Value' }
                    if ($null -eq $setting) {
                        switch ($r.'Inclusion Setting') {
                            'Success and Failure' { $setting = 3 } 'Success' { $setting = 1 } 'Failure' { $setting = 2 } 'No Auditing' { $setting = 0 }
                        }
                    }
                    if ($null -eq $setting) {
                        # Localised Windows: fall back to the language-neutral backup format.
                        if ($null -eq $backup) {
                            $tmp = Join-Path ([IO.Path]::GetTempPath()) ("wc-audit-{0}.csv" -f [guid]::NewGuid())
                            $null = & auditpol.exe /backup /file:$tmp 2>$null
                            $backup = @{}
                            if (Test-Path $tmp) {
                                Import-Csv $tmp | Where-Object { $_.'Subcategory GUID' } | ForEach-Object { $backup[$_.'Subcategory GUID'.ToUpperInvariant()] = [int]$_.'Setting Value' }
                                Remove-Item $tmp -Force -ErrorAction SilentlyContinue
                            }
                        }
                        $k = ([string]$guid).ToUpperInvariant()
                        $setting = if ($backup.ContainsKey($k)) { $backup[$k] } else { 0 }
                    }
                    [ordered]@{ Subcategory = $r.Subcategory; Guid = $guid; Setting = $setting }
                }
            }
        }

        GetService = {
            param([string]$Name)
            $s = Get-Service -Name $Name -ErrorAction SilentlyContinue | Select-Object -First 1
            if (-not $s) { return $null }
            return [ordered]@{ Name = $s.Name; DisplayName = $s.DisplayName; Status = $s.Status.ToString(); StartType = $s.StartType.ToString() }
        }

        GetOptionalFeature = {
            param([string]$Name)
            $features = Get-WCProviderCached $this 'features' {
                $h = @{}
                Get-CimInstance -ClassName Win32_OptionalFeature -ErrorAction SilentlyContinue | ForEach-Object {
                    $state = switch ([int]$_.InstallState) { 1 { 'Enabled' } 2 { 'Disabled' } 3 { 'Absent' } default { 'Unknown' } }
                    $h[$_.Name] = [ordered]@{ Name = $_.Name; State = $state }
                }
                $h
            }
            return $features[$Name]
        }

        GetFirewallProfile = {
            param([string]$Name)
            $fp = Get-NetFirewallProfile -Name $Name -PolicyStore ActiveStore -ErrorAction SilentlyContinue
            if (-not $fp) { return $null }
            return [ordered]@{
                Name                  = $fp.Name
                Enabled               = [string]$fp.Enabled
                DefaultInboundAction  = [string]$fp.DefaultInboundAction
                DefaultOutboundAction = [string]$fp.DefaultOutboundAction
                AllowLocalFirewallRules = [string]$fp.AllowLocalFirewallRules
                NotifyOnListen        = [string]$fp.NotifyOnListen
                LogBlocked            = [string]$fp.LogBlocked
                LogAllowed            = [string]$fp.LogAllowed
                LogFileName           = [string]$fp.LogFileName
                LogMaxSizeKilobytes   = [int64]$fp.LogMaxSizeKilobytes
            }
        }

        GetDefenderStatus = {
            Get-WCProviderCached $this 'mpstatus' {
                try { $s = Get-MpComputerStatus -ErrorAction Stop } catch { return $null }
                $h = [ordered]@{}
                foreach ($prop in $s.PSObject.Properties) { if ($prop.Name -notlike 'Cim*' -and $prop.Name -ne 'PSComputerName') { $h[$prop.Name] = $prop.Value } }
                $h
            }
        }

        GetDefenderPreference = {
            Get-WCProviderCached $this 'mppref' {
                try { $s = Get-MpPreference -ErrorAction Stop } catch { return $null }
                $h = [ordered]@{}
                foreach ($prop in $s.PSObject.Properties) { if ($prop.Name -notlike 'Cim*' -and $prop.Name -ne 'PSComputerName') { $h[$prop.Name] = $prop.Value } }
                $h
            }
        }

        GetCimInstance = {
            param([string]$Namespace, [string]$Class, [string]$Filter)
            $cimArgs = @{ Namespace = $Namespace; ClassName = $Class; ErrorAction = 'Stop' }
            if ($Filter) { $cimArgs.Filter = $Filter }
            try { $items = @(Get-CimInstance @cimArgs) } catch { return @() }
            return @($items | ForEach-Object {
                    $h = [ordered]@{}
                    foreach ($prop in $_.CimInstanceProperties) { $h[$prop.Name] = $prop.Value }
                    $h
                })
        }

        GetBitLockerVolumes = {
            Get-WCProviderCached $this 'bitlocker' {
                $vols = $null
                if (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue) {
                    try {
                        $vols = @(Get-BitLockerVolume -ErrorAction Stop | ForEach-Object {
                                [ordered]@{
                                    MountPoint           = $_.MountPoint
                                    VolumeType           = [string]$_.VolumeType
                                    ProtectionStatus     = [string]$_.ProtectionStatus
                                    VolumeStatus         = [string]$_.VolumeStatus
                                    EncryptionMethod     = [string]$_.EncryptionMethod
                                    EncryptionPercentage = [double]$_.EncryptionPercentage
                                    KeyProtectors        = @($_.KeyProtector | ForEach-Object { [string]$_.KeyProtectorType })
                                }
                            })
                    }
                    catch { $vols = $null }
                }
                if ($null -eq $vols) {
                    try {
                        $vols = @(Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -ErrorAction Stop | ForEach-Object {
                                $types = @{ 0 = 'OperatingSystem'; 1 = 'FixedData'; 2 = 'Removable' }
                                [ordered]@{
                                    MountPoint       = $_.DriveLetter
                                    VolumeType       = $types[[int]$_.VolumeType]
                                    ProtectionStatus = $(if ([int]$_.ProtectionStatus -eq 1) { 'On' } else { 'Off' })
                                    VolumeStatus     = ''
                                    EncryptionMethod = [string]$_.EncryptionMethod
                                    KeyProtectors    = @()
                                }
                            })
                    }
                    catch { $vols = $null }
                }
                $vols
            }
        }

        GetTpm = {
            Get-WCProviderCached $this 'tpm' {
                try {
                    $t = Get-Tpm -ErrorAction Stop
                    [ordered]@{ TpmPresent = [bool]$t.TpmPresent; TpmReady = [bool]$t.TpmReady; TpmEnabled = [bool]$t.TpmEnabled; TpmActivated = [bool]$t.TpmActivated }
                }
                catch {
                    try {
                        $c = Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftTpm' -ClassName Win32_Tpm -ErrorAction Stop
                        if (-not $c) { [ordered]@{ TpmPresent = $false; TpmReady = $false; TpmEnabled = $false } }
                        else { [ordered]@{ TpmPresent = $true; TpmReady = [bool]$c.IsEnabled_InitialValue; TpmEnabled = [bool]$c.IsEnabled_InitialValue; SpecVersion = $c.SpecVersion } }
                    }
                    catch { $null }
                }
            }
        }

        GetSecureBoot = {
            try { return [bool](Confirm-SecureBootUEFI -ErrorAction Stop) }
            catch [System.PlatformNotSupportedException] { return $false }
            catch {
                # Not elevated or legacy BIOS: fall back to the registry state.
                $v = $this.GetRegistryValue('HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State', 'UEFISecureBootEnabled')
                if ($null -eq $v) { return $null }
                return ([int]$v -eq 1)
            }
        }

        GetInstalledSoftware = {
            Get-WCProviderCached $this 'software' {
                $roots = @(
                    @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'; Scope = 'Machine'; Arch = 'x64' }
                    @{ Path = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'; Scope = 'Machine'; Arch = 'x86' }
                    @{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'; Scope = 'User'; Arch = '' }
                )
                foreach ($r in $roots) {
                    if (-not (Test-Path $r.Path)) { continue }
                    Get-ChildItem -LiteralPath $r.Path -ErrorAction SilentlyContinue | ForEach-Object {
                        $v = $_.GetValue('DisplayName')
                        if (-not $v) { return }
                        if ($_.GetValue('SystemComponent') -eq 1 -or $_.GetValue('ParentKeyName')) { return }
                        [ordered]@{
                            Name            = [string]$v
                            Version         = [string]$_.GetValue('DisplayVersion')
                            Publisher       = [string]$_.GetValue('Publisher')
                            InstallDate     = [string]$_.GetValue('InstallDate')
                            InstallLocation = [string]$_.GetValue('InstallLocation')
                            Scope           = $r.Scope
                            Architecture    = $r.Arch
                        }
                    }
                }
            }
        }

        GetLocalUsers = {
            Get-WCProviderCached $this 'users' {
                try {
                    @(Get-LocalUser -ErrorAction Stop | ForEach-Object {
                            [ordered]@{
                                Name                 = $_.Name
                                Sid                  = $_.SID.Value
                                Enabled              = [bool]$_.Enabled
                                PasswordRequired     = [bool]$_.PasswordRequired
                                PasswordNeverExpires = ($null -eq $_.PasswordExpires)
                                PasswordLastSet      = $_.PasswordLastSet
                                LastLogon            = $_.LastLogon
                            }
                        })
                }
                catch {
                    @(Get-CimInstance -ClassName Win32_UserAccount -Filter 'LocalAccount=True' -ErrorAction SilentlyContinue | ForEach-Object {
                            [ordered]@{
                                Name = $_.Name; Sid = $_.SID; Enabled = -not $_.Disabled; PasswordRequired = [bool]$_.PasswordRequired
                                PasswordNeverExpires = -not $_.PasswordExpires; PasswordLastSet = $null; LastLogon = $null
                            }
                        })
                }
            }
        }

        GetLocalGroupMembers = {
            param([string]$Sid)
            try {
                return @(Get-LocalGroupMember -SID $Sid -ErrorAction Stop | ForEach-Object {
                        [ordered]@{ Name = $_.Name; Sid = [string]$_.SID; ObjectClass = [string]$_.ObjectClass; PrincipalSource = [string]$_.PrincipalSource }
                    })
            }
            catch {
                # Get-LocalGroupMember fails on orphaned SIDs; fall back to ADSI.
                $name = (New-Object Security.Principal.SecurityIdentifier $Sid).Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
                $group = [ADSI]"WinNT://$env:COMPUTERNAME/$name,group"
                return @($group.Invoke('Members') | ForEach-Object {
                        $path = $_.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $_, $null)
                        $class = $_.GetType().InvokeMember('Class', 'GetProperty', $null, $_, $null)
                        $bytes = $_.GetType().InvokeMember('objectSid', 'GetProperty', $null, $_, $null)
                        $memberSid = try { (New-Object Security.Principal.SecurityIdentifier $bytes, 0).Value } catch { '' }
                        [ordered]@{ Name = ($path -replace '^WinNT://', '' -replace '/', '\'); Sid = $memberSid; ObjectClass = $class; PrincipalSource = '' }
                    })
            }
        }

        GetSmbServerConfiguration = {
            Get-WCProviderCached $this 'smbserver' {
                try {
                    $c = Get-SmbServerConfiguration -ErrorAction Stop
                    $h = [ordered]@{}
                    foreach ($prop in $c.PSObject.Properties) { if ($prop.Name -notlike 'Cim*' -and $prop.Name -ne 'PSComputerName') { $h[$prop.Name] = $prop.Value } }
                    $h
                }
                catch { $null }
            }
        }

        GetSmbShares = {
            Get-WCProviderCached $this 'smbshares' {
                try {
                    @(Get-SmbShare -ErrorAction Stop | ForEach-Object {
                            $share = $_
                            [ordered]@{
                                Name    = $share.Name
                                Path    = $share.Path
                                Special = [bool]$share.Special
                                FolderEnumerationMode = [string]$share.FolderEnumerationMode
                                EncryptData = [bool]$share.EncryptData
                                Access  = @(Get-SmbShareAccess -Name $share.Name -ErrorAction SilentlyContinue | ForEach-Object {
                                        [ordered]@{ AccountName = $_.AccountName; AccessRight = [string]$_.AccessRight; AccessControlType = [string]$_.AccessControlType }
                                    })
                            }
                        })
                }
                catch { @() }
            }
        }

        GetEventLog = {
            param([string]$Name)
            try {
                $l = Get-WinEvent -ListLog $Name -ErrorAction Stop
                return [ordered]@{ LogName = $l.LogName; IsEnabled = [bool]$l.IsEnabled; MaximumSizeInBytes = [int64]$l.MaximumSizeInBytes; LogMode = [string]$l.LogMode; RecordCount = $l.RecordCount }
            }
            catch { return $null }
        }

        GetHotFixes = {
            Get-WCProviderCached $this 'hotfix' {
                @(Get-HotFix -ErrorAction SilentlyContinue | ForEach-Object {
                        [ordered]@{ HotFixId = $_.HotFixID; Description = $_.Description; InstalledOn = $_.InstalledOn }
                    })
            }
        }

        GetFileInfo = {
            param([string]$Path)
            $p = [Environment]::ExpandEnvironmentVariables($Path)
            if (-not (Test-Path -LiteralPath $p)) { return $null }
            $i = Get-Item -LiteralPath $p
            return [ordered]@{ Path = $i.FullName; Version = [string]$i.VersionInfo.FileVersion; ProductVersion = [string]$i.VersionInfo.ProductVersion; LastWriteTime = $i.LastWriteTime; Length = $i.Length }
        }

        GetFileContent = {
            # Lines of a text file, $null when it does not exist (configuration files of server software).
            param([string]$Path)
            $p = [Environment]::ExpandEnvironmentVariables($Path)
            if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { return $null }
            return , [string[]][System.IO.File]::ReadAllLines($p)
        }

        ResolvePath = {
            # Expands wildcards (in any path segment) and environment variables; returns existing paths only.
            param([string]$Pattern)
            $p = [Environment]::ExpandEnvironmentVariables($Pattern)
            @(Get-Item -Path $p -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName } | Sort-Object -Unique)
        }

        GetRegistryValues = {
            # All values of a registry key as name -> value, $null when the key does not exist.
            param([string]$Path)
            $native = ConvertTo-WCNativeRegistryPath $Path
            $k = Get-Item -LiteralPath $native -ErrorAction SilentlyContinue
            if (-not $k) { return $null }
            $h = [ordered]@{}
            foreach ($n in $k.GetValueNames()) { $h[$n] = $k.GetValue($n) }
            return $h
        }

        SearchDirectory = {
            # Read-only LDAP search of Active Directory. Base: domain | configuration | schema | DN (relative to the domain).
            param([string]$Base, [string]$Filter, [string]$Scope, [string[]]$Properties)
            $key = "ldap:$Base|$Filter|$Scope|$($Properties -join ',')"
            Get-WCProviderCached $this $key {
                $rootDse = New-Object System.DirectoryServices.DirectoryEntry('LDAP://RootDSE')
                $nc = switch ($Base) {
                    'domain' { [string]$rootDse.Properties['defaultNamingContext'][0] }
                    'configuration' { [string]$rootDse.Properties['configurationNamingContext'][0] }
                    'schema' { [string]$rootDse.Properties['schemaNamingContext'][0] }
                    default { if ($Base -match 'DC=') { $Base } else { "$Base,$([string]$rootDse.Properties['defaultNamingContext'][0])" } }
                }
                if (-not $nc) { throw 'Active Directory is not reachable (no naming context in RootDSE)' }
                $searcher = New-Object System.DirectoryServices.DirectorySearcher((New-Object System.DirectoryServices.DirectoryEntry("LDAP://$nc")), $Filter)
                $searcher.SearchScope = switch ($Scope) { 'base' { 'Base' } 'onelevel' { 'OneLevel' } default { 'Subtree' } }
                $searcher.PageSize = 1000
                foreach ($prop in $Properties) { [void]$searcher.PropertiesToLoad.Add($prop) }
                $found = $searcher.FindAll()
                try {
                    @(foreach ($r in $found) {
                            $o = [ordered]@{ distinguishedName = [string]$r.Path -replace '^LDAP://', '' }
                            foreach ($prop in $Properties) {
                                $vals = @($r.Properties[$prop.ToLowerInvariant()])
                                $o[$prop] = if ($vals.Count -eq 0) { $null } elseif ($vals.Count -eq 1) { $vals[0] } else { $vals }
                            }
                            $o
                        })
                }
                finally { $found.Dispose() }
            }
        }

        GetSqlServerInfo = {
            # Read-only facts about a local SQL Server instance (Windows authentication as the scanning account).
            # Connected = $false with Error when the instance cannot be queried.
            param([string]$Instance)
            Get-WCProviderCached $this "sql:$Instance" {
                $info = [ordered]@{ Instance = $Instance; Connected = $false; Error = $null; Version = $null; Configurations = [ordered]@{}
                    SaLogin = $null; SqlLoginsWithoutPolicy = @(); TrustworthyDatabases = @(); BuiltinLogins = @()
                }
                $server = if ($Instance -eq 'MSSQLSERVER') { '.' } else { ".\$Instance" }
                try {
                    $conn = New-Object System.Data.SqlClient.SqlConnection("Server=$server;Database=master;Integrated Security=SSPI;Connect Timeout=5;Application Name=WinCompliance")
                    $conn.Open()
                    try {
                        $query = {
                            param([string]$Sql)
                            $cmd = $conn.CreateCommand(); $cmd.CommandText = $Sql; $cmd.CommandTimeout = 15
                            $rd = $cmd.ExecuteReader()
                            try { @(while ($rd.Read()) { , @(for ($i = 0; $i -lt $rd.FieldCount; $i++) { if ($rd.IsDBNull($i)) { $null } else { $rd.GetValue($i) } }) }) }
                            finally { $rd.Close() }
                        }
                        $info.Version = [string](@(& $query "SELECT CAST(SERVERPROPERTY('ProductVersion') AS nvarchar(64))")[0][0])
                        foreach ($row in @(& $query 'SELECT name, CAST(value_in_use AS int) FROM sys.configurations')) { $info.Configurations[[string]$row[0]] = [int]$row[1] }
                        $sa = @(& $query 'SELECT name, CAST(is_disabled AS int) FROM sys.server_principals WHERE sid = 0x01')
                        if ($sa.Count) { $info.SaLogin = [ordered]@{ Name = [string]$sa[0][0]; IsDisabled = ([int]$sa[0][1] -eq 1) } }
                        $info.SqlLoginsWithoutPolicy = @(& $query "SELECT name FROM sys.sql_logins WHERE is_policy_checked = 0 AND is_disabled = 0 AND name NOT LIKE '##%'" | ForEach-Object { [string]$_[0] })
                        $info.TrustworthyDatabases = @(& $query "SELECT name FROM sys.databases WHERE is_trustworthy_on = 1 AND name <> 'msdb'" | ForEach-Object { [string]$_[0] })
                        $info.BuiltinLogins = @(& $query "SELECT name FROM sys.server_principals WHERE type IN ('G','U') AND name LIKE 'BUILTIN\%' AND is_disabled = 0" | ForEach-Object { [string]$_[0] })
                        $info.Connected = $true
                    }
                    finally { $conn.Close() }
                }
                catch { $info.Error = $_.Exception.Message }
                $info
            }
        }

        GetFirewallRules = {
            # Rules of the effective (ActiveStore) firewall policy with their port and address filters, $null when unavailable.
            Get-WCProviderCached $this 'fwrules' {
                if (-not (Get-Command Get-NetFirewallRule -ErrorAction SilentlyContinue)) { return $null }
                try {
                    $rules = @(Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction Stop)
                    $ports = @{}; $addresses = @{}; $apps = @{}; $svcs = @{}
                    foreach ($f in @(Get-NetFirewallPortFilter -PolicyStore ActiveStore -ErrorAction Stop)) { $ports[$f.InstanceID] = $f }
                    foreach ($f in @(Get-NetFirewallAddressFilter -PolicyStore ActiveStore -ErrorAction Stop)) { $addresses[$f.InstanceID] = $f }
                    foreach ($f in @(Get-NetFirewallApplicationFilter -PolicyStore ActiveStore -ErrorAction SilentlyContinue)) { $apps[$f.InstanceID] = $f }
                    foreach ($f in @(Get-NetFirewallServiceFilter -PolicyStore ActiveStore -ErrorAction SilentlyContinue)) { $svcs[$f.InstanceID] = $f }
                    , @(foreach ($r in $rules) {
                            $pf = $ports[$r.InstanceID]; $af = $addresses[$r.InstanceID]; $ap = $apps[$r.InstanceID]; $sv = $svcs[$r.InstanceID]
                            [ordered]@{
                                Name          = [string]$r.Name
                                DisplayName   = [string]$r.DisplayName
                                Enabled       = [string]$r.Enabled
                                Direction     = [string]$r.Direction
                                Action        = [string]$r.Action
                                Profile       = [string]$r.Profile
                                Protocol      = $(if ($pf) { [string]$pf.Protocol } else { 'Any' })
                                LocalPort     = @($(if ($pf) { @($pf.LocalPort | ForEach-Object { [string]$_ }) } else { @('Any') }))
                                RemoteAddress = @($(if ($af) { @($af.RemoteAddress | ForEach-Object { [string]$_ }) } else { @('Any') }))
                                Program       = $(if ($ap) { [string]$ap.Program } else { 'Any' })
                                Service       = $(if ($sv) { [string]$sv.Service } else { 'Any' })
                            }
                        })
                }
                catch { $null }
            }
        }

        GetFileAcl = {
            # Access rules of a file or folder (SIDs, rights, allow/deny), $null when it does not exist or cannot be read.
            param([string]$Path)
            $p = [Environment]::ExpandEnvironmentVariables($Path)
            if (-not (Test-Path -LiteralPath $p)) { return $null }
            try { $acl = Get-Acl -LiteralPath $p -ErrorAction Stop } catch { return $null }
            , @(foreach ($r in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
                    $name = try { $r.IdentityReference.Translate([Security.Principal.NTAccount]).Value } catch { [string]$r.IdentityReference }
                    [ordered]@{
                        Sid               = [string]$r.IdentityReference
                        Identity          = $name
                        Rights            = [string]$r.FileSystemRights
                        RightsValue       = [int64]$r.FileSystemRights
                        AccessControlType = [string]$r.AccessControlType
                        InheritOnly       = [bool](([int]$r.PropagationFlags) -band 2)
                    }
                })
        }

        GetEventRecords = {
            # The newest events with the given ids from an event log (empty when the log does not exist or has none).
            param([string]$LogName, [int[]]$Ids, [int]$MaxEvents)
            if ($MaxEvents -le 0) { $MaxEvents = 50 }
            try {
                , @(Get-WinEvent -FilterHashtable @{ LogName = $LogName; Id = $Ids } -MaxEvents $MaxEvents -ErrorAction Stop | ForEach-Object {
                        [ordered]@{ Id = [int]$_.Id; TimeCreated = $_.TimeCreated; Message = [string]$_.Message }
                    })
            }
            catch { , @() }
        }

        # ---- write methods: used only by remediation ----
        SetRegistryValue = {
            param([string]$Path, [string]$Name, $Value, [string]$Type)
            $native = ConvertTo-WCNativeRegistryPath $Path
            if (-not (Test-Path -LiteralPath $native)) { $null = New-Item -Path $native -Force }
            if (-not $Type) { $Type = if ($Value -is [int] -or $Value -is [long]) { 'DWord' } else { 'String' } }
            $null = New-ItemProperty -LiteralPath $native -Name $Name -Value $Value -PropertyType $Type -Force
        }

        SetAuditPolicy = {
            param([string]$Guid, [bool]$Success, [bool]$Failure)
            $g = '{' + $Guid.Trim('{', '}') + '}'
            $s = if ($Success) { 'enable' } else { 'disable' }
            $f = if ($Failure) { 'enable' } else { 'disable' }
            $out = & auditpol.exe /set /subcategory:$g /success:$s /failure:$f 2>&1
            if ($LASTEXITCODE -ne 0) { throw "auditpol failed: $out" }
            $this.Cache.Remove('auditpol')
        }

        SetServiceStartType = {
            param([string]$Name, [string]$StartType)
            Set-Service -Name $Name -StartupType $StartType -ErrorAction Stop
        }
    }
    return $p
}

function ConvertFrom-WCSecurityTemplate {
    <#
    .SYNOPSIS
    Parses a secedit INF export into nested dictionaries: section -> key -> value.
    Values in [Registry Values] are stored without their leading "<type>," prefix.
    #>
    param([string[]]$Lines)
    $result = [ordered]@{}
    $section = $null
    foreach ($line in $Lines) {
        $l = $line.Trim()
        if (-not $l -or $l.StartsWith(';')) { continue }
        if ($l -match '^\[(?<s>.+)\]$') { $section = $Matches['s']; $result[$section] = [ordered]@{}; continue }
        if ($null -eq $section) { continue }
        $idx = $l.IndexOf('=')
        if ($idx -lt 1) { continue }
        $key = $l.Substring(0, $idx).Trim()
        $value = $l.Substring($idx + 1).Trim().Trim('"')
        if ($section -eq 'Registry Values' -and $value -match '^\d+,(?<v>.*)$') { $value = $Matches['v'].Trim('"') }
        $result[$section][$key] = $value
    }
    return $result
}
