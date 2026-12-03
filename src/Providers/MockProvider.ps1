# A provider backed by in-memory data. Used by the Pester tests and by `--data <file.json>`
# (offline scan of a captured / hand-written machine description).
#
# Data layout (all sections optional, keys case-insensitive):
# {
#   "os": { "Caption": "...", "Build": 22631, "ProductType": 1, "IsServer": false, ... },
#   "isElevated": true,
#   "registry": { "HKLM:\\SOFTWARE\\...": { "ValueName": 1 } },
#   "securityPolicy": { "System Access": { "MinimumPasswordLength": "14" }, "Privilege Rights": { ... } },
#   "auditPolicy": { "{0CCE923F-69AE-11D9-BED3-505054503030}": 3 },   or a list of {subcategory,guid,setting}
#   "services": { "RemoteRegistry": { "Status": "Stopped", "StartType": "Disabled" } },
#   "features": { "SMB1Protocol": "Disabled" },
#   "firewall": { "Domain": { "Enabled": "True", ... } },
#   "defenderStatus": { ... }, "defenderPreference": { ... },
#   "cim": { "root\\cimv2:Win32_LogicalDisk": [ { ... } ] },
#   "bitlocker": [ { "MountPoint": "C:", "VolumeType": "OperatingSystem", "ProtectionStatus": "On" } ],
#   "tpm": { "TpmPresent": true, "TpmReady": true }, "secureBoot": true,
#   "software": [ { "Name": "...", "Version": "...", "Publisher": "..." } ],
#   "users": [ ... ], "groups": { "S-1-5-32-544": [ { "Name": "...", "Sid": "..." } ] },
#   "smbServer": { ... }, "shares": [ ... ], "eventLogs": { "Security": { "MaximumSizeInBytes": 201326592 } },
#   "hotfixes": [ { "HotFixId": "KB...", "InstalledOn": "2026-11-12" } ],
#   "files": { "C:\\path\\file.exe": { "Version": "1.2.3" } },
#   "fileAcls": { "C:\\path\\file.exe": [ { "Sid": "S-1-5-11", "Rights": "Modify", "AccessControlType": "Allow" } ] },
#   "firewallRules": [ { "DisplayName": "...", "Direction": "Inbound", "Action": "Allow", "LocalPort": ["3389"], "RemoteAddress": ["Any"] } ],
#   "events": { "Microsoft-Windows-BitLocker/BitLocker Management": [ { "Id": 845, "Message": "..." } ] }
#
#   macOS / Linux sections ("os": { "Family": "Linux" | "macOS", ... }):
#   "files": { "/etc/shadow": { "Mode": "0640", "Owner": "root", "Group": "shadow" } },
#   "fileContent": { "/etc/login.defs": "PASS_MAX_DAYS 365\nPASS_MIN_DAYS 1" },   (string or list of lines)
#   "directories": { "/etc/sudoers.d": ["README"] },
#   "commands": { "fdesetup status": "FileVault is On." | { "exitCode": 1, "output": [...] } },
#   "sysctl": { "kernel.randomize_va_space": "2" }, "sshd": { "permitrootlogin": "no" } (null = not installed),
#   "mounts": [ { "Target": "/tmp", "FsType": "tmpfs", "Options": ["rw","nosuid"] } ],
#   "kernelModules": { "cramfs": { "Loaded": false, "Available": true, "InstallDisabled": true } },
#   "preferences": { "com.apple.screensaver": { "idleTime": 600 } },
#   "policies": { "chrome": { "SafeBrowsingProtectionLevel": 1 } }
#
#   Server software (Windows):
#   "fileContent": { "%windir%\\System32\\inetsrv\\config\\applicationHost.config": "<configuration>...</configuration>" },
#   "ldap": { "domain|(objectClass=domainDNS)": [ { "ms-DS-MachineAccountQuota": 0 } ] },
#   "sqlServer": { "MSSQLSERVER": { "Version": "16.0.4135.4", "Configurations": { "xp_cmdshell": 0 }, "SaLogin": { "Name": "x", "IsDisabled": true } } }
#
#   Microsoft 365 / Entra ID / Azure tenant ("os": { "Family": "Tenant", "ComputerName": "contoso.com", ... }):
#   "tenant": {
#     "graph":     { "/policies/authorizationPolicy": { ... }, "/identity/conditionalAccess/policies": { "value": [ ... ] } },
#     "graphBeta": { ... }, "arm": { "/subscriptions?api-version=2022-12-01": { "value": [ ... ] } },
#     "exo":       { "Get-TransportConfig": { ... } | [ ... ] },
#     "dns":       { "TXT:_dmarc.contoso.com": ["v=DMARC1; p=reject"] },
#     "subscriptionIds": [ ... ]                       (like tenant --subscriptions)
#   }
#   Responses are stored as the API returns them. { "_status": 403 } answers with that HTTP status, a section set to
#   null means "no access token for this API"; a path that is not described answers 404.
# }

function New-WCMockProvider {
    <#
    .SYNOPSIS
    Creates a provider that answers from a hashtable or a JSON file instead of the live system.
    .EXAMPLE
    $p = New-WCMockProvider -Data @{ registry = @{ 'HKLM:\SOFTWARE\X' = @{ Y = 1 } } }
    #>
    [CmdletBinding(DefaultParameterSetName = 'Data')]
    param(
        [Parameter(ParameterSetName = 'Data')][System.Collections.IDictionary]$Data = @{},
        [Parameter(ParameterSetName = 'Path', Mandatory)][string]$Path
    )
    if ($PSCmdlet.ParameterSetName -eq 'Path') { $Data = Read-WCJsonFile -Path $Path }
    $d = ConvertTo-WCCaseInsensitive $Data
    if ($null -eq $d) { $d = [ordered]@{} }

    # Normalise registry paths so 'HKEY_LOCAL_MACHINE\X' and 'HKLM:\X' are the same key.
    $reg = [ordered]@{}
    if ($d.registry) { foreach ($k in $d.registry.Keys) { $reg[(ConvertTo-WCCanonicalRegistryPath $k)] = $d.registry[$k] } }
    $d.registry = $reg

    $p = [pscustomobject]@{ Name = 'Mock'; Cache = @{}; Data = $d; Writes = [System.Collections.Generic.List[object]]::new(); SubscriptionIds = @($d.tenant.subscriptionIds | Where-Object { $_ }) }

    Add-WCProviderMethods $p @{
        IsElevated           = { if ($this.Data.Contains('isElevated')) { [bool]$this.Data.isElevated } else { $true } }
        GetOSInfo            = {
            $os = [ordered]@{
                ComputerName = 'MOCKHOST'; Caption = 'Microsoft Windows 11 Enterprise'; Version = '10.0.26100'; Build = 26100; UBR = 0
                DisplayVersion = '24H2'; EditionId = 'Enterprise'; InstallationType = 'Client'; ProductType = 1
                IsServer = $false; IsDomainController = $false; PartOfDomain = $true; Domain = 'example.local'; Architecture = '64-bit'
            }
            if ($this.Data.os) { foreach ($k in $this.Data.os.Keys) { $os[$k] = $this.Data.os[$k] } }
            if (-not $this.Data.os -or -not $this.Data.os.Contains('IsServer')) { $os.IsServer = ([int]$os.ProductType -ne 1) }
            if (-not $this.Data.os -or -not $this.Data.os.Contains('IsDomainController')) { $os.IsDomainController = ([int]$os.ProductType -eq 2) }
            $os
        }
        GetRegistryValue     = {
            param([string]$Path, [string]$Name)
            $key = $this.Data.registry[(ConvertTo-WCCanonicalRegistryPath $Path)]
            if ($null -eq $key) { return $null }
            return (Get-WCValue $key $Name)
        }
        TestRegistryKey      = {
            param([string]$Path)
            $c = ConvertTo-WCCanonicalRegistryPath $Path
            foreach ($k in $this.Data.registry.Keys) {
                if ($k -eq $c -or $k.StartsWith("$c\", [StringComparison]::OrdinalIgnoreCase)) { return $true }
            }
            return $false
        }
        GetRegistrySubKeys   = {
            param([string]$Path)
            $c = ConvertTo-WCCanonicalRegistryPath $Path
            @($this.Data.registry.Keys | Where-Object { $_.StartsWith("$c\", [StringComparison]::OrdinalIgnoreCase) } |
                ForEach-Object { $_.Substring($c.Length + 1).Split('\')[0] } | Select-Object -Unique)
        }
        GetSecurityPolicy    = {
            if ($this.Data.Contains('securityPolicy') -and $null -eq $this.Data.securityPolicy) { throw 'Security policy unavailable (mock)' }
            if ($this.Data.securityPolicy) { $this.Data.securityPolicy } else { [ordered]@{ 'System Access' = [ordered]@{}; 'Privilege Rights' = [ordered]@{} } }
        }
        GetAuditPolicy       = {
            $a = $this.Data.auditPolicy
            if ($null -eq $a) { return @() }
            if ($a -is [System.Collections.IDictionary]) {
                return @($a.Keys | ForEach-Object { [ordered]@{ Subcategory = ''; Guid = $_; Setting = [int]$a[$_] } })
            }
            return @($a | ForEach-Object { [ordered]@{ Subcategory = $_.subcategory; Guid = $_.guid; Setting = [int]$_.setting } })
        }
        GetService           = {
            param([string]$Name)
            $s = Get-WCValue $this.Data.services $Name
            if (-not $s) { return $null }
            $o = [ordered]@{ Name = $Name } + $s
            # Unix service records also carry Enabled / Active / InUse; derive them when the fixture leaves them out.
            if (-not $o.Contains('Enabled')) { $o.Enabled = [string]$o.StartType -in 'Enabled', 'Automatic', 'Static', 'Indirect' }
            if (-not $o.Contains('Active')) { $o.Active = [string]$o.Status -eq 'Running' }
            if (-not $o.Contains('InUse')) { $o.InUse = ($o.Enabled -and [string]$o.StartType -ne 'Static') -or $o.Active }
            $o
        }
        GetOptionalFeature   = { param([string]$Name) $s = Get-WCValue $this.Data.features $Name; if ($s) { [ordered]@{ Name = $Name; State = [string]$s } } else { $null } }
        GetFirewallProfile   = { param([string]$Name) Get-WCValue $this.Data.firewall $Name }
        GetDefenderStatus    = { $this.Data.defenderStatus }
        GetDefenderPreference = { $this.Data.defenderPreference }
        GetCimInstance       = {
            param([string]$Namespace, [string]$Class, [string]$Filter)
            $items = Get-WCValue $this.Data.cim "$($Namespace):$Class"
            if ($null -eq $items) { $items = Get-WCValue $this.Data.cim $Class }
            return @($items)
        }
        GetBitLockerVolumes  = { if ($this.Data.Contains('bitlocker')) { , @($this.Data.bitlocker) } else { $null } }
        GetTpm               = { $this.Data.tpm }
        GetSecureBoot        = { if ($this.Data.Contains('secureBoot')) { $this.Data.secureBoot } else { $null } }
        GetInstalledSoftware = { @($this.Data.software) }
        GetLocalUsers        = { @($this.Data.users) }
        GetLocalGroupMembers = { param([string]$Sid) @(Get-WCValue $this.Data.groups $Sid) }
        GetSmbServerConfiguration = { $this.Data.smbServer }
        GetSmbShares         = { @($this.Data.shares) }
        GetEventLog          = { param([string]$Name) Get-WCValue $this.Data.eventLogs $Name }
        GetHotFixes          = { @($this.Data.hotfixes) }
        GetFileInfo          = {
            param([string]$Path)
            $f = Get-WCValue $this.Data.files $Path
            if ($f) { $o = [ordered]@{ Path = $Path; Exists = $true; Type = 'File' }; foreach ($k in $f.Keys) { $o[$k] = $f[$k] }; return $o }
            if ($null -ne (Get-WCValue $this.Data.fileContent $Path)) { return [ordered]@{ Path = $Path; Exists = $true; Type = 'File'; Mode = '0644'; Owner = 'root'; Group = 'root' } }
            if ($null -ne (Get-WCValue $this.Data.directories $Path)) { return [ordered]@{ Path = $Path; Exists = $true; Type = 'Directory'; Mode = '0755'; Owner = 'root'; Group = 'root' } }
            return $null
        }
        GetFileContent       = {
            param([string]$Path)
            $c = Get-WCValue $this.Data.fileContent $Path
            if ($null -eq $c) { return $null }
            if ($c -is [string]) { return , @($c -split "`r?`n") }
            return , @($c)
        }
        GetDirectoryEntries  = {
            param([string]$Path)
            $dir = $Path.TrimEnd('/')
            $names = [System.Collections.Generic.SortedSet[string]]::new([StringComparer]::Ordinal)
            foreach ($n in @(Get-WCValue $this.Data.directories $dir)) { if ($n) { $null = $names.Add([string]$n) } }
            foreach ($section in $this.Data.files, $this.Data.fileContent) {
                if (-not $section) { continue }
                foreach ($k in $section.Keys) { if ($k.StartsWith("$dir/") -and $k.Substring($dir.Length + 1) -notmatch '/') { $null = $names.Add($k.Substring($dir.Length + 1)) } }
            }
            return @($names)
        }
        RunCommand           = {
            param([string]$Command, [string[]]$Arguments)
            $key = (@($Command) + @($Arguments) | Where-Object { $_ -ne $null }) -join ' '
            $c = Get-WCValue $this.Data.commands $key
            if ($null -eq $c) { return $null }
            if ($c -is [System.Collections.IDictionary]) {
                $out = Get-WCValue $c 'output'
                $lines = if ($out -is [string]) { @($out -split "`r?`n") } else { @($out) }
                return [pscustomobject]@{ ExitCode = [int](Get-WCValue $c 'exitCode'); Output = @($lines | Where-Object { $_ -ne '' }); Error = [string](Get-WCValue $c 'error') }
            }
            $lines = if ($c -is [string]) { @($c -split "`r?`n") } else { @($c) }
            return [pscustomobject]@{ ExitCode = 0; Output = @($lines | Where-Object { $_ -ne '' }); Error = '' }
        }
        ResolvePath          = {
            param([string]$Pattern)
            $out = [System.Collections.Generic.SortedSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            foreach ($section in $this.Data.files, $this.Data.fileContent, $this.Data.directories) {
                if (-not $section) { continue }
                foreach ($k in $section.Keys) { if ($k -like $Pattern) { $null = $out.Add([string]$k) } }
            }
            return @($out)
        }
        GetRegistryValues    = {
            param([string]$Path)
            $key = $this.Data.registry[(ConvertTo-WCCanonicalRegistryPath $Path)]
            if ($null -eq $key) { return $null }
            return ([ordered]@{} + $key)
        }
        SearchDirectory      = {
            # "ldap": { "<base>|<filter>": [ { "name": "...", "<attribute>": ... } ] }; "ldap": null = directory unreachable.
            param([string]$Base, [string]$Filter, [string]$Scope, [string[]]$Properties)
            if ($this.Data.Contains('ldap') -and $null -eq $this.Data.ldap) { throw 'Active Directory is not reachable (mock)' }
            return @(Get-WCValue $this.Data.ldap "$Base|$Filter" | Where-Object { $null -ne $_ })
        }
        GetSqlServerInfo     = {
            # "sqlServer": { "<instance>": { "Version": "16.0.4135.4", "Configurations": { "xp_cmdshell": 0 }, "SaLogin": { ... } } }
            param([string]$Instance)
            $i = Get-WCValue $this.Data.sqlServer $Instance
            $o = [ordered]@{ Instance = $Instance; Connected = $false; Error = 'Instance not found (mock)'; Version = $null; Configurations = [ordered]@{}
                SaLogin = $null; SqlLoginsWithoutPolicy = @(); TrustworthyDatabases = @(); BuiltinLogins = @()
            }
            if ($i) { $o.Connected = $true; $o.Error = $null; foreach ($k in $i.Keys) { $o[$k] = $i[$k] } }
            return $o
        }
        GetSysctl            = { param([string]$Name) $v = Get-WCValue $this.Data.sysctl $Name; if ($null -eq $v) { $null } else { [string]$v } }
        GetSshdConfig        = { if ($this.Data.Contains('sshd') -and $this.Data.sshd) { $this.Data.sshd } else { $null } }
        GetMounts            = { , @($this.Data.mounts | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ Device = $_.Device; Target = $_.Target; FsType = $_.FsType; Options = @($_.Options) } }) }
        GetKernelModule      = {
            param([string]$Name)
            $m = Get-WCValue $this.Data.kernelModules $Name
            $o = [ordered]@{ Name = $Name; Loaded = $false; Available = $false; BuiltIn = $false; Blacklisted = $false; InstallCommand = $null; InstallDisabled = $false }
            if ($m) { $o.Available = $true; foreach ($k in $m.Keys) { $o[$k] = $m[$k] } }
            $o
        }
        GetPreference        = {
            param([string]$Domain, [string]$Key)
            $d = Get-WCValue $this.Data.preferences $Domain
            if ($null -eq $d) { return $null }
            $v = Get-WCValue $d $Key
            if ($null -eq $v -and $Key.Contains('.')) { $v = $d; foreach ($seg in $Key.Split('.')) { $v = Get-WCValue $v $seg } }
            return , $v
        }
        GetManagedPolicies   = { param([string]$Product) Get-WCValue $this.Data.policies $Product }
        GetTenantData        = {
            param([string]$Api, [string]$Path)
            $t = $this.Data.tenant
            if ($null -eq $t) { throw (New-WCStatusException 'The machine description has no "tenant" section' -Status Error) }
            if ($t.Contains($Api) -and $null -eq $t[$Api]) { throw (New-WCStatusException "No access token for $Api (mock)") }
            $section = Get-WCValue $t $Api
            $r = Get-WCValue $section $Path
            if ($null -eq $r) {
                if ($section -is [System.Collections.IDictionary] -and $section.Contains($Path)) { return $null }
                throw (New-WCStatusException "GET $Api $Path answered 404 Not Found (not in the tenant description)" -Status Error -HttpStatus 404)
            }
            if ($r -is [System.Collections.IDictionary] -and $r.Contains('_status')) {
                $code = [int]$r['_status']
                $msg = if ($r.message) { [string]$r.message } else { 'mock' }
                throw (New-WCStatusException "GET $Api $Path answered HTTP $($code): $msg" -Status $(if ($code -in 401, 403) { 'Skipped' } else { 'Error' }) -HttpStatus $code)
            }
            if (Test-WCTenantCollection $r) { return , @($r['value'] | Where-Object { $null -ne $_ }) }
            return , $r
        }
        InvokeExoCommand     = {
            param([string]$Cmdlet, $Parameters)
            if ($Cmdlet -notmatch '^Get-[A-Za-z]+$') { throw "Only read-only Get-* cmdlets can be run, not '$Cmdlet'." }
            $t = $this.Data.tenant
            if ($null -eq $t -or ($t.Contains('exo') -and $null -eq $t.exo)) { throw (New-WCStatusException 'No access token for Exchange Online (mock)') }
            $key = $Cmdlet
            if ($Parameters -and $Parameters.Count) { $key += ' ' + (($Parameters.Keys | Sort-Object | ForEach-Object { "-$_ $($Parameters[$_])" }) -join ' ') }
            $r = Get-WCValue $t.exo $key
            if ($null -eq $r) { throw (New-WCStatusException "$key is not in the tenant description" -Status Error) }
            if ($r -is [System.Collections.IDictionary] -and $r.Contains('_status')) { throw (New-WCStatusException "$key answered HTTP $($r['_status'])" -Status $(if ([int]$r['_status'] -in 401, 403) { 'Skipped' } else { 'Error' }) -HttpStatus ([int]$r['_status'])) }
            if ($r -is [System.Collections.IDictionary]) { return , @($r) }
            return , @($r)
        }
        ResolveDns           = {
            param([string]$Name, [string]$Type)
            return , @(Get-WCValue $this.Data.tenant.dns "$($Type.ToUpperInvariant()):$Name" | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_ })
        }

        GetFirewallRules     = {
            # "firewallRules": [ { "DisplayName": "...", "Enabled": "True", "Direction": "Inbound", "Action": "Allow", "LocalPort": ["3389"], "RemoteAddress": ["Any"] } ]
            if (-not $this.Data.Contains('firewallRules') -or $null -eq $this.Data.firewallRules) { return $null }
            , @($this.Data.firewallRules | Where-Object { $_ } | ForEach-Object {
                    $o = [ordered]@{ Name = ''; DisplayName = ''; Enabled = 'True'; Direction = 'Inbound'; Action = 'Allow'; Profile = 'Any'; Protocol = 'TCP'
                        LocalPort = @('Any'); RemoteAddress = @('Any'); Program = 'Any'; Service = 'Any'
                    }
                    foreach ($k in $_.Keys) { $o[$k] = $_[$k] }
                    $o.LocalPort = @($o.LocalPort); $o.RemoteAddress = @($o.RemoteAddress)
                    $o
                })
        }
        GetFileAcl           = {
            # "fileAcls": { "C:\\path\\file.exe": [ { "Sid": "S-1-5-11", "Identity": "...", "Rights": "Modify", "AccessControlType": "Allow" } ] }
            param([string]$Path)
            $a = Get-WCValue $this.Data.fileAcls $Path
            if ($null -eq $a) { return $null }
            , @($a | Where-Object { $_ } | ForEach-Object {
                    $o = [ordered]@{ Sid = ''; Identity = ''; Rights = ''; RightsValue = $null; AccessControlType = 'Allow'; InheritOnly = $false }
                    foreach ($k in $_.Keys) { $o[$k] = $_[$k] }
                    $o
                })
        }
        GetEventRecords      = {
            # "events": { "<log name>": [ { "Id": 845, "TimeCreated": "2026-11-01T10:00:00", "Message": "..." } ] }
            param([string]$LogName, [int[]]$Ids, [int]$MaxEvents)
            , @(Get-WCValue $this.Data.events $LogName | Where-Object { $_ -and [int](Get-WCValue $_ 'Id') -in $Ids })
        }

        SetRegistryValue     = {
            param([string]$Path, [string]$Name, $Value, [string]$Type)
            $c = ConvertTo-WCCanonicalRegistryPath $Path
            if (-not $this.Data.registry.Contains($c)) { $this.Data.registry[$c] = [ordered]@{} }
            $this.Data.registry[$c][$Name] = $Value
            $this.Writes.Add([ordered]@{ Type = 'registry'; Path = $c; Name = $Name; Value = $Value; ValueType = $Type })
        }
        SetAuditPolicy       = {
            param([string]$Guid, [bool]$Success, [bool]$Failure)
            if ($null -eq $this.Data.auditPolicy) { $this.Data.auditPolicy = [ordered]@{} }
            $v = ([int]$Success) + 2 * ([int]$Failure)
            if ($this.Data.auditPolicy -is [System.Collections.IDictionary]) { $this.Data.auditPolicy['{' + $Guid.Trim('{', '}') + '}'] = $v }
            $this.Writes.Add([ordered]@{ Type = 'auditpol'; Guid = $Guid; Success = $Success; Failure = $Failure })
        }
        SetServiceStartType  = {
            param([string]$Name, [string]$StartType)
            if (-not $this.Data.services) { $this.Data.services = [ordered]@{} }
            if (-not $this.Data.services[$Name]) { $this.Data.services[$Name] = [ordered]@{ Status = 'Stopped' } }
            $this.Data.services[$Name].StartType = $StartType
            $this.Writes.Add([ordered]@{ Type = 'service'; Name = $Name; StartType = $StartType })
        }
    }
    return $p
}
