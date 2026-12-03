# SQL Server checks evaluated for every database engine instance on the computer.
# Registry checks read HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\<instance id>; T-SQL checks connect with Windows
# authentication as the scanning account (read-only queries). Instances that cannot be queried are reported as
# "not evaluated" and the check as Skipped when no instance could be evaluated (grant the scanning account a login
# with VIEW SERVER STATE and VIEW ANY DEFINITION to evaluate them).
$common = @{ Category = 'SQL Server'; Platforms = @('Server', 'DomainController') }
$cis = 'CIS Microsoft SQL Server Benchmark'

@{
    Id = 'WC-SQL-001'; Title = 'SQL Server uses Windows authentication mode'; Severity = 'Medium'
    Description = 'Checks LoginMode = 1 (Windows authentication only) for every instance.'
    Rationale = 'SQL logins are not covered by domain password policy, MFA or account lockout and are a common brute-force target.'
    Remediation = 'SSMS > Server Properties > Security > Windows Authentication mode (requires a service restart). Replace SQL logins with Windows logins or groups.'
    References = @{ Iso27002 = @('8.5', '5.17'); CisControls = @('6.7'); Nist = @('IA-2'); Other = @("$cis 3.1") }
    Test = { param($Provider, $Context, $Check) Get-WCSqlRegistryResult -Provider $Provider -SubKey 'MSSQLServer' -Name 'LoginMode' -Operator 'eq' -Expected 1 }
} + $common

@{
    Id = 'WC-SQL-002'; Title = 'SQL Server audits failed logins'; Severity = 'Medium'
    Description = 'Checks the login auditing level (AuditLevel) is 2 (failed logins) or 3 (failed and successful logins) for every instance.'
    Rationale = 'Failed logins in the SQL Server error log reveal password guessing against the database.'
    Remediation = 'SSMS > Server Properties > Security > Login auditing = Failed logins only (or Both).'
    References = @{ Iso27002 = @('8.15', '8.16'); CisControls = @('8.5'); Nist = @('AU-2'); Other = @("$cis 5.3") }
    Test = { param($Provider, $Context, $Check) Get-WCSqlRegistryResult -Provider $Provider -SubKey 'MSSQLServer' -Name 'AuditLevel' -Operator 'in' -Expected @(2, 3) }
} + $common

@{
    Id = 'WC-SQL-003'; Title = 'SQL Server keeps at least 12 error logs'; Severity = 'Low'
    Description = 'Checks NumErrorLogs is 12 or more for every instance (default 6).'
    Rationale = 'Error logs are recycled at every restart; with few files evidence of an attack is lost quickly.'
    Remediation = 'SSMS > Management > SQL Server Logs > Configure > Limit the number of error log files = 12 or more.'
    References = @{ Iso27002 = @('8.15'); CisControls = @('8.3'); Nist = @('AU-11'); Other = @("$cis 5.1") }
    Test = { param($Provider, $Context, $Check) Get-WCSqlRegistryResult -Provider $Provider -SubKey 'MSSQLServer' -Name 'NumErrorLogs' -Operator 'ge' -Expected 12 -Default 6 }
} + $common

@{
    Id = 'WC-SQL-004'; Title = 'SQL Server forces encrypted connections'; Severity = 'Medium'
    Description = 'Checks ForceEncryption = 1 (SuperSocketNetLib) for every instance.'
    Rationale = 'Without forced encryption clients may send queries, data and SQL login passwords in clear text.'
    Remediation = 'SQL Server Configuration Manager > Protocols for <instance> > Properties > Force Encryption = Yes, with a trusted certificate (SQL Server 2022: also "Force Strict Encryption" for TDS 8).'
    References = @{ Iso27002 = @('8.24', '8.21'); CisControls = @('3.10'); Nist = @('SC-8') }
    Test = { param($Provider, $Context, $Check) Get-WCSqlRegistryResult -Provider $Provider -SubKey 'MSSQLServer\SuperSocketNetLib' -Name 'ForceEncryption' -Operator 'eq' -Expected 1 }
} + $common

@{
    Id = 'WC-SQL-005'; Title = 'SQL Server instances are hidden'; Severity = 'Low'; Level = 'high'
    Description = 'Checks HideInstance = 1 (SuperSocketNetLib) for every instance, so the instance does not answer SQL Browser enumeration.'
    Rationale = 'Hidden instances are not advertised on the network, which makes discovery harder.'
    Remediation = 'SQL Server Configuration Manager > Protocols for <instance> > Properties > Hide Instance = Yes.'
    References = @{ Iso27002 = @('8.21', '8.20'); CisControls = @('4.8'); Nist = @('CM-7'); Other = @("$cis 2.12") }
    Test = { param($Provider, $Context, $Check) Get-WCSqlRegistryResult -Provider $Provider -SubKey 'MSSQLServer\SuperSocketNetLib' -Name 'HideInstance' -Operator 'eq' -Expected 1 }
} + $common

@{
    Id = 'WC-SQL-006'; Title = 'SQL Server is a supported version (2017 or later)'; Severity = 'High'
    Description = 'Checks the major version of every instance (from T-SQL, or the registry when the instance cannot be queried): 14 (SQL Server 2017) or later. SQL Server 2016 left extended support on 14 July 2026.'
    Rationale = 'Unsupported database engines get no security updates.'
    Remediation = 'Upgrade to a supported SQL Server version and install the latest cumulative update.'
    References = @{ Iso27002 = @('8.8', '8.19'); CisControls = @('2.2', '7.3'); Nist = @('SI-2', 'SA-22') }
    Test = {
        param($Provider, $Context, $Check)
        $eval = {
            param($Instance, $Prov, $A)
            $info = $Prov.GetSqlServerInfo($Instance.Name)
            $v = if ($info.Connected -and $info.Version) { [string]$info.Version } else { [string]$Prov.GetRegistryValue("$($Instance.Key)\Setup", 'Version') }
            if (-not $v) { return @{ Ok = $null; Note = 'version unknown' } }
            @{ Ok = ([int]($v.Split('.')[0]) -ge 14); Actual = $v }
        }
        Invoke-WCInstanceCheck -Provider $Provider -Instances @(Get-WCSqlInstance $Provider) -Evaluate $eval -Expected 'version 14 (2017) or later' -What 'SQL Server instances'
    }
} + $common

# Server configuration options (sys.configurations) that the CIS benchmark wants off (or on).
$options = @(
    @{ Id = 'WC-SQL-010'; Option = 'xp_cmdshell'; Want = 0; Severity = 'High'; Cis = '2.15'; Title = 'xp_cmdshell is disabled'
        Rationale = 'xp_cmdshell runs operating system commands as the SQL Server service account; it turns any SQL injection into code execution on the server.' }
    @{ Id = 'WC-SQL-011'; Option = 'clr enabled'; Want = 0; Severity = 'Medium'; Cis = '2.2'; Title = 'CLR integration is disabled'
        Rationale = 'CLR assemblies run .NET code inside the database engine and are used by attackers to persist and execute code.' }
    @{ Id = 'WC-SQL-012'; Option = 'Ole Automation Procedures'; Want = 0; Severity = 'Medium'; Cis = '2.5'; Title = 'OLE Automation procedures are disabled'
        Rationale = 'OLE Automation procedures can instantiate COM objects and run code outside SQL Server.' }
    @{ Id = 'WC-SQL-013'; Option = 'Ad Hoc Distributed Queries'; Want = 0; Severity = 'Medium'; Cis = '2.1'; Title = 'Ad hoc distributed queries are disabled'
        Rationale = 'OPENROWSET/OPENDATASOURCE let users reach other servers and files, also for exfiltration.' }
    @{ Id = 'WC-SQL-014'; Option = 'cross db ownership chaining'; Want = 0; Severity = 'Medium'; Cis = '2.3'; Title = 'Cross-database ownership chaining is disabled'
        Rationale = 'Ownership chaining across databases lets a user of one database reach objects in another without permissions there.' }
    @{ Id = 'WC-SQL-015'; Option = 'remote access'; Want = 0; Severity = 'Low'; Cis = '2.6'; Title = 'Remote access (remote stored procedures) is disabled'
        Rationale = 'The deprecated remote access option allows running stored procedures from remote servers and can be abused for denial of service.' }
    @{ Id = 'WC-SQL-016'; Option = 'remote admin connections'; Want = 0; Severity = 'Low'; Cis = '2.7'; Title = 'The dedicated admin connection only accepts local connections'
        Rationale = 'The dedicated administrator connection bypasses resource limits; over the network it is an extra attack surface (keep it on for failover cluster instances).' }
    @{ Id = 'WC-SQL-017'; Option = 'scan for startup procs'; Want = 0; Severity = 'Low'; Cis = '2.8'; Title = 'Startup procedures are not scanned'
        Rationale = 'Procedures that run automatically at start-up are a persistence mechanism.' }
    @{ Id = 'WC-SQL-018'; Option = 'Database Mail XPs'; Want = 0; Severity = 'Low'; Cis = '2.4'; Title = 'Database Mail is disabled'
        Rationale = 'Database Mail can be used to send data out of the database server.' }
    @{ Id = 'WC-SQL-019'; Option = 'default trace enabled'; Want = 1; Severity = 'Medium'; Cis = '5.2'; Title = 'The default trace is enabled'
        Rationale = 'The default trace records configuration changes, logins added and objects dropped, which is basic audit evidence.' }
    @{ Id = 'WC-SQL-025'; Option = 'contained database authentication'; Want = 0; Severity = 'Low'; Cis = '2.11'; Title = 'Contained database authentication is disabled'; Level = 'high'
        Rationale = 'Users of contained databases authenticate inside the database and bypass server-level login policy.' }
)
foreach ($o in $options) {
    $verb = if ($o.Want -eq 0) { 'off' } else { 'on' }
    $h = @{
        Id = $o.Id; Title = $o.Title; Severity = $o.Severity
        Description = "Checks the server configuration option '$($o.Option)' (sys.configurations value_in_use) is $($o.Want) on every instance."
        Rationale = $o.Rationale
        Remediation = "EXEC sp_configure 'show advanced options', 1; RECONFIGURE; EXEC sp_configure '$($o.Option)', $($o.Want); RECONFIGURE; (turn it $verb)"
        References = @{ Iso27002 = @('8.9', '8.26'); CisControls = @('4.8'); Nist = @('CM-7'); Other = @("$cis $($o.Cis)") }
        Test = [scriptblock]::Create("param(`$Provider, `$Context, `$Check) Get-WCSqlConfigurationResult -Provider `$Provider -Option '$($o.Option)' -Expected $($o.Want)")
    } + $common
    if ($o.Level) { $h.Level = $o.Level }
    if ($o.Id -eq 'WC-SQL-019') { $h.References.Iso27002 = @('8.15') }
    $h
}

@{
    Id = 'WC-SQL-020'; Title = 'The sa login is disabled'; Severity = 'High'
    Description = 'Checks that the built-in sa login (SID 0x01) is disabled on every instance.'
    Rationale = 'sa is a well-known sysadmin account that every password-guessing tool tries.'
    Remediation = 'ALTER LOGIN [sa] DISABLE; (make sure another sysadmin login exists first).'
    References = @{ Iso27002 = @('8.2', '8.5'); CisControls = @('5.4'); Nist = @('AC-2', 'AC-6'); Other = @("$cis 2.13") }
    Test = {
        param($Provider, $Context, $Check)
        Get-WCSqlQueryResult -Provider $Provider -Expected 'sa disabled' -Select {
            param($Info)
            if (-not $Info.SaLogin) { return @{ Ok = $null; Note = 'the sa login is not visible to the scanning account' } }
            @{ Ok = [bool]$Info.SaLogin.IsDisabled; Actual = $(if ($Info.SaLogin.IsDisabled) { 'disabled' } else { 'enabled' }) }
        }
    }
} + $common

@{
    Id = 'WC-SQL-021'; Title = 'The sa login is renamed'; Severity = 'Low'
    Description = 'Checks that the built-in sa login (SID 0x01) no longer has the name sa.'
    Rationale = 'A renamed sa login cannot be guessed by automated attacks.'
    Remediation = 'ALTER LOGIN [sa] WITH NAME = [<new name>];'
    References = @{ Iso27002 = @('8.5'); CisControls = @('5.4'); Nist = @('AC-2'); Other = @("$cis 2.14") }
    Test = {
        param($Provider, $Context, $Check)
        Get-WCSqlQueryResult -Provider $Provider -Expected 'login with SID 0x01 is not named sa' -Select {
            param($Info)
            if (-not $Info.SaLogin) { return @{ Ok = $null; Note = 'the sa login is not visible to the scanning account' } }
            @{ Ok = ($Info.SaLogin.Name -ne 'sa'); Actual = $Info.SaLogin.Name }
        }
    }
} + $common

@{
    Id = 'WC-SQL-022'; Title = 'SQL logins enforce the Windows password policy'; Severity = 'Medium'
    Description = 'Lists enabled SQL logins with CHECK_POLICY = OFF on every instance.'
    Rationale = 'Without the policy SQL logins can have short, never-changing passwords and are not locked out.'
    Remediation = 'ALTER LOGIN [<name>] WITH CHECK_POLICY = ON; (and CHECK_EXPIRATION = ON for logins of people).'
    References = @{ Iso27002 = @('5.17', '8.5'); CisControls = @('5.2'); Nist = @('IA-5(1)'); Other = @("$cis 4.3") }
    Test = {
        param($Provider, $Context, $Check)
        Get-WCSqlQueryResult -Provider $Provider -Expected 'no enabled SQL login without CHECK_POLICY' -Select {
            param($Info)
            $l = @($Info.SqlLoginsWithoutPolicy | Where-Object { $_ })
            @{ Ok = ($l.Count -eq 0); Actual = $(if ($l.Count) { $l -join ', ' } else { '(none)' }) }
        }
    }
} + $common

@{
    Id = 'WC-SQL-023'; Title = 'No user database is TRUSTWORTHY'; Severity = 'Medium'
    Description = 'Lists databases other than msdb with the TRUSTWORTHY property on, on every instance.'
    Rationale = 'In a TRUSTWORTHY database owned by a sysadmin, anyone with db_owner can escalate to sysadmin.'
    Remediation = 'ALTER DATABASE [<name>] SET TRUSTWORTHY OFF; use module signing for code that needs server permissions.'
    References = @{ Iso27002 = @('8.2', '8.3'); CisControls = @('5.4'); Nist = @('AC-6'); Other = @("$cis 2.9") }
    Test = {
        param($Provider, $Context, $Check)
        Get-WCSqlQueryResult -Provider $Provider -Expected 'no TRUSTWORTHY user databases' -Select {
            param($Info)
            $l = @($Info.TrustworthyDatabases | Where-Object { $_ })
            @{ Ok = ($l.Count -eq 0); Actual = $(if ($l.Count) { $l -join ', ' } else { '(none)' }) }
        }
    }
} + $common

@{
    Id = 'WC-SQL-024'; Title = 'No BUILTIN Windows group has a SQL Server login'; Severity = 'Medium'
    Description = 'Lists enabled logins for BUILTIN groups (e.g. BUILTIN\Administrators, BUILTIN\Users) on every instance.'
    Rationale = 'BUILTIN logins grant database access to every local administrator or user of the server, which is rarely intended.'
    Remediation = 'Replace BUILTIN logins with logins for specific AD groups, then DROP LOGIN [BUILTIN\...].'
    References = @{ Iso27002 = @('8.2', '5.15'); CisControls = @('6.8'); Nist = @('AC-6'); Other = @("$cis 3.9") }
    Test = {
        param($Provider, $Context, $Check)
        Get-WCSqlQueryResult -Provider $Provider -Expected 'no BUILTIN logins' -Select {
            param($Info)
            $l = @($Info.BuiltinLogins | Where-Object { $_ })
            @{ Ok = ($l.Count -eq 0); Actual = $(if ($l.Count) { $l -join ', ' } else { '(none)' }) }
        }
    }
} + $common
