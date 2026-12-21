#!/usr/bin/env pwsh
<#
.SYNOPSIS
WinCompliance command line interface.

.DESCRIPTION
Read-only security compliance audit of Windows and common applications, mapped to
ISO/IEC 27002:2022 (with CIS Controls v8 and NIST SP 800-53 references).

Run "./wincompliance.ps1 help" for usage.

Exit codes:
  0  no failed checks at or above --fail-on severity
  1  one or more failed checks at or above --fail-on severity
  2  usage error, tool error, or checks that could not be evaluated (and no failures)
#>
# No param() block on purpose: GNU-style options (--profile, -o ...) are parsed below.
$Arguments = @($args | ForEach-Object { [string]$_ })

$ErrorActionPreference = 'Stop'
# Runs in Windows PowerShell 5.1 (powershell.exe, Windows only) and PowerShell 7 (pwsh); $IsWindows only exists in 7.
$onWindows = $PSVersionTable.PSEdition -ne 'Core' -or $IsWindows
Import-Module (Join-Path $PSScriptRoot 'WinCompliance.psd1') -Force

$usage = @'
WinCompliance - Windows, macOS, Linux & application security compliance audit (ISO/IEC 27002:2022)

USAGE
  wincompliance.ps1 <command> [options]

COMMANDS
  scan        Run a compliance scan of this computer (default command). On macOS and Linux the scan
              runs in unix/wincompliance.sh (POSIX sh + awk, no PowerShell needed on those computers)
  list        List checks (honours --profile, --app, --control, --category, --severity, --os)
  apps        List application modules (and whether they are installed, with --detect)
  profiles    List scan profiles
  controls    List ISO/IEC 27002:2022 controls and how they are assessed
  sbom        Write a software bill of materials (SBOM) of this computer: the operating system and every
              installed program/package, as CycloneDX 1.6 JSON (default) and/or SPDX 2.3 JSON. A step of its
              own, separate from the scan (on macOS and Linux it runs in unix/wincompliance.sh)
  tenant      Scan a Microsoft 365 / Entra ID / Azure tenant over its APIs (read-only) and report it like a
              computer: Entra ID, Conditional Access, Exchange Online, SharePoint, Intune, Azure subscriptions
  targets     Build the computer list for remote/merge (servers.txt) from Active Directory: enabled, recently
              active servers and/or clients, filtered by OU, platform and operating system (no RSAT needed)
  remote      Scan many computers over WinRM (Windows) or SSH (macOS, Linux) and build a fleet report (nothing to install)
  merge       Build a fleet report from collected results (file share, Intune, earlier runs)
  upload      Send scan reports and SBOMs (files or folders) to CCCP Server (see SERVER OPTIONS)
  package     Create a .zip (or .tar.gz for macOS/Linux) of the tool for file shares, GPO, Intune, MDM
  deploy-pwsh Optional: install PowerShell 7 on remote computers (scans work without it; changes the targets)
  version     Show version
  help        Show this help

SCAN OPTIONS
  -p, --profile <name|file>   Profile: baseline, high, iso27002 (default), or a profile JSON file
  -a, --app <names>           Only these application modules (comma separated, wildcards ok);
                              "none" scans no applications
      --skip-os               Skip operating system checks (applications only)
  -c, --check <ids>           Only these check ids (comma separated, wildcards ok)
      --control <ids>         Only checks mapped to these ISO 27002 controls (e.g. 8.5,8.7)
      --category <names>      Only these categories
  -s, --severity <level>      Minimum severity: Info, Low, Medium, High, Critical
  -f, --format <list>         console,json,csv,html,sarif or "all" (default: console,html; no sarif on macOS/Linux)
  -o, --output <dir>          Output directory for report files (default: ./reports)
      --name <basename>       Report file base name
      --fail-on <level>       Lowest failed severity that gives exit code 1 (default: Low)
      --show-passed           Also print passed checks on the console
      --no-manual             Do not add the manual (organisational) ISO 27002 controls
      --checks-path <dirs>    Extra content folders with checks/, apps/ and profiles/
      --data <file.json>      Offline scan against a machine description instead of this computer
      --now <date>            Reference date for age checks (YYYY-MM-DD[THH:MM:SS]; for tests)
      --no-color              Plain console output
  -q, --quiet                 Only print the summary

SBOM OPTIONS (sbom)
  -f, --format <list>         cyclonedx, spdx or "all" (default: cyclonedx)
  -o, --output <dir>          Output directory (default: ./reports)
      --name <basename>       File base name (default: sbom-<computer>-<time>); files <basename>.cdx.json
                              and <basename>.spdx.json
      --data <file.json>      SBOM of a machine description instead of this computer

TENANT OPTIONS (tenant; plus the scan options above; see docs/M365-AZURE.md)
      --tenant <id|domain>    Tenant id or a verified domain (e.g. contoso.onmicrosoft.com)
      --client-id <appId>     Application (client) id of the app registration used for the scan
      --certificate <x>       Sign in with a certificate: a thumbprint in Cert:\CurrentUser\My or
                              Cert:\LocalMachine\My (Windows), or a .pfx file (any OS)
      --certificate-password-env <VAR>  Environment variable with the .pfx password
      --client-secret-env <VAR>  Sign in with a client secret read from this environment variable
      --device-code           Sign in interactively as an administrator (delegated, read-only permissions)
      --subscriptions <ids>   Only these Azure subscriptions (ids or names; default: all the account can read)
      --data <file.json>      Offline scan of a tenant description (tests/fixtures/tenant-*.json)
                              Tokens can also be given in WINCOMPLIANCE_GRAPH_TOKEN, WINCOMPLIANCE_ARM_TOKEN and
                              WINCOMPLIANCE_EXO_TOKEN (e.g. from az account get-access-token)

SERVER OPTIONS (scan, tenant, sbom, upload; CCCP Server, https://github.com/clbi/CCCP-Server)
      --server <url>          Send the report to this server after the scan (scan/tenant/sbom), or the files
                              given to upload. Default: WINCOMPLIANCE_SERVER
      --enrollment-token <t>  The server's enrollment token. Only needed the first time a computer sends; it
                              then gets its own upload key. Prefer WINCOMPLIANCE_ENROLLMENT_TOKEN (not shown in
                              process lists)
      --key-file <file>       Where upload keys are kept (default: %ProgramData%\WinCompliance\server-keys when
                              elevated, else %LOCALAPPDATA%; ~/.config/wincompliance/server-keys elsewhere)
      --sbom                  scan: also send a CycloneDX SBOM of the computer
                              A failed upload gives exit code 3 (the report stays on disk).

REMEDIATION (never runs unless asked)
      --remediate             Show what would be changed for failed checks (dry run)
      --remediate --apply     Apply the changes (elevated session; asks for confirmation)
      --yes                   Do not ask for confirmation with --apply

TARGET LIST OPTIONS (targets; Windows, domain-joined or with --ad-server; see docs/REMOTE-SCANNING.md)
  -o, --output <file>         .txt (one name per line, OS and last logon as comments) or .csv (default: servers.txt)
      --kind <list>           all (default), servers (incl. domain controllers), member-servers, clients, dc
      --platform <list>       windows (default), linux, macos, other or all. Keep Windows (WinRM) and
                              Linux/macOS (--transport ssh) in separate files
      --active-days <n>       Only computers that logged on / changed their machine password in the last n days
                              (default 90; 0 = all enabled accounts)
      --ad-searchbase <dn>    Only below these OUs (several separated by ';'; default: the whole domain)
      --ad-server <dc>        Domain controller or domain to ask (default: this computer's domain)
      --ad-filter <ldap>      Extra LDAP filter, e.g. "(!(description=*lab*))"
      --os <patterns>         Only these operating systems (wildcards, comma separated), e.g. "*2019*,*2022*"
      --exclude-os <patterns> Leave out these operating systems
      --exclude <patterns>    Leave out these computer names (wildcards), e.g. "TEST*,*-OLD"
      --include-unknown-os    Keep accounts without an operatingSystem attribute (cluster names, never joined)
      --resolve               Leave out names that do not resolve in DNS
      --credential            Ask for an account to read AD with (default: the current user)
      --append                Add to the file instead of replacing it (duplicates are removed)

REMOTE / FLEET OPTIONS (remote, merge, deploy-pwsh)
      --computers <list|file> Computer names, or a .txt (one per line) / .csv (ComputerName column) file
      --ad-searchbase <dn>    Add every enabled computer account below this AD OU (ADSI, no RSAT needed; several
                              OUs separated by ';'). Use the targets command for activity and OS filters
      --ad-filter <ldap>      Extra LDAP filter for the AD lookup, e.g. "(operatingSystem=*Server*)"
      --credential            Ask for credentials (default: the current user, Kerberos)
      --throttle <n>          Computers scanned at the same time (default 32)
      --timeout <seconds>     Max scan time per computer (default 1800)
      --use-ssl, --port <n>, --authentication <type>, --configuration-name <name>   WinRM connection options
      --transport <winrm|ssh> remote: WinRM (default, Windows targets) or SSH (macOS/Linux targets; any controller OS)
      --ssh-user <name>       SSH user (or user@host in the computer list); key-based login, no prompts
      --ssh-key <file>        SSH private key file (default: ssh-agent / ~/.ssh config)
      --ssh-option <list>     Extra ssh -o options, comma separated (e.g. StrictHostKeyChecking=accept-new)
      --sudo                  Run the scan with "sudo -n" on the target (needs passwordless sudo for the account)
      --pwsh-path <path>      WinRM: PowerShell to scan with on the Windows targets (default: pwsh if installed,
                              otherwise the built-in Windows PowerShell 5.1)
      --keep-remote-files     Do not delete the temporary folder on the targets (troubleshooting)
      --input <dirs>          merge: folders or files with collected results
      --max-age <days>        merge: mark results older than this as stale
      --package <file>        deploy-pwsh: PowerShell 7 .msi or .zip from github.com/PowerShell/PowerShell
  -f, --format                Per-computer report formats (default json,html); add cyclonedx and/or spdx to
                              also collect an SBOM of every computer (hosts/<computer>.cdx.json / .spdx.json).
                              The fleet report is always written as fleet-report.html, fleet-summary.json and CSV files
      --sbom                  remote: also collect a CycloneDX SBOM of every computer (same as adding cyclonedx to --format)

EXAMPLES
  wincompliance.ps1 scan
  wincompliance.ps1 scan --profile baseline --format console,html,sarif --output C:\Reports
  wincompliance.ps1 scan --app chrome,edge --skip-os
  wincompliance.ps1 scan --control 8.5,8.7 --severity High
  wincompliance.ps1 list --app office
  wincompliance.ps1 sbom --format cyclonedx,spdx --output C:\Reports
  wincompliance.ps1 scan --data tests/fixtures/weak.json --format html
  wincompliance.ps1 tenant --tenant contoso.onmicrosoft.com --client-id <appId> --certificate <thumbprint>
  wincompliance.ps1 tenant --tenant contoso.onmicrosoft.com --device-code --format html,json
  wincompliance.ps1 targets --kind servers --output servers.txt
  wincompliance.ps1 targets --kind clients --active-days 30 --ad-searchbase "OU=Clients,DC=corp,DC=example" --output clients.txt
  wincompliance.ps1 targets --platform linux,macos --output unix.txt
  wincompliance.ps1 remote --computers servers.txt --profile baseline --throttle 50
  wincompliance.ps1 remote --computers servers.txt --format json,html,cyclonedx,spdx
  wincompliance.ps1 remote --transport ssh --computers linux.txt --ssh-user audit --sudo --profile baseline
  wincompliance.ps1 remote --ad-searchbase "OU=Servers,DC=corp,DC=example" --credential
  wincompliance.ps1 merge --input \\srv\WinCompliance$\results --computers clients.txt --max-age 14
  wincompliance.ps1 package --output \\srv\WinCompliance$\wincompliance.zip
  wincompliance.ps1 package --output ./wincompliance-tool.tar.gz
'@

function Get-Options {
    param([string[]]$ArgList)
    $aliases = @{ p = 'profile'; a = 'app'; c = 'check'; s = 'severity'; f = 'format'; o = 'output'; q = 'quiet'; h = 'help' }
    $flags = 'skip-os', 'show-passed', 'no-manual', 'no-color', 'quiet', 'remediate', 'apply', 'yes', 'detect', 'help', 'json',
    'credential', 'use-ssl', 'keep-remote-files', 'sudo', 'sbom', 'device-code', 'include-unknown-os', 'resolve', 'append'
    $opts = @{ _ = [System.Collections.Generic.List[string]]::new() }
    for ($i = 0; $i -lt $ArgList.Count; $i++) {
        $a = $ArgList[$i]
        if ($a -match '^--?(?<k>[A-Za-z][\w-]*)(=(?<v>.*))?$') {
            $k = $Matches['k'].ToLowerInvariant()
            if ($aliases.ContainsKey($k)) { $k = $aliases[$k] }
            # PowerShell-style names: -SkipOS / -ShowPassed
            $k = ($k -creplace '([a-z])([A-Z])', '$1-$2').ToLowerInvariant()
            if ($k -eq 'skipos') { $k = 'skip-os' }
            if ($k -in $flags) { $opts[$k] = $true; continue }
            if ($null -ne $Matches['v']) { $opts[$k] = $Matches['v']; continue }
            if ($i + 1 -ge $ArgList.Count) { throw "Option --$k needs a value." }
            $opts[$k] = $ArgList[++$i]
        }
        else { $opts._.Add($a) }
    }
    return $opts
}

function Test-WCUnixDataFile([string]$Path) {
    <# True when a --data machine description is a macOS or Linux computer. #>
    try { $f = [string]((Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json).os.Family) } catch { return $false }
    return $f -in 'macOS', 'Linux'
}

function Invoke-WCUnixEngine {
    <#
    Hands a scan over to the POSIX sh engine (unix/wincompliance.sh): macOS and Linux are scanned without
    PowerShell, so the same command line works on every system.
    #>
    param([string]$Command, $Options)
    if ($Options.remediate) { throw 'Remediation (--remediate) is only available on Windows.' }
    $sh = Get-Command -Name sh -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $sh) { throw 'Scanning a macOS or Linux machine description needs a POSIX shell (sh), for example from Git for Windows or WSL.' }
    # sh on Windows (Git for Windows, MSYS2) treats "\" as an ordinary character, so dirname and path joins
    # only work on paths with forward slashes ("D:/a/b" is understood).
    $slash = { param([string]$p) if ($onWindows) { $p -replace '\\', '/' } else { $p } }
    $argv = [System.Collections.Generic.List[string]]::new()
    $argv.Add((& $slash (Join-Path $PSScriptRoot 'unix/wincompliance.sh'))); $argv.Add($Command)
    foreach ($k in 'profile', 'app', 'check', 'control', 'category', 'tag', 'severity', 'format', 'output', 'name', 'fail-on', 'checks-path', 'data', 'now', 'server', 'enrollment-token', 'key-file') {
        if ($Options[$k]) {
            $v = [string]$Options[$k]
            if ($k -in 'output', 'checks-path', 'data') { $v = & $slash $v }
            $argv.Add("--$k"); $argv.Add($v)
        }
    }
    foreach ($k in 'skip-os', 'show-passed', 'no-manual', 'no-color', 'quiet', 'sbom') { if ($Options[$k]) { $argv.Add("--$k") } }
    & $sh.Source @argv
    exit $LASTEXITCODE
}

function New-WCTenantProviderFromOptions {
    <# Builds the tenant provider from the tenant command's options. #>
    param($Options)
    if (-not $Options.tenant) { throw 'Give the tenant with --tenant <tenant id or domain> (or scan a tenant description with --data).' }
    $p = @{ TenantId = $Options.tenant; SubscriptionId = (Split-List $Options.subscriptions) }
    if ($Options.'client-id') { $p.ClientId = $Options.'client-id' }
    if ($Options.certificate) {
        if (Test-Path -LiteralPath $Options.certificate -PathType Leaf) {
            $p.CertificatePath = $Options.certificate
            $pwVar = $Options.'certificate-password-env'
            if ($pwVar) {
                $pw = [Environment]::GetEnvironmentVariable($pwVar)
                if ($null -eq $pw) { throw "The environment variable $pwVar is not set." }
                $secure = New-Object System.Security.SecureString
                foreach ($ch in $pw.ToCharArray()) { $secure.AppendChar($ch) }
                $p.CertificatePassword = $secure
            }
        }
        else { $p.CertificateThumbprint = $Options.certificate }
    }
    elseif ($Options.'client-secret-env') {
        $secret = [Environment]::GetEnvironmentVariable($Options.'client-secret-env')
        if (-not $secret) { throw "The environment variable $($Options.'client-secret-env') is not set." }
        $p.ClientSecret = $secret
    }
    elseif ($Options.'device-code') { $p.DeviceCode = $true }
    elseif (-not ($env:WINCOMPLIANCE_GRAPH_TOKEN -or $env:WINCOMPLIANCE_ARM_TOKEN -or $env:WINCOMPLIANCE_EXO_TOKEN)) {
        throw 'Choose how to sign in: --certificate, --client-secret-env, --device-code, or access tokens in WINCOMPLIANCE_GRAPH_TOKEN / _ARM_TOKEN / _EXO_TOKEN.'
    }
    New-WCTenantProvider @p
}

function Send-WCServerFromCli {
    <# Uploads files to CCCP Server from the command line options; prints one line per file. True when all were stored. #>
    param($Options, [string[]]$Path)
    $server = if ($Options.server) { $Options.server } else { $env:WINCOMPLIANCE_SERVER }
    $sendArgs = @{ Server = $server; Path = $Path }
    if ($Options.'enrollment-token') { $sendArgs.EnrollmentToken = $Options.'enrollment-token' }
    if ($Options.'key-file') { $sendArgs.KeyFile = $Options.'key-file' }
    $allOk = $true
    foreach ($r in @(Send-WCServerReport @sendArgs)) {
        if ($r.Ok) { Write-Host "Sent to server: $($r.Path) ($($r.Message), asset $($r.AssetId))" }
        else { Write-Host "NOT sent to server: $($r.Path): $($r.Message)" -ForegroundColor Red; $allOk = $false }
    }
    return $allOk
}

function Split-List([string]$Value) { if ($Value) { @($Value -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) } else { @() } }

try {
    $o = Get-Options -ArgList @($Arguments)
    $command = if ($o._.Count) { $o._[0].ToLowerInvariant() } else { 'scan' }
    if ($o.help) { $command = 'help' }
    $contentPath = Split-List $o.'checks-path'
    if ($command -in 'scan', 'apps', 'sbom' -and $(if ($o.data) { Test-WCUnixDataFile $o.data } else { -not $onWindows })) {
        Invoke-WCUnixEngine -Command $command -Options $o
    }
    $provider = if ($o.data) { New-WCMockProvider -Path $o.data } else { $null }
    $profileName = if ($o.profile) { $o.profile } else { 'iso27002' }
    $toServer = [bool]($o.server -or ($env:WINCOMPLIANCE_SERVER -and $command -eq 'upload'))

    switch ($command) {
        'help' { Write-Host $usage; exit 0 }
        'version' { Write-Host "WinCompliance $((Import-PowerShellDataFile (Join-Path $PSScriptRoot 'WinCompliance.psd1')).ModuleVersion)"; exit 0 }

        'list' {
            $apps = Split-List $o.app
            $checks = @(Get-WCCheck -ContentPath $contentPath -App ($apps | Where-Object { $_ -ne 'none' }) -SkipOS:([bool]$o.'skip-os'))
            $osFilter = Split-List $o.os
            if ($osFilter.Count) { $checks = @($checks | Where-Object { $c = $_; $osFilter | Where-Object { $_ -in @($c.os) } }) }
            if ($apps -contains 'none') { $checks = @($checks | Where-Object { -not $_.app }) }
            elseif ($apps.Count) { $checks = @($checks | Where-Object { $_.app }) }
            $prof = if ($o.profile) { Get-WCProfile -Name $o.profile -ContentPath $contentPath } else { $null }
            $sel = @(& (Get-Module WinCompliance) { param($c, $p, $id, $ctl, $cat, $sev) Select-WCCheck -Checks $c -ScanProfile $p -CheckId $id -Control $ctl -Category $cat -MinSeverity $sev } `
                    $checks $prof (Split-List $o.check) (Split-List $o.control) (Split-List $o.category) $o.severity)
            if ($o.json) { $sel | ConvertTo-Json -Depth 8; exit 0 }
            $sel | Sort-Object id | Format-Table -AutoSize -Wrap @(
                @{ n = 'Id'; e = { $_.id } }, @{ n = 'Severity'; e = { $_.severity } }, @{ n = 'Level'; e = { $_.level } },
                @{ n = 'OS'; e = { $_.os -join ',' } }, @{ n = 'App'; e = { $_.app } }, @{ n = 'ISO 27002'; e = { $_.references.iso27002 -join ' ' } }, @{ n = 'Title'; e = { $_.title } }
            ) | Out-String -Width 250 | Write-Host
            Write-Host "$($sel.Count) check(s)."
            exit 0
        }

        'apps' {
            $apps = @(Get-WCApp -ContentPath $contentPath)
            $counts = @{}
            foreach ($c in Get-WCCheck -ContentPath $contentPath -SkipOS) { $counts[$c.app] = 1 + [int]$counts[$c.app] }
            $detected = @{}
            if ($o.detect) {
                if (-not $provider) { $provider = New-WCLocalProvider }
                $ctx = [pscustomobject]@{ OS = $provider.GetOSInfo(); Parameters = [ordered]@{} }
                $det = & (Get-Module WinCompliance) { param($a, $p, $c) Get-WCAppDetection -Apps $a -Provider $p -Context $c } $apps $provider $ctx
                $detected = $det
            }
            $apps | ForEach-Object {
                $row = [ordered]@{ Name = $_.name; DisplayName = $_.displayName; OS = ($_.os -join ','); Checks = [int]$counts[$_.name]; Description = $_.description }
                if ($o.detect) { $row.Installed = $detected[$_.name].Detected; $row.Version = $detected[$_.name].Version }
                [pscustomobject]$row
            } | Format-Table -AutoSize -Wrap | Out-String -Width 250 | Write-Host
            exit 0
        }

        'profiles' {
            Get-WCProfile -ContentPath $contentPath | ForEach-Object {
                [pscustomobject]@{ Name = $_.name; Levels = ($_.levels -join ','); ManualControls = [bool]$_.includeManualControls; Description = $_.description }
            } | Format-Table -AutoSize -Wrap | Out-String -Width 250 | Write-Host
            exit 0
        }

        'controls' {
            $counts = @{}
            foreach ($c in Get-WCCheck -ContentPath $contentPath) { foreach ($i in $c.references.iso27002) { $counts[$i] = 1 + [int]$counts[$i] } }
            Get-WCControl | ForEach-Object {
                [pscustomobject]@{ Control = $_.id; Theme = $_.theme; Assessment = $_.assessment; Checks = [int]$counts[$_.id]; Title = $_.title }
            } | Format-Table -AutoSize | Out-String -Width 250 | Write-Host
            exit 0
        }

        { $_ -in 'scan', 'tenant' } {
            if ($command -eq 'tenant') {
                if ($o.remediate) { throw 'A tenant scan is read-only: --remediate is not available.' }
                if (-not $provider) { $provider = New-WCTenantProviderFromOptions -Options $o }
            }
            $formats = Split-List $(if ($o.format) { $o.format } else { 'console,html' })
            if ($formats -contains 'all') { $formats = @('console', 'json', 'csv', 'html', 'sarif') }
            if ($toServer -and $formats -notcontains 'json') { $formats += 'json' }
            $scanArgs = @{
                ProfileName = $profileName
                App         = Split-List $o.app
                CheckId     = Split-List $o.check
                Control     = Split-List $o.control
                Category    = Split-List $o.category
                SkipOS      = [bool]$o.'skip-os'
                NoManual    = [bool]$o.'no-manual'
                ContentPath = $contentPath
            }
            if ($o.severity) { $scanArgs.MinSeverity = $o.severity }
            if ($provider) { $scanArgs.Provider = $provider }
            if ($o.now) { $scanArgs.Now = [datetime]::Parse($o.now, [cultureinfo]::InvariantCulture) }

            $result = Invoke-WCScan @scanArgs
            if ($formats -contains 'console') { Write-WCConsoleReport -ScanResult $result -ShowPassed:([bool]$o.'show-passed') -NoColor:([bool]$o.'no-color') -Quiet:([bool]$o.quiet) }
            $files = @()
            if (@($formats | Where-Object { $_ -ne 'console' }).Count) {
                $outDir = if ($o.output) { $o.output } else { Join-Path (Get-Location) 'reports' }
                $files = @(Export-WCReport -ScanResult $result -Format ($formats | Where-Object { $_ -ne 'console' }) -OutputDirectory $outDir -BaseName $o.name)
                foreach ($f in $files) { Write-Host "Report written: $f" }
            }

            if ($o.remediate) {
                $plan = @(Invoke-WCRemediation -ScanResult $result -Provider $(if ($provider) { $provider } else { New-WCLocalProvider }) -ContentPath $contentPath)
                $auto = @($plan | Where-Object Automatic)
                Write-Host ''
                Write-Host "Remediation plan: $($auto.Count) automatic change(s), $($plan.Count - $auto.Count) manual item(s)" -ForegroundColor White
                foreach ($p in $auto) { Write-Host ("  [{0}] {1}: {2}" -f $p.Severity, $p.Id, $p.Description) }
                if (-not $o.apply) {
                    Write-Host 'Dry run - nothing was changed. Add --apply to make these changes.' -ForegroundColor Yellow
                }
                elseif ($auto.Count) {
                    if (-not $o.yes) {
                        $answer = Read-Host "Apply $($auto.Count) change(s) to this computer? Type YES to continue"
                        if ($answer -cne 'YES') { Write-Host 'Aborted - nothing was changed.'; exit 2 }
                    }
                    $outDir = if ($o.output) { $o.output } else { Join-Path (Get-Location) 'reports' }
                    if (-not (Test-Path $outDir)) { $null = New-Item -ItemType Directory -Path $outDir -Force }
                    $backup = Join-Path $outDir ("wincompliance-rollback-{0}.json" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
                    $applied = Invoke-WCRemediation -ScanResult $result -Apply -Confirm:$false -BackupPath $backup -ContentPath $contentPath `
                        -Provider $(if ($provider) { $provider } else { New-WCLocalProvider })
                    $applied | Where-Object Automatic | Format-Table Id, Result, Description -AutoSize -Wrap | Out-String -Width 250 | Write-Host
                    Write-Host "Previous values saved to $backup. Run the scan again to verify."
                }
            }
            $exitCode = Get-WCExitCode -ScanResult $result -FailOn $(if ($o.'fail-on') { $o.'fail-on' } else { 'Low' })
            if ($toServer) {
                $send = @($files | Where-Object { $_ -like '*.json' -and $_ -notlike '*.sarif.json' })
                if ($o.sbom -and $command -eq 'scan') {
                    $outDir = if ($o.output) { $o.output } else { Join-Path (Get-Location) 'reports' }
                    $sbomBase = if ($o.name) { "$($o.name)-sbom" } else { $null }
                    $inv = Get-WCSoftwareInventory -Provider $(if ($provider) { $provider } else { New-WCLocalProvider })
                    $send += @(Export-WCSbom -Inventory $inv -Format cyclonedx -OutputDirectory $outDir -BaseName $sbomBase)
                }
                if (-not (Send-WCServerFromCli -Options $o -Path $send)) { $exitCode = 3 }
            }
            exit $exitCode
        }

        'sbom' {
            if (-not $provider) { $provider = New-WCLocalProvider }
            $inventory = Get-WCSoftwareInventory -Provider $provider
            $sbomArgs = @{
                Inventory       = $inventory
                Format          = $(if ($o.format) { Split-List $o.format } else { @('cyclonedx') })
                OutputDirectory = $(if ($o.output) { $o.output } else { Join-Path (Get-Location) 'reports' })
            }
            if ($o.name) { $sbomArgs.BaseName = $o.name }
            $written = @(Export-WCSbom @sbomArgs)
            foreach ($f in $written) { Write-Host "SBOM written: $f ($(@($inventory.Components).Count) components)" }
            if ($toServer -and -not (Send-WCServerFromCli -Options $o -Path $written)) { exit 3 }
            exit 0
        }

        'upload' {
            $paths = @($o._ | Select-Object -Skip 1)
            if (-not $paths.Count) { throw 'Give the report and SBOM files or folders to send, e.g. upload .\reports\srv01.json' }
            if (-not $toServer) { throw 'Give the server with --server <url> (or WINCOMPLIANCE_SERVER).' }
            $files = @(Get-WCServerUploadFile -Path $paths)
            if (-not $files.Count) { throw "No report or SBOM files found in $($paths -join ', ')." }
            exit $(if (Send-WCServerFromCli -Options $o -Path $files) { 0 } else { 3 })
        }

        'targets' {
            if (-not $onWindows -and -not $env:WINCOMPLIANCE_AD_TEST) { throw 'The targets command reads Active Directory with ADSI and needs Windows (Windows PowerShell 5.1 or PowerShell 7).' }
            $kindMap = @{ all = 'All'; servers = 'Server'; server = 'Server'; 'member-servers' = 'MemberServer'; 'member-server' = 'MemberServer'; clients = 'Client'; client = 'Client'; dc = 'DomainController'; dcs = 'DomainController'; 'domain-controllers' = 'DomainController' }
            $platMap = @{ all = 'All'; windows = 'Windows'; linux = 'Linux'; macos = 'macOS'; mac = 'macOS'; other = 'Other' }
            $kinds = @(foreach ($k in $(if ($o.kind) { Split-List $o.kind } else { @('all') })) { if (-not $kindMap[$k.ToLowerInvariant()]) { throw "Unknown --kind '$k' (all, servers, member-servers, clients, dc)." }; $kindMap[$k.ToLowerInvariant()] })
            $plats = @(foreach ($p in $(if ($o.platform) { Split-List $o.platform } else { @('windows') })) { if (-not $platMap[$p.ToLowerInvariant()]) { throw "Unknown --platform '$p' (windows, linux, macos, other, all)." }; $platMap[$p.ToLowerInvariant()] })
            $adArgs = @{
                Kind = $kinds; Platform = $plats; ActiveDays = $(if ($null -ne $o.'active-days') { [int]$o.'active-days' } else { 90 })
                OperatingSystem = Split-List $o.os; ExcludeOperatingSystem = Split-List $o.'exclude-os'; ExcludeName = Split-List $o.exclude
                IncludeUnknownOS = [bool]$o.'include-unknown-os'; Statistics = @{}
            }
            if ($o.'ad-searchbase') { $adArgs.SearchBase = @($o.'ad-searchbase' -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
            if ($o.'ad-server') { $adArgs.Server = $o.'ad-server' }
            if ($o.'ad-filter') { $adArgs.LdapFilter = $o.'ad-filter' }
            if ($o.credential) { $adArgs.Credential = Get-Credential -Message 'Account that can read computer objects in Active Directory' }
            if ($env:WINCOMPLIANCE_AD_TEST) {
                # Tests: computer objects from a JSON file instead of a domain controller.
                $fake = @((Get-Content -Raw -LiteralPath $env:WINCOMPLIANCE_AD_TEST | ConvertFrom-Json) | ForEach-Object { $h = @{}; foreach ($pp in $_.PSObject.Properties) { $h[$pp.Name.ToLowerInvariant()] = $pp.Value }; $h })
                $adArgs.Searcher = { $fake }.GetNewClosure()
                $adArgs.Now = [datetime]'2026-12-01T12:00:00Z'
            }
            $computers = @(Get-WCADComputer @adArgs)
            $st = $adArgs.Statistics
            $unresolved = 0
            if ($o.resolve) {
                $computers = @(foreach ($c in $computers) {
                        try { $null = [System.Net.Dns]::GetHostEntry($c.Target); $c } catch { $unresolved++ }
                    })
            }
            $outFile = if ($o.output) { $o.output } else { 'servers.txt' }
            if ($o.append -and (Test-Path -LiteralPath $outFile)) {
                if ($outFile -match '\.csv$') { throw '--append works with .txt files; write a new .csv file instead.' }
                $have = [System.Collections.Generic.HashSet[string]]::new([string[]]@(Get-WCTargetList -ComputerName $outFile), [StringComparer]::OrdinalIgnoreCase)
                $new = @($computers | Where-Object { -not $have.Contains($_.Target) })
                $full = (Resolve-Path -LiteralPath $outFile).Path
                if ($new.Count) {
                    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("wc-targets-" + [guid]::NewGuid().ToString('n') + '.txt')
                    Export-WCTargetFile -Path $tmp -Computer $new
                    $sep = if ([IO.File]::ReadAllText($full) -match '(^|\n)$') { '' } else { "`r`n" }
                    [IO.File]::AppendAllText($full, $sep + [IO.File]::ReadAllText($tmp), [Text.UTF8Encoding]::new($false))
                    Remove-Item -LiteralPath $tmp -ErrorAction SilentlyContinue
                }
                Write-Host "$($new.Count) computer(s) added to $full ($($computers.Count - $new.Count) already listed)."
                exit $(if ($computers.Count) { 0 } else { 2 })
            }
            $scope = if ($adArgs.SearchBase) { $adArgs.SearchBase -join '; ' } else { 'whole domain' }
            $header = @(
                "WinCompliance target list - written $((Get-Date).ToString('yyyy-MM-dd HH:mm')) by: wincompliance.ps1 $($Arguments -join ' ')",
                "Active Directory: $scope$(if ($o.'ad-server') { " (server $($o.'ad-server'))" }); kind: $($kinds -join ','); platform: $($plats -join ','); active within $($adArgs.ActiveDays) days$(if ($adArgs.ActiveDays -eq 0) { ' (check off)' })",
                "$($computers.Count) computer(s). Lines starting with # and text after # are ignored; add or remove names by hand if needed."
            )
            Export-WCTargetFile -Path $outFile -Computer $computers -Header $header
            $full = (Resolve-Path -LiteralPath $outFile).Path
            $byKind = ($computers | Group-Object Kind | Sort-Object Name | ForEach-Object { "$($_.Count) $($_.Name)" }) -join ', '
            Write-Host "$($computers.Count) computer(s) written to $full$(if ($byKind) { " ($byKind)" })"
            $skipped = @(
                $(if ($st.Inactive) { "$($st.Inactive) inactive for more than $($adArgs.ActiveDays) days" }),
                $(if ($st.UnknownOS) { "$($st.UnknownOS) without operating system (--include-unknown-os)" }),
                $(if ($st.Kind) { "$($st.Kind) of another kind" }),
                $(if ($st.Platform) { "$($st.Platform) on another platform (--platform)" }),
                $(if ($st.OperatingSystem) { "$($st.OperatingSystem) by --os/--exclude-os" }),
                $(if ($st.Name) { "$($st.Name) by --exclude" }),
                $(if ($unresolved) { "$unresolved not in DNS" })
            ) | Where-Object { $_ }
            Write-Host "Enabled computer accounts found: $($st.Found - $st.Disabled)$(if ($skipped) { '; left out: ' + ($skipped -join ', ') })"
            if ($computers.Count) {
                $unixCount = @($computers | Where-Object Platform -In 'Linux', 'macOS').Count
                if ($unixCount -and $unixCount -lt $computers.Count) {
                    Write-Host 'The list mixes Windows (WinRM) and macOS/Linux (SSH) computers; write one file per transport with --platform windows / --platform linux,macos.'
                }
                $transportHint = if ($unixCount -eq $computers.Count) { ' --transport ssh --ssh-user <user> --sudo' } else { '' }
                Write-Host "Next: wincompliance.ps1 remote --computers `"$outFile`"$transportHint"
            }
            exit $(if ($computers.Count) { 0 } else { 2 })
        }

        'remote' {
            $targets = @(Get-WCTargetList -ComputerName (Split-List $o.computers) -SearchBase $o.'ad-searchbase' -LdapFilter $o.'ad-filter' -Server $o.'ad-server')
            if (-not $targets.Count) { throw 'Give the computers to scan with --computers <names|file> or --ad-searchbase <OU>.' }
            $transport = if ($o.transport) { $o.transport } else { 'winrm' }
            if ($transport -notin 'winrm', 'ssh') { throw "Unknown --transport '$transport' (winrm or ssh)." }
            if ($transport -eq 'winrm' -and -not $onWindows) { throw 'WinRM scans need a Windows computer as controller. Use --transport ssh for macOS and Linux targets.' }
            $remoteArgs = @{
                ComputerName = $targets; ProfileName = $profileName; App = Split-List $o.app; CheckId = Split-List $o.check
                Control = Split-List $o.control; Category = Split-List $o.category; SkipOS = [bool]$o.'skip-os'; NoManual = [bool]$o.'no-manual'
                ContentPath = $contentPath; Format = @($(if ($o.format) { Split-List $o.format } else { @('json', 'html') }) + $(if ($o.sbom) { @('cyclonedx') } else { @() }))
                OutputDirectory = $(if ($o.output) { $o.output } else { Join-Path (Get-Location) 'reports' })
                FailOn = $(if ($o.'fail-on') { $o.'fail-on' } else { 'Low' })
                ThrottleLimit = $(if ($o.throttle) { [int]$o.throttle } else { 32 })
                HostTimeoutSeconds = $(if ($o.timeout) { [int]$o.timeout } else { 1800 })
                UseSSL = [bool]$o.'use-ssl'; KeepRemoteFiles = [bool]$o.'keep-remote-files'; Quiet = [bool]$o.quiet
            }
            if ($o.severity) { $remoteArgs.MinSeverity = $o.severity }
            if ($o.port) { $remoteArgs.Port = [int]$o.port }
            if ($o.authentication) { $remoteArgs.Authentication = $o.authentication }
            if ($o.'configuration-name') { $remoteArgs.ConfigurationName = $o.'configuration-name' }
            if ($o.'pwsh-path') { $remoteArgs.PwshPath = $o.'pwsh-path' }
            if ($transport -eq 'ssh') {
                $remoteArgs.Transport = 'SSH'
                if ($o.'ssh-user') { $remoteArgs.SshUser = $o.'ssh-user' }
                if ($o.'ssh-key') { $remoteArgs.SshKey = $o.'ssh-key' }
                if ($o.'ssh-option') { $remoteArgs.SshOption = Split-List $o.'ssh-option' }
                if ($o.sudo) { $remoteArgs.Sudo = $true }
            }
            if ($o.credential) { $remoteArgs.Credential = Get-Credential -Message 'Account with administrator rights on the target computers' }
            $fleet = Invoke-WCRemoteScan @remoteArgs
            exit (Get-WCFleetExitCode -FleetSummary $fleet)
        }

        'merge' {
            $inputs = Split-List $o.input
            if (-not $inputs.Count) { $inputs = @($o._ | Select-Object -Skip 1) }
            if (-not $inputs.Count) { throw 'Give the folders with collected results with --input <dirs>.' }
            $mergeArgs = @{
                Path = $inputs; ComputerName = Split-List $o.computers; Quiet = [bool]$o.quiet
                OutputDirectory = $(if ($o.output) { $o.output } else { Join-Path (Get-Location) 'reports' })
                FailOn = $(if ($o.'fail-on') { $o.'fail-on' } else { 'Low' })
                MaxAgeDays = $(if ($o.'max-age') { [int]$o.'max-age' } else { 0 })
                Format = $(if ($o.format) { Split-List $o.format } else { @('html') })
            }
            $fleet = Invoke-WCFleetMerge @mergeArgs
            exit (Get-WCFleetExitCode -FleetSummary $fleet)
        }

        'package' {
            $target = if ($o.output) { $o.output } else { Join-Path (Get-Location) 'wincompliance-tool.zip' }
            if ((Test-Path -LiteralPath $target -PathType Container) -or $target -notmatch '\.(zip|tar\.gz|tgz)$') { $target = Join-Path $target 'wincompliance-tool.zip' }
            $profileFile = if ($o.profile -and $o.profile -match '\.json$' -and (Test-Path -LiteralPath $o.profile)) { $o.profile } else { $null }
            $pkgFormat = if ($target -match '\.(tar\.gz|tgz)$') { 'TarGz' } else { 'Zip' }
            $pkg = New-WCToolPackage -ContentPath $contentPath -ProfileFile $profileFile -Path $target -Format $pkgFormat
            Write-Host "Package written: $((Resolve-Path -LiteralPath $target).Path) ($($pkg.Files) files, $([math]::Round($pkg.Bytes.Length / 1KB)) KB)"
            if ($pkg.ScanArguments.Count) { Write-Host "Pass these scan options to Invoke-WCHostScan.ps1 -ScanArguments: $($pkg.ScanArguments -join ' ')" }
            exit 0
        }

        'deploy-pwsh' {
            $targets = @(Get-WCTargetList -ComputerName (Split-List $o.computers) -SearchBase $o.'ad-searchbase' -LdapFilter $o.'ad-filter' -Server $o.'ad-server')
            if (-not $targets.Count) { throw 'Give the computers with --computers <names|file> or --ad-searchbase <OU>.' }
            if (-not $o.package) { throw 'Give the PowerShell 7 package with --package <PowerShell-7.x-win-x64.msi|.zip>.' }
            $installArgs = @{ ComputerName = $targets; PackagePath = $o.package; UseSSL = [bool]$o.'use-ssl'; Confirm = -not [bool]$o.yes }
            if ($o.throttle) { $installArgs.ThrottleLimit = [int]$o.throttle }
            if ($o.port) { $installArgs.Port = [int]$o.port }
            if ($o.authentication) { $installArgs.Authentication = $o.authentication }
            if ($o.credential) { $installArgs.Credential = Get-Credential -Message 'Account with administrator rights on the target computers' }
            $res = @(Install-WCRemotePwsh @installArgs)
            $res | Sort-Object Status, ComputerName | Format-Table ComputerName, Status, Message -AutoSize -Wrap | Out-String -Width 250 | Write-Host
            exit $(if (@($res | Where-Object Status -In 'Failed', 'Unreachable').Count) { 2 } else { 0 })
        }

        default { Write-Host "Unknown command '$command'.`n"; Write-Host $usage; exit 2 }
    }
}
catch {
    Write-Host "ERROR: $($_.Exception.Message)" -ForegroundColor Red
    if ($VerbosePreference -eq 'Continue') { Write-Host $_.ScriptStackTrace }
    exit 2
}
