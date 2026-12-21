# ComplianceCheckerCrossPlatform-CCCP

**Know how well hardened every computer, server and cloud tenant you run really is, in minutes and without changing
anything.**

CCCP is a read-only command-line scanner that checks whether Windows, Linux and macOS computers, the server software
on them and your Microsoft 365 / Entra ID / Azure tenant are securely configured. Each finding tells you what is wrong,
why it matters, which ISO/IEC 27002:2022 control it belongs to and how to fix it, and the result is a clear HTML report
you can hand to IT, management or an auditor.

### Why CCCP

- **One tool for the whole estate.** 911 automated checks for Windows, Linux, macOS, desktop applications, 40+ kinds of
  server software and Microsoft 365 / Entra ID / Azure, in the same report format.
- **Safe to run in production.** Scans only read. Nothing is changed unless you explicitly ask for remediation, and
  even then it shows a dry run first and saves a rollback file.
- **Nothing to deploy on the targets.** Windows uses its built-in PowerShell 5.1, Macs and Linux use only `sh` and
  `awk`. No agents, no extra modules.
- **Speaks the auditor's language.** Every check maps to ISO 27002, with CIS Controls v8 and NIST SP 800-53 references,
  and the organisational controls that cannot be read from a computer appear as manual items, so the report covers all
  93 controls.
- **Easy to extend.** Checks are small JSON files. Add your own internal requirements next to the built-in ones
  without touching the engine.

## Install with one line

**Windows** (PowerShell 5.1 or 7; as administrator for all users, otherwise just for you):

```powershell
irm https://raw.githubusercontent.com/clbi/ComplianceCheckerCrossPlatform-CCCP/main/install.ps1 | iex
```

**macOS and Linux** (`sudo sh` installs for all users in `/opt/wincompliance`):

```sh
curl -fsSL https://raw.githubusercontent.com/clbi/ComplianceCheckerCrossPlatform-CCCP/main/install.sh | sudo sh
```

Then run `wincompliance scan` (Windows, in an elevated terminal) or `sudo wincompliance scan` (macOS/Linux) for a
console summary and an interactive HTML report in `./reports`. Run the same line again to update.

The installers download the latest release from GitHub (the `main` branch while there is none), unpack it and add a
`wincompliance` command; nothing is scanned or changed on the computer until you run it.

| | Windows (`install.ps1`) | macOS / Linux (`install.sh`) |
|---|---|---|
| Folder | `%ProgramFiles%\WinCompliance` (administrator) or `%LOCALAPPDATA%\Programs\WinCompliance` | `/opt/wincompliance` (root) or `~/.local/share/wincompliance` |
| Command | `wincompliance.cmd` in the folder, folder added to PATH | `/usr/local/bin/wincompliance` (root) or `~/.local/bin/wincompliance` |
| Other folder | `$env:WINCOMPLIANCE_DIR = 'D:\Tools\WinCompliance'` before the line | `... \| sudo sh -s -- --dir /srv/wincompliance` |
| Version | `$env:WINCOMPLIANCE_REF = 'v1.2.0'` (tag, branch or commit) | `--ref v1.2.0` |
| Offline / own mirror | `$env:WINCOMPLIANCE_SOURCE = '\\srv\share\WinCompliance.zip'` | `--source /mnt/share/WinCompliance.tar.gz` |
| No PATH change | `$env:WINCOMPLIANCE_NO_PATH = 1` | `--no-link` |
| Uninstall | `$env:WINCOMPLIANCE_UNINSTALL = 1` before the line | `... \| sudo sh -s -- --uninstall` |

Prefer to read a script before running it? Download it first (`irm <url> -OutFile install.ps1`, `curl -fsSLO <url>`),
read it and run `.\install.ps1 -InstallDir ...` or `sh install.sh --dir ...`. If PowerShell 5.1 reports *Could not
create SSL/TLS secure channel*, run `[Net.ServicePointManager]::SecurityProtocol = 'Tls12'` first. `git clone` works
as well (see *Quick start*).

Scanning many computers? `wincompliance targets` builds the computer list (`servers.txt`) from Active Directory, see
[Scanning many computers](#scanning-many-computers).

## What you can do with it

**Check one computer before it goes into production.** Run `wincompliance scan` on a new Windows server, Linux host or
Mac and get a list of what is missing from your baseline, from BitLocker/FileVault/LUKS and firewall to SSH, sudo and
audit logging, with a fix for each item.

**Audit the whole fleet in one go.** `wincompliance targets` reads Active Directory and writes `servers.txt` with the
enabled, recently active servers or clients you choose (by OU, platform or OS). `wincompliance remote` then scans
them over WinRM, or Macs and Linux over SSH, and builds one fleet report with every computer, the most common
findings and ISO 27002 status across the estate. Computers that are rarely online can scan themselves on a schedule
(GPO, Intune, Jamf, cron) and deliver to a file share or Azure Blob for `merge`.

**Review your Microsoft 365, Entra ID and Azure setup.** `wincompliance tenant` reads the tenant over the APIs (GET
only) and checks Conditional Access and MFA, privileged roles, legacy authentication, Exchange Online (SPF, DKIM,
DMARC, forwarding), SharePoint sharing, Intune compliance and Azure resources. The tenant shows up in the fleet report
next to your computers. *This part is tested against fixture data but has not yet been run against a real tenant.*

**Harden the servers that actually run your business.** Server software is detected and checked automatically: Active
Directory (Kerberoasting, delegation, LAPS, Zerologon ...), AD Certificate Services (ESC1, ESC6, ESC8 ...), IIS, SQL Server,
Exchange, nginx, Apache, PostgreSQL, MySQL, Docker, Kubernetes and many more.

**Find software that is out of support.** Operating systems, Linux distributions, macOS versions and installed
programs are compared against end-of-life dates, and patch age and pending security updates are reported.

**Answer "what is installed where?".** `wincompliance sbom` writes a software bill of materials as CycloneDX 1.6 or
SPDX 2.3 JSON, for one computer or for the whole fleet together with the scan. Feed it to your vulnerability
management or keep it as evidence.

**Prepare for an ISO 27001 audit or a customer questionnaire.** Filter the HTML report by ISO 27002 control, theme,
severity or application, export the filtered view to CSV, or use JSON and SARIF to bring the results into other tools.
Use the `baseline`, `high` or `iso27002` profile depending on how strict you need to be.

**Add your own requirements.** Write a check as a JSON file (registry value, service state, sysctl, sshd setting,
package ...) with its ISO mapping and remediation text, and it is picked up by the next scan. See
[docs/ADDING-CHECKS.md](docs/ADDING-CHECKS.md).

## Features

- **911 automated checks** – 243 for Windows, 165 for Linux, 56 for macOS, 55 for desktop applications (browser
  policies on all three platforms), 332 for server software and 60 for Microsoft 365 / Entra ID / Azure tenants – plus
  86 manual ISO 27002 items. A scan runs only the checks for its OS (or tenant).
- **OS coverage**: password and lockout policy, local accounts, UAC and user rights, LSA protection, Credential
  Guard, WDigest/NTLM/Kerberos, Defender (real-time, signatures, tamper protection, cloud, PUA, network protection,
  ASR rules), SmartScreen, AutoRun, HVCI/VBS, Secure Boot, TPM, BitLocker, SChannel/TLS, firewall profiles,
  BitLocker recovery key escrow, SMBv1/signing, LLMNR/mDNS/NetBIOS, Netlogon secure channel, LDAP client signing,
  PrintNightmare/Point and Print, application allowlisting (WDAC/AppLocker), Defender for Endpoint, log forwarding
  (WEF or log agent), unquoted and writable service paths, RDP/SMB/WinRM firewall scope, RDP + NLA, WinRM, Remote
  Assistance, advanced audit policy, event log sizes, PowerShell logging, PowerShell 2.0, time sync, Windows Update,
  OS end-of-life, patch age, services and more.
- **Linux coverage** (CIS Benchmark based; Ubuntu, Debian, RHEL family, SUSE, Fedora, Amazon Linux): kernel
  modules and mount options, kernel/network sysctl hardening, host firewall (ufw/firewalld/nftables/iptables),
  OpenSSH server, PAM password and lockout policy, accounts, sudo, file permissions, auditd rules, journald/rsyslog,
  unneeded services, distribution end-of-life, pending security updates, automatic updates, package signatures,
  AppArmor/SELinux, EDR, file integrity monitoring, LUKS and time sync.
- **macOS coverage** (CIS Apple macOS Benchmark based): FileVault, Gatekeeper, SIP, application firewall, MDM
  enrollment, software update settings and pending updates, macOS end-of-life, XProtect, password policy,
  login window, screen lock, sharing services, Remote Login/SSH, security auditing and sudo.
- **Application modules**: Microsoft Edge, Google Chrome, Mozilla Firefox, Microsoft 365 Apps/Office
  (macros, Protected View, DDE, trusted locations for Word/Excel/PowerPoint/Outlook), Adobe Acrobat Reader and an
  end-of-life / known-vulnerable software scanner. Applications that are not installed are marked N/A.
- **Server software modules** (run only when the software is installed): Active Directory Domain Services
  (LDAP signing/channel binding, Zerologon, delegation, Kerberoasting incl. RC4-only accounts, AS-REP roasting, krbtgt,
  LAPS, GPP passwords in SYSVOL, anonymous LDAP, Certifried mapping ...), AD Certificate
  Services (ESC1/6/8/9/11/16), DNS Server, DHCP Server, IIS (CIS IIS 10 benchmark), File and Storage Services, Remote
  Desktop Services, WSUS, Microsoft SQL Server (CIS SQL Server benchmark, registry and read-only T-SQL), Exchange
  Server, Veeam Backup & Replication, Rubrik and OpenSSH Server on Windows; on Linux nginx (CIS NGINX benchmark), HAProxy, Apache HTTP
  Server (CIS Apache benchmark), Tomcat, JBoss/WildFly, PostgreSQL, MySQL, MariaDB, Redis/Valkey, MongoDB,
  Elasticsearch, OpenSearch, NFS server, Samba, BIND, Postfix, Docker (CIS Docker benchmark), Podman, Kubernetes nodes
  (CIS Kubernetes benchmark, kubeadm layout), KVM/libvirt, Proxmox VE, Prometheus, Grafana, Zabbix agent and server,
  Ansible, GitLab, Jenkins, Gitea, Node.js, Java and PHP (configuration files: TLS, authentication, exposure,
  logging and file permissions).
- **Microsoft 365, Entra ID and Azure** (`tenant` command, CIS Microsoft 365 and CIS Azure Foundations based): the
  tenant is read over Microsoft Graph, Azure Resource Manager, the Exchange Online admin API and public DNS (GET only,
  no modules, PowerShell 5.1 or 7 on any OS) and reported like a computer, so it appears next to the computers in the
  fleet report. Entra ID settings, Conditional Access (MFA, legacy authentication, risk, device code flow),
  privileged roles, MFA registration, inactive accounts, app secrets, Secure Score, Exchange Online (SMTP AUTH,
  auditing, forwarding, DKIM, SPF, DMARC, malware filter), SharePoint/OneDrive sharing, Intune compliance and Azure
  (storage, NSGs, Defender for Cloud, Key Vault, SQL, App Service, owners, activity log). Certificate, client secret,
  device code or ready-made token sign-in. See [docs/M365-AZURE.md](docs/M365-AZURE.md) (Swedish).
- **Profiles**: `baseline`, `high` and `iso27002` (default: everything plus manual controls). Profiles carry
  parameters such as minimum password length, so thresholds are changed without touching checks.
- **Reports**: console, JSON, CSV, SARIF 2.1.0 and a self-contained interactive HTML file (filter by status,
  severity, ISO theme/control, category and application; free-text search; expandable details; ISO control view;
  CSV export of the filtered view; light/dark mode; print-friendly).
- **Fleet scanning**: scan hundreds of servers and clients over PowerShell remoting or SSH (`remote`), or let
  computers scan themselves (scheduled task via GPO/Intune/SCCM; launchd, systemd timer or cron via Jamf, Intune
  or Ansible) and deliver to a file share or Azure Blob (`merge`).
  One fleet report shows every computer, the most common findings and ISO 27002 status across the estate.
  See [docs/REMOTE-SCANNING.md](docs/REMOTE-SCANNING.md) and [docs/MAC-LINUX.md](docs/MAC-LINUX.md) (Swedish).
- **SBOM**: `sbom` is a step of its own that writes a software bill of materials of the computer (operating
  system and every installed program/package) as CycloneDX 1.6 JSON and/or SPDX 2.3 JSON, with Package URLs for
  Linux packages (deb, rpm, apk, alpm). Also for whole fleets (`remote --format ...,cyclonedx`, scheduled
  self-scans). See [docs/SBOM.md](docs/SBOM.md) (Swedish).
- **CCCP Server**: send reports and SBOMs to [CCCP Server](https://github.com/clbi/CCCP-Server) over HTTPS for
  history, dashboards, vulnerabilities and patch priority (`--server` on `scan`, `sbom` and `tenant`, the `upload`
  command and scheduled self-scans). Each computer registers once with the server's enrollment token and gets its
  own revocable upload key. Reports carry a stable machine id (SMBIOS UUID, IOPlatformUUID, /etc/machine-id, tenant
  id). See [docs/CCCP-SERVER.md](docs/CCCP-SERVER.md) (Swedish).
- **Read-only by default**. Remediation only with `--remediate` (dry run) and `--remediate --apply`, which asks
  for confirmation and saves previous values to a rollback file.
- **Nothing to install on Macs and Linux computers**: they are scanned by a POSIX sh + awk engine
  (`unix/wincompliance.sh`) that reads the same checks and writes the same results, using only what every macOS
  and Linux system already has (tested with mawk, gawk, busybox and the macOS awk).
- **Testable**: all system access goes through a provider (PowerShell on Windows, `unix/lib/provider.awk` on macOS
  and Linux). JSON machine descriptions in `tests/fixtures` let the engines and every check run in tests on any OS.

## Requirements

- Windows 10/11 or Windows Server 2019+: nothing to install. The built-in Windows PowerShell 5.1 (`powershell.exe`)
  is enough; PowerShell 7.2+ (`pwsh`) works too
- macOS 11+ and Linux: nothing beyond the base system (`sh` and `awk`). PowerShell (5.1 on Windows, or 7 on any OS) is
  only needed on the computer that runs `remote`, `merge` or `package`
- Run as administrator / root for full coverage (security policy, audit policy, BitLocker, TPM, `/etc/shadow`,
  `sshd -T` ...). Without elevation those checks are reported as *Skipped*.

## Quick start

With the one-line installer, `wincompliance <command>` replaces `powershell.exe ... -File .\wincompliance.ps1 <command>`
(Windows) and `sh unix/wincompliance.sh <command>` (macOS/Linux) in the examples below.

```powershell
git clone https://github.com/clbi/ComplianceCheckerCrossPlatform-CCCP.git
cd ComplianceCheckerCrossPlatform-CCCP

# Full ISO 27002 scan, console output + interactive HTML report in .\reports
# (built-in Windows PowerShell 5.1; -ExecutionPolicy Bypass because the default policy blocks scripts)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\wincompliance.ps1 scan

# The same with PowerShell 7, if installed (all examples below work with either)
pwsh -File .\wincompliance.ps1 scan

# Baseline profile, all report formats
pwsh -File .\wincompliance.ps1 scan --profile baseline --format all --output C:\Reports

# Only browsers, no OS checks
pwsh -File .\wincompliance.ps1 scan --app chrome,edge,firefox --skip-os

# macOS or Linux (as root for full coverage; no PowerShell needed)
sudo sh unix/wincompliance.sh scan --profile baseline

# Only the checks for some ISO controls, high severity and above
pwsh -File .\wincompliance.ps1 scan --control 8.5,8.7 --severity High

# Software bill of materials (SBOM) of this computer, CycloneDX and SPDX (a separate step from the scan)
pwsh -File .\wincompliance.ps1 sbom --format cyclonedx,spdx --output C:\Reports
sudo sh unix/wincompliance.sh sbom --format all

# Try it without Windows: offline scan of a machine description
pwsh -File ./wincompliance.ps1 scan --data tests/fixtures/weak.json --format console,html

# Microsoft 365 / Entra ID / Azure tenant (read-only, over the APIs); interactive sign-in or an app registration
pwsh -File ./wincompliance.ps1 tenant --tenant contoso.onmicrosoft.com --device-code
pwsh -File ./wincompliance.ps1 tenant --tenant contoso.onmicrosoft.com --client-id <appId> --certificate <thumbprint|file.pfx>
pwsh -File ./wincompliance.ps1 tenant --data tests/fixtures/tenant-weak.json --format console,html
```

### Commands

| Command | Description |
|---|---|
| `scan` | Run a scan (default command) |
| `list` | List checks; honours `--profile`, `--app`, `--control`, `--category`, `--severity`, `--json` |
| `apps` | List application modules (`--detect` shows which are installed) |
| `profiles` | List profiles |
| `controls` | List the 93 ISO/IEC 27002:2022 controls, how they are assessed and how many checks map to each |
| `tenant` | Scan a Microsoft 365 / Entra ID / Azure tenant over its APIs (`--tenant`, `--client-id`, `--certificate`, `--client-secret-env`, `--device-code`, `--subscriptions`) |
| `sbom` | Write an SBOM of this computer: CycloneDX 1.6 (default) and/or SPDX 2.3 JSON (`--format cyclonedx,spdx`, `--output`, `--name`) |
| `upload` | Send reports and SBOMs (files or folders) to CCCP Server (`--server`, `--enrollment-token`, `--key-file`); `scan`, `sbom` and `tenant` take `--server` too (`scan --sbom` also sends an SBOM) |
| `targets` | Build the computer list for `remote`/`merge` (`servers.txt`) from Active Directory: enabled, recently active servers and/or clients, filtered by OU, platform and OS; no RSAT needed (`--kind`, `--platform`, `--active-days`, `--ad-searchbase`, `--os`, `--exclude` ...) |
| `remote` | Scan many computers over WinRM and build a fleet report (`--computers`, `--ad-searchbase`, `--throttle`, `--credential` ...) |
| `merge` | Build a fleet report from collected results (`--input <dirs>`, `--computers`, `--max-age`) |
| `package` | Create a .zip of the tool for file shares, GPO and Intune |
| `deploy-pwsh` | Optional: install PowerShell 7 (.msi or portable .zip) on remote computers (scans work without it) |
| `help`, `version` | |

### Scan options

| Option | Description |
|---|---|
| `-p, --profile <name\|file>` | `baseline`, `high`, `iso27002` (default) or a path to a profile JSON |
| `-a, --app <names>` | Only these application modules (comma separated, wildcards). `none` = no apps |
| `--skip-os` | Skip operating system checks |
| `-c, --check <ids>` | Only these check ids (wildcards, e.g. `WC-NET-*`) |
| `--control <ids>` | Only checks mapped to these ISO 27002 controls |
| `--category <names>` | Only these categories |
| `-s, --severity <level>` | Minimum severity (Info, Low, Medium, High, Critical) |
| `-f, --format <list>` | `console,json,csv,html,sarif` or `all` (default `console,html`) |
| `-o, --output <dir>` / `--name <base>` | Where to write reports and the file base name |
| `--fail-on <level>` | Lowest failed severity that gives exit code 1 (default `Low`) |
| `--show-passed`, `-q/--quiet`, `--no-color` | Console output control |
| `--no-manual` | Leave out the manual ISO 27002 items |
| `--checks-path <dirs>` | Extra content folders (see *Plugins* below) |
| `--data <file.json>` | Offline scan against a machine description instead of the local computer |
| `--remediate [--apply] [--yes]` | Dry-run / apply automatic remediation for failed checks |

### Exit codes

| Code | Meaning |
|---|---|
| 0 | No failed checks at or above `--fail-on` |
| 1 | One or more failed checks at or above `--fail-on` |
| 2 | Usage or tool error, or checks that could not be evaluated (and no failures) |
| 3 | The scan ran, but the report did not reach CCCP Server (`--server`, `upload`); it stays on disk |

### Using the module directly

```powershell
Import-Module .\WinCompliance.psd1
$result = Invoke-WCScan -ProfileName high -App office
$result.Results | Where-Object Status -eq 'Fail' | Sort-Object Severity
$result | Export-WCReport -Format html,sarif -OutputDirectory .\reports
Get-WCCheck | Where-Object { $_.references.iso27002 -contains '8.24' }
```

### Scanning many computers

```powershell
# Build the computer list from Active Directory (ADSI, no RSAT needed; on a domain-joined Windows computer):
# enabled Windows servers that were active during the last 90 days -> servers.txt
pwsh -File .\wincompliance.ps1 targets --kind servers --output servers.txt
# Clients in one OU active in the last 30 days, without test machines; Linux and Macs in a separate list (SSH)
pwsh -File .\wincompliance.ps1 targets --kind clients --active-days 30 --ad-searchbase "OU=Clients,DC=corp,DC=example" --exclude "TEST*" --output clients.txt
pwsh -File .\wincompliance.ps1 targets --platform linux,macos --output unix.txt

# Push over WinRM: 32 computers at a time, one report per computer plus fleet-report.html
pwsh -File .\wincompliance.ps1 remote --computers servers.txt --profile baseline

# macOS and Linux over SSH (key-based login; nothing is installed on the targets)
pwsh -File ./wincompliance.ps1 remote --transport ssh --computers linux.txt --ssh-user wcaudit --sudo

# Computers that scan themselves (scheduled task as SYSTEM) and deliver to a share
.\deploy\Register-WCScheduledScan.ps1 -ToolPath \\srv\WinCompliance$\tool\wincompliance-tool.zip -ResultPath \\srv\WinCompliance$\results
pwsh -File .\wincompliance.ps1 merge --input \\srv\WinCompliance$\results --computers clients.txt --max-age 14

# Macs and Linux computers that scan themselves (launchd / systemd timer / cron) and deliver to the same place
sudo sh deploy/register-wincompliance-scan.sh --tool ./wincompliance-tool.tar.gz --result-path /mnt/wincompliance/results

# ... or send every report and SBOM to CCCP Server (the token is only needed the first time; see docs/CCCP-SERVER.md)
.\deploy\Register-WCScheduledScan.ps1 -ToolPath \\srv\WinCompliance$\tool\wincompliance-tool.zip -ServerUrl https://cccp.example.com -EnrollmentToken $token -Format json,cyclonedx

# Also collect an SBOM of every computer (hosts/<computer>.cdx.json / .spdx.json)
pwsh -File .\wincompliance.ps1 remote --computers servers.txt --format json,html,cyclonedx,spdx
```

Windows targets only need WinRM (for `remote`): the scan runs in their built-in Windows PowerShell 5.1, or in
PowerShell 7 when it is installed. Full guide, including
permissions, Intune, Azure Blob upload, security and troubleshooting: [docs/REMOTE-SCANNING.md](docs/REMOTE-SCANNING.md).
SSH scans need only the OpenSSH client on the controller (any OS) and an SSH server on the targets; see
[docs/MAC-LINUX.md](docs/MAC-LINUX.md) for SSH, launchd, systemd, cron, Ansible and Jamf/Intune.

## Result statuses

| Status | Meaning |
|---|---|
| Pass / Fail | The setting is / is not compliant |
| Error | The check could not be evaluated (message says why) |
| Skipped | Needs an elevated session, or (tenant) the scan account lacks a permission, licence or token for the API |
| N/A | Not applicable (wrong platform, application not installed, feature not in use – e.g. RDP checks when RDP is off) |
| Manual | ISO 27002 control (or part of one) that needs documented evidence outside this tool |

## ISO/IEC 27002:2022 mapping

`data/iso27002-2022.json` lists all 93 controls with an assessment type:

- **technical** (7 controls, e.g. 8.5, 8.7, 8.24) – fully covered by automated checks;
- **partial** (26 controls, e.g. 5.17, 7.10, 8.8, 8.13) – automated checks plus a manual item for the organisational part;
- **organisational** (60 controls) – reported as manual items with guidance on what evidence to look for.

The HTML report's *ISO 27002 controls* tab shows each control as Compliant, Partially compliant, Non-compliant,
Manual or Not assessed. Control titles follow the standard; the guidance texts are WinCompliance's own summaries.
`wincompliance.ps1 controls` prints the mapping. Every check must map to at least one control (the test suite
enforces this).

## Architecture

```
wincompliance.ps1            CLI (argument parsing, exit codes)
WinCompliance.psd1/.psm1     Module
src/Core/                    Engine, catalogue loader, operators, remediation
src/TestTypes/               Data-driven test types: registry, registryKey, secpol, privilege, auditpol,
                             service, feature, firewall, defender, cim, eventlog, software, file, os,
                             configValue, fileLine, xmlValue, jsonValue, ldap, graph, exo, all, any, not
src/Providers/               WindowsProvider (the only code that touches the system), TenantProvider (Microsoft 365 /
                             Azure REST APIs, read-only) and MockProvider
unix/wincompliance.sh        macOS / Linux engine in POSIX sh + awk (no PowerShell): unix/lib/ has the JSON reader,
                             operators, provider, test types (sysctl, configValue, fileLine, filePermission,
                             kernelModule, mount, sshd, preference, browserPolicy, command, package, service,
                             script, shell ...), engine and reports; remote-scan.sh is run by SSH scans
src/Reporters/               console, json, csv, sarif, html (+ templates/report.html, templates/fleet.html),
                             Sbom.ps1 (CycloneDX / SPDX SBOM of Windows; unix/lib/sbom.awk on macOS and Linux)
src/Fleet/                   Remote scans (WinRM, SSH), target lists, tool package, fleet summary and merge;
                             Server.ps1 sends reports and SBOMs to CCCP Server (unix/lib/upload.sh on macOS/Linux)
deploy/                      Invoke-WCHostScan.ps1 (runs on each target, PS 5.1 compatible),
                             Register-WCScheduledScan.ps1 (scheduled self-scan for GPO/Intune),
                             register-wincompliance-scan.sh + wincompliance-host-scan.sh (launchd/systemd/cron,
                             POSIX sh) and ansible/
checks/os/, checks/linux/,   Data-driven checks per OS family, grouped by area (the folder sets the "os" field);
  checks/macos/,             checks/tenant/ holds the Entra ID checks of a Microsoft 365 tenant
  checks/tenant/
checks/*/scripts/            Script checks for logic that does not fit a data test (.ps1 on Windows, .awk with
                             JSON metadata on macOS/Linux)
apps/<name>/app.json         Application module: detection + version rule
apps/<name>/checks/*         Application checks (JSON or .ps1)
profiles/*.json              Scan profiles and their parameters
data/                        ISO 27002 catalogue, Windows / macOS / Linux lifecycle, software lifecycle rules
tests/                       Pester tests, sh tests for unix/ (tests/unix) and fixtures (hardened/weak machine
                             descriptions per OS)
```

## Adding checks and applications

**Adding a check or an application is adding a file.** See [docs/ADDING-CHECKS.md](docs/ADDING-CHECKS.md) for the
full schema. In short:

```json
{
  "defaults": { "category": "Network security" },
  "checks": [
    {
      "id": "WC-NET-100",
      "title": "LLMNR is disabled",
      "severity": "Medium",
      "level": "baseline",
      "description": "Checks \"Turn off multicast name resolution\".",
      "rationale": "LLMNR can be spoofed to capture NTLM hashes.",
      "remediation": { "text": "GPO: Network > DNS Client > Turn off multicast name resolution = Enabled." },
      "references": { "iso27002": ["8.20"], "cisControls": ["4.8"], "nist": ["SC-20"] },
      "test": { "type": "registry", "path": "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient",
                "name": "EnableMulticast", "operator": "eq", "expected": 0 }
    }
  ]
}
```

Drop it in `checks/os/` (or in `apps/<name>/checks/`), run `wincompliance.ps1 list --check WC-NET-100` and
`Invoke-Pester ./tests` – the catalogue tests validate the new check automatically.

To keep your own checks outside this repository, put them in a folder with the same layout (`checks/`, `apps/`,
`profiles/`, `data/`) and pass `--checks-path <folder>` or set `WINCOMPLIANCE_PATH`.

## Testing

```powershell
Install-Module Pester -MinimumVersion 5.5 -Scope CurrentUser
Invoke-Pester ./tests -ExcludeTag Integration      # unit tests, any OS (mock provider)
Invoke-Pester ./tests -Tag Integration             # live scan, Windows only (elevated)
sh tests/unix/run-tests.sh                         # macOS/Linux engine (WC_AWK=gawk|mawk|"busybox awk" ...)
```

GitHub Actions runs the unit tests on Windows, Linux and macOS, the integration tests plus a full scan (all report
formats uploaded as a build artifact) on `windows-latest`, the macOS/Linux engine tests with mawk, gawk, busybox
awk, BWK awk and the macOS awk and inside Debian 11, Ubuntu 22.04/24.04, Alpine, Rocky Linux 9 and openSUSE
containers, and a live root scan with sh, an SSH fleet scan of localhost and the scheduled self-scan on
`ubuntu-latest` and `macos-latest`.

## Keeping data current

- `data/os-lifecycle.json` – Windows end-of-servicing dates (verify at https://learn.microsoft.com/lifecycle).
- `data/unix-lifecycle.json` – macOS and Linux distribution end-of-life dates (Apple publishes no dates; the macOS
  rows are estimates based on Apple patching the three newest major versions and are marked as such).
- `data/software-lifecycle.json` – end-of-life products and minimum secure versions; review at least quarterly
  and add the software used in your organisation.

## Limitations

- Office policies are per user; the checks read the account that runs the scan (HKCU).
- Firefox policies are read from the registry (GPO); `policies.json` is not evaluated.
- Third-party anti-malware: Defender-specific checks are N/A when Defender runs in passive mode; WC-MAL-001 checks
  Windows Security Center for an active product.
- Extended Security Updates (ESU) are not detected; exclude `WC-UPD-001` in a profile if you have ESU.
- Domain-wide settings (e.g. domain password policy) are evaluated as they apply to the scanned machine.
- macOS and Linux are audit-only: `--remediate` acts on Windows checks only.
