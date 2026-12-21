# Adding checks, applications, test types and report formats

WinCompliance is built so that extending it means adding files, not changing the engine.

| You want to add… | Add this file |
|---|---|
| An OS check | a JSON entry in `checks/os/<area>.json`, a new JSON file in `checks/os/`, or a `.ps1` script check in `checks/os/scripts/` |
| A Linux or macOS check | the same in `checks/linux/` or `checks/macos/` (the folder sets `os`); logic that does not fit JSON goes in an awk function or a sh script (section 5), never PowerShell |
| An application | `apps/<name>/app.json` + `apps/<name>/checks/*.json` (or `.ps1`) |
| A profile | `profiles/<name>.json` |
| A new kind of data test | Windows: a function `Invoke-WCTestType_<type>` in a new `src/TestTypes/<Name>.ps1`; macOS/Linux: a function `t_<type>(T)` in `unix/lib/types.awk` |
| A report format | a function `Export-WCReport_<format>` in `src/Reporters/` |
| Your own content outside the repo | a folder with `checks/`, `apps/`, `profiles/`, `data/` passed with `--checks-path` or `WINCOMPLIANCE_PATH` |

## 1. Check schema (JSON)

A JSON file contains one check object, an array of checks, or (recommended) a group:

```json
{
  "defaults": { "category": "Remote access", "references": { "cisControls": ["4.1"] } },
  "matrix": { "app": [ { "key": "word", "name": "Word" }, { "key": "excel", "name": "Excel" } ] },
  "checks": [ { ... }, { ... } ]
}
```

`defaults` are merged into every check (references are merged key by key). `matrix` (optional) expands every
check once per value; `{{app}}` or `{{app.key}}` placeholders are replaced anywhere in the check.

| Field | Required | Description |
|---|---|---|
| `id` | yes | Unique id, `WC-<AREA>-<NNN>` (application checks: `WC-<APP>-<NNN>`). A `matrix` check adds the value as a segment, e.g. `WC-OFF-{{app.name}}-001` gives `WC-OFF-Word-001`. The same id may be used once per operating system (see section 5) |
| `title` | yes | Short statement of the compliant state ("SMB client requires packet signing") |
| `severity` | | `Info`, `Low`, `Medium` (default), `High`, `Critical` |
| `level` | | `baseline` (default) or `high` (defence in depth, more likely to need a risk decision) |
| `category` | | Grouping in reports |
| `description` | yes* | What is checked |
| `rationale` | yes* | Why it matters |
| `remediation` | yes* | `{ "text": "...", "action": {...} }` or just a string. See *Remediation* |
| `references` | yes | `iso27002` (at least one control id from `data/iso27002-2022.json`), optional `cisControls`, `nist`, `other` |
| `os` | | Operating system families the check runs on: `Windows`, `macOS`, `Linux` (one or a list). Default: `Linux` for files under `checks/linux/`, `macOS` under `checks/macos/`, otherwise `Windows`. Checks for another family are left out of a scan entirely |
| `platforms` | | Any of `Client`, `Server`, `DomainController` (default: all) |
| `appliesTo` | | A test; if it does not pass, the check is N/A (e.g. RDP checks only when RDP is enabled) |
| `requiresAdmin` | | Overrides the automatic detection (secpol, privilege and auditpol tests need elevation) |
| `test` | yes | The test definition (below) |

\* enforced by the Pester catalogue tests.

Profile parameters can be referenced in `expected` as `"$param:Name"`; every profile must define them.

## 2. Test types

| type | Fields | Notes |
|---|---|---|
| `registry` | `path`, `name`, `operator`, `expected`, `onMissing` | Paths: `HKLM:\...`, `HKCU:\...`, `HKEY_LOCAL_MACHINE\...` |
| `registryKey` | `path`, `exists` (default true) | |
| `secpol` | `section` (default `System Access`), `key`, `operator`, `expected` | secedit export; `Registry Values` without the type prefix |
| `privilege` | `right`, `operator` (default `subsetOf`), `expected` (SIDs) | User rights; unassigned = empty list |
| `auditpol` | `guid`, `subcategory`, `expected` (`Success`, `Failure`, `SuccessAndFailure`) | Uses GUIDs, so it works on localised Windows |
| `service` | `name`, `property` (`StartType`/`Status`), `operator`, `expected`, `onMissing` | |
| `feature` | `name`, `operator`, `expected` (`Enabled`/`Disabled`/`Absent`) | Windows optional features |
| `firewall` | `profile` (`Domain`/`Private`/`Public`), `property`, `expected` | Effective (ActiveStore) policy |
| `defender` | `source` (`status`/`preference`), `property`, `expected` | N/A when Defender is unavailable or passive |
| `cim` | `namespace`, `class`, `filter`, `property`, `operator`, `expected`, `select` (`first`/`all`/`any`) | |
| `eventlog` | `log`, `property`, `operator`, `expected` | e.g. `MaximumSizeInBytes` |
| `software` | `namePattern`, `publisherPattern`, `versionOperator`, `version` | Pass when installed software matches |
| `file` | `path`, `exists` or `property`+`operator`+`expected` | Environment variables are expanded |
| `os` | `property`, `operator`, `expected` | `Build`, `EditionId`, `IsServer`, ... |
| `configValue` | `path` or `paths` (wildcards and `%VARIABLES%` allowed), `key`, `separator`, `section`, `operator`, `expected`, `onMissing` | `key value` / `key = value` files (sshd_config, my.ini, php.ini ...); `section` limits it to one INI section (`[mysqld]`); the last value wins |
| `fileLine` | `path`/`paths`, `pattern` (regex), `expected` (`true` = a line must match, `false` = no line may match), `onMissing` | Comment lines (`#`) are ignored unless `includeComments` |
| `xmlValue` | `path`/`paths`, `xpath` (XPath 1.0), `property` (`Count` = number of matching nodes), `operator`, `expected`, `onMissing` | IIS `applicationHost.config`, `web.config`, `machine.config`, Tomcat `server.xml` |
| `jsonValue` | `path`/`paths`, `name` (`/` for nested keys), `operator`, `expected`, `onMissing` | Docker `daemon.json` and other JSON configuration |
| `ldap` | `base` (`domain`, `configuration`, `schema` or a DN), `filter`, `scope` (`subtree`, `onelevel`, `base`), `property` (`Count` or an attribute), `list` (attribute shown for matches), `operator`, `expected` | Read-only Active Directory search (`apps/ad-ds`, `apps/ad-cs`) |
| `graph` | `api` (`graph` = Microsoft Graph v1.0 (default), `graphBeta`, `arm` = Azure Resource Manager), `path`, `where`, `select`, `property`, `operator`, `expected`, `onMissing` | Microsoft 365 / Entra ID / Azure tenant (`os: Tenant`). Collections are checked item by item: `select` = `all` (default), `any`, `first` or `count`; `where` (`{ "state": "enabled" }`) filters items first; `property` is a path (`defaultUserRolePermissions/allowedToCreateApps`, lists are flattened) |
| `exo` | `cmdlet` (`Get-*` only), `parameters`, `where`, `select`, `property`, `operator`, `expected` | Exchange Online cmdlet output, evaluated like `graph` |
| `all` / `any` | `tests: [...]` | All must pass / at least one must pass |
| `not` | `test: {...}` | Inverts pass/fail |

macOS and Linux test types (implemented in `unix/lib/types.awk`; macOS and Linux are scanned by the POSIX sh/awk
engine in `unix/`, which reads the same JSON):

| type | Fields | Notes |
|---|---|---|
| `sysctl` | `name`, `operator`, `expected`, `onMissing` | Linux `/proc/sys`, macOS `sysctl -n` |
| `configValue` | `path` or `paths` (wildcards in any segment, e.g. `/etc/postgresql/*/main/postgresql.conf`), `key`, `separator` (default `=` or whitespace), `section` (INI section), `operator`, `expected`, `onMissing` | `key value` / `key = value` files; comments ignored; the last value wins |
| `fileLine` | `path`/`paths`, `pattern` (regex), `expected` (`true` = a line must match, `false` = no line may match), `onMissing` | |
| `jsonValue` | `path`/`paths`, `name` (`/` for nested keys), `operator`, `expected`, `onMissing` | JSON configuration files (Docker `daemon.json` ...); the last file that sets the value wins |
| `filePermission` | `path`/`paths`, `maxMode` (e.g. `"0640"`), `owner`, `group` (list) | Fails when any file is looser than `maxMode`; missing files are N/A unless `onMissing` |
| `kernelModule` | `name` | Passes when the module is not loaded and cannot be loaded (`install <name> /bin/false` or not present) |
| `mount` | `target`, `options` (list) or `separate: true` | Not a separate mount: N/A (or Fail with `separate`) |
| `sshd` | `key` (lower case, as `sshd -T` prints it), `operator`, `expected` | Effective sshd configuration; N/A when OpenSSH server is not installed |
| `preference` | `domain` (or a plist path), `key` (dots for nested keys), `operator`, `expected`, `onMissing` | macOS: managed profile first, then `/Library/Preferences` |
| `browserPolicy` | `product` (`chrome`, `edge`, `firefox`), `name` (`/` for nested keys), `operator`, `expected`, `onMissing` | macOS configuration profiles; Linux managed policy JSON files |
| `command` | `command`, `arguments`, `property` (`Output` default, or `ExitCode`), `operator`, `expected`, `onMissing` | Runs a read-only command without a shell (`LC_ALL=C`); a missing command follows `onMissing` |
| `package` | `name` (regex), `installed` (default true) | dpkg, rpm, pacman or apk on Linux, /Applications on macOS |

The `service` test also works on Linux (systemd unit names such as `ssh.service`) and macOS (launchd labels such as
`com.openssh.sshd`) with the properties `Enabled`, `Active` and `InUse` (enabled or running).

**Operators:** `eq` (default), `ne`, `gt`, `ge`, `lt`, `le`, `in`, `notIn`, `between` (`[min,max]`), `contains`,
`notContains`, `subsetOf`, `match`, `notMatch` (regex), `empty`, `notEmpty`, `exists`, `notExists`,
`versionLt`, `versionLe`, `versionGt`, `versionGe`, `versionEq`, `modeMax` (file mode no looser than expected). Comparisons are case-insensitive; numeric strings
compare as numbers; `"True"`/`1` compare equal to `true`.

**onMissing:** what to report when the value is not set: `fail` (default), `pass` (the built-in default is
compliant), `notApplicable`, `error`. Use `pass` only when the built-in default really is the compliant value.

## 3. Script checks (.ps1)

When the logic does not fit a data test, write a script that returns one or more hashtables. The `Test`
scriptblock gets the provider, the context (OS info, profile parameters, `Now`) and the check, and returns
`New-WCTestResult` (or `$true`/`$false`):

```powershell
@{
    Id          = 'WC-ACC-099'
    Title       = 'No more than three local administrators'
    Severity    = 'Medium'
    Category    = 'Accounts and password policy'
    Description = '...'
    Rationale   = '...'
    Remediation = '...'
    References  = @{ Iso27002 = @('8.2'); CisControls = @('5.4'); Nist = @('AC-6(5)') }
    Platforms   = @('Client', 'Server')
    Test        = {
        param($Provider, $Context, $Check)
        $max = [int](Get-WCParameter $Context 'MaxLocalAdmins' 3)
        $members = @($Provider.GetLocalGroupMembers('S-1-5-32-544'))
        New-WCTestResult -Status $(if ($members.Count -le $max) { 'Pass' } else { 'Fail' }) `
            -Actual $members.Count -Expected "<= $max" -Message "$($members.Count) members"
    }
}
```

Rules for script checks:

- Read the system **only through `$Provider`** so the check can be unit tested with the mock provider.
  If you need something the provider does not offer, add a method to both `WindowsProvider.ps1` and
  `MockProvider.ps1`.
- Throwing is fine: the engine reports the check as *Error* with the exception message.
- Use `Get-WCDataFile '<name>.json'` to read data tables from `data/` (they can be overridden by a content path).
- Server software helpers (`src/Core/ServerApps.ps1`): `Get-WCSqlInstance`, `Get-WCSqlRegistryResult`,
  `Get-WCSqlConfigurationResult` and `Get-WCSqlQueryResult` evaluate a condition on every SQL Server instance
  (provider method `GetSqlServerInfo`: read-only T-SQL with Windows authentication); `Invoke-WCInstanceCheck`
  combines per-instance results for any multi-instance product; `Get-WCCertificateAuthorityResult` reads the
  active AD CS CA. Other provider methods for server software: `GetFileContent`, `ResolvePath`,
  `GetRegistryValues`, `SearchDirectory` (LDAP).

### Tenant script checks (Microsoft 365, Entra ID, Azure)

Checks for a tenant live in `checks/tenant/` (Entra ID) or in a module with `"os": ["Tenant"]` (`apps/exchange-online`,
`apps/sharepoint-online`, `apps/intune`, `apps/azure`); both default their checks to the `Tenant` family and platform.
The provider has three read methods: `$Provider.GetTenantData(api, path)` (collections come back as arrays, paging
is followed), `$Provider.InvokeExoCommand(cmdlet, parameters)` and `$Provider.ResolveDns(name, type)`. Helpers in
`src/Core/Tenant.ps1`: `Get-WCGraph`, `Get-WCExo`, `Get-WCAzureSubscription`, `Get-WCAzureResource` (one resource
type in every subscription), `Get-WCConditionalAccessPolicy` + `Test-WCCaPolicy`, `Get-WCPrivilegedRoleMember`,
`Get-WCMailDomain`, `Get-WCTenantProperty`/`Get-WCTenantList` (property paths), `ConvertTo-WCUtcDate` and
`New-WCOffenderResult` ("every X must ...": Pass, or Fail listing the offenders). A missing permission, licence or
token raises an exception that marks the check *Skipped*; throw your own with `New-WCStatusException`.
Tenant descriptions for tests are `tests/fixtures/tenant-hardened.json` (every tenant check passes) and
`tenant-weak.json` (every one fails): add data to both for a new check (`tests/Tenant.Tests.ps1`).

## 4. Applications

```
apps/notepadpp/
  app.json
  checks/policies.json
```

```json
{
  "name": "notepadpp",
  "displayName": "Notepad++",
  "vendor": "Notepad++ team",
  "description": "Notepad++ hardening",
  "detection": { "type": "software", "namePattern": "^Notepad\\+\\+" },
  "version":   { "type": "software", "namePattern": "^Notepad\\+\\+" }
}
```

- `detection` is any test; if it does not pass, all checks of the application are reported as N/A.
- `os` (optional, default `Windows`) lists the families the application exists on. Use `detectionByOS` and
  `versionByOS` (`{ "macOS": {...}, "Linux": {...} }`) when detection differs per OS; `detection`/`version` are the
  fallback. Give each check its own `os` when policies differ (see `apps/chrome/checks/policies-macos-linux.json`).
- `version` (optional) is shown in reports.
- Checks in `checks/` automatically get `app = <name>`; `--app notepadpp` selects them.

**Server software** is added the same way as any other application: one module per product with a detection test
that only passes when the software is installed (a service, a package, a registry key or a configuration file), so
nothing is reported on computers without it. Examples: `apps/iis` (XML configuration), `apps/sql-server` (registry,
CIM and T-SQL script checks), `apps/ad-ds` (LDAP queries), `apps/nginx` and `apps/postgresql` (Linux configuration files with
wildcard paths), `apps/rubrik` (Windows and Linux checks in one module).
Machine descriptions for them live in `tests/fixtures/server-*.json`, `dc-hardened.json` and
`linux-server-*.json`: the hardened ones must pass every check and the weak ones must fail every check
(`tests/ServerApps.Tests.ps1`, `tests/unix/run-tests.sh`).

## 5. macOS and Linux script checks (awk or sh)

macOS and Linux are scanned without PowerShell, so their script checks are written in awk (preferred: fast, and
it can be tested with machine descriptions) or as a small sh script. The metadata stays JSON.

**awk function.** `"test": { "type": "script", "function": "lnx_acc_099" }` in the JSON, and in an `.awk` file
anywhere under the same `checks/` (or `apps/<name>/checks/`) folder:

```awk
function script_lnx_acc_099(    max, mem, n, i, k, all) {
    max = int(param("MaxLocalAdmins", 3))
    n = group_members("sudo", mem)
    if (ERR != "") return                      # a read error makes the check "Error"
    for (i = 1; i <= n; i++) if (mem[i] != "root") all[++k] = mem[i]
    return res(k <= max ? "Pass" : "Fail", tv_n(k), tv_s("<= " max), k " administrator(s)")
}
```

- Return with `res(status, actual, expected, message)`. Values are tagged: `tv_s("text")`, `tv_n(42)`,
  `tv_b(1)`, `tv_slist(arr, n)` for a list, or `"z"` for none.
- Read the computer **only through the provider functions** (`p_lines`, `p_stat`, `p_dir_into`, `p_cmd`,
  `p_service`, `p_software`, `p_pref`, `p_sysctl` …) or the helpers in `unix/lib/api.awk` (`unix_accounts`,
  `unix_shadow`, `group_members`, `login_defs`, `packages_matching`, `active_services`, `linux_family`,
  `linux_firewall`, `mac_password_policy`, `data_json` …). Then the check also works with machine descriptions
  (`--data`), which is how it is tested.
- Regular expressions in JSON and in `re_match(text, pattern)` use the same .NET/Perl syntax as on Windows
  (`\s`, `\d`, `\b`, `{n,m}`, `(?:...)`) and match case-insensitively; they are translated to POSIX for awk.
- Keep to POSIX awk: no `gensub`, `asort`, `systime`, `strftime` or `**`. The tests run on mawk, gawk, busybox
  and the BWK awk that macOS uses.

**sh script.** `"test": { "type": "shell", "script": "probe.sh", "arguments": ["x"] }` runs `probe.sh` (path
relative to the JSON file) with `/bin/sh`. It prints `status: Pass|Fail|NotApplicable|Error|Skipped` and,
optionally, `actual: ...`, `expected: ...` and `message: ...` lines. Without a status line exit code 0 means
Pass, 1 Fail and anything else Error. In a machine description the output is taken from
`"commands": { "shell probe.sh x": "status: Pass" }`.

The same check id may exist once per operating system, e.g. a `.ps1` check with `OS = @('Windows')` and a JSON
check with `"os": ["macOS", "Linux"]` (see `apps/software-lifecycle/checks/`).

## 6. Profiles

```json
{
  "name": "kiosk",
  "description": "Shared kiosk PCs",
  "levels": ["baseline", "high"],
  "includeManualControls": false,
  "apps": ["edge", "software-lifecycle"],
  "excludeChecks": ["WC-ACC-022", "WC-SYS-013"],
  "includeChecks": [],
  "severityOverrides": { "WC-ACC-018": "High" },
  "parameters": { "MinPasswordLength": 14, "...": "copy all parameters from iso27002.json" }
}
```

## 7. Remediation

Automatic remediation is derived for simple tests (registry `eq`/`in`, auditpol, service `StartType = Disabled`).
Give an explicit action when the expected value is a range or a parameter, or set `"action": null` to disable it:

```json
"remediation": {
  "text": "GPO: ... = 900 seconds",
  "action": { "type": "registry", "path": "HKLM:\\...", "name": "InactivityTimeoutSecs", "value": 900, "valueType": "DWord" }
}
```

Supported action types: `registry` (`path`, `name`, `value`, `valueType`), `auditpol` (`guid`, `subcategory`,
`success`, `failure`), `service` (`name`, `startType`). Prefer GPO/Intune for fleet-wide fixes; local remediation
is meant for standalone machines and labs.

## 8. Tests for new content

The catalogue tests (`tests/Catalog.Tests.ps1`) validate every check automatically. For new logic:

- add the compliant value to `tests/fixtures/hardened.json` (the hardened machine must have zero failures), and
- add a non-compliant value to `tests/fixtures/weak.json` and the check id to the list in `tests/Engine.Tests.ps1`.
- macOS and Linux: add the values to `tests/fixtures/{linux,macos}-{hardened,weak}.json`, then run
  `sh tests/unix/run-tests.sh --update` and check the changes in `tests/unix/expected/*.tsv` (one line per check
  and fixture), and `sh tests/unix/run-tests.sh` to run all Unix tests (any awk: `WC_AWK=gawk sh tests/unix/run-tests.sh`).
