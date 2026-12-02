# Adding checks, applications, test types and report formats

WinCompliance is built so that extending it means adding files, not changing the engine.

| You want to add… | Add this file |
|---|---|
| An OS check | a JSON entry in `checks/os/<area>.json`, a new JSON file in `checks/os/`, or a `.ps1` script check in `checks/os/scripts/` |
| A Linux or macOS check | the same in `checks/linux/` or `checks/macos/` (the folder sets `os`) |
| An application | `apps/<name>/app.json` + `apps/<name>/checks/*.json` (or `.ps1`) |
| A profile | `profiles/<name>.json` |
| A new kind of data test | a function `Invoke-WCTestType_<type>` in a new `src/TestTypes/<Name>.ps1` |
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
| `id` | yes | Unique id, `WC-<AREA>-<NNN>` (application checks: `WC-<APP>-<NNN>`) |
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
| `all` / `any` | `tests: [...]` | All must pass / at least one must pass |
| `not` | `test: {...}` | Inverts pass/fail |

macOS and Linux test types:

| type | Fields | Notes |
|---|---|---|
| `sysctl` | `name`, `operator`, `expected`, `onMissing` | Linux `/proc/sys`, macOS `sysctl -n` |
| `configValue` | `path` or `paths` (wildcard in the last segment), `key`, `separator` (default `=` or whitespace), `operator`, `expected`, `onMissing` | `key value` / `key = value` files; comments ignored; the last value wins |
| `fileLine` | `path`/`paths`, `pattern` (regex), `expected` (`true` = a line must match, `false` = no line may match), `onMissing` | |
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

## 5. Profiles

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

## 6. Remediation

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

## 7. Tests for new content

The catalogue tests (`tests/Catalog.Tests.ps1`) validate every check automatically. For new logic:

- add the compliant value to `tests/fixtures/hardened.json` (the hardened machine must have zero failures), and
- add a non-compliant value to `tests/fixtures/weak.json` and the check id to the list in `tests/Engine.Tests.ps1`.
