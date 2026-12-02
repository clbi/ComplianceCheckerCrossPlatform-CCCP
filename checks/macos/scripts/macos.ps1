# Script checks for macOS: release lifecycle, pending updates, XProtect, password policy, administrators
# and file permissions.

@{
    Id          = 'WC-MAC-UPD-001'
    Title       = 'macOS release is still supported by Apple'
    Severity    = 'Critical'
    Category    = 'System configuration and updates'
    Description = 'Compares the macOS major version with data/unix-lifecycle.json (Apple patches the latest three major releases).'
    Rationale   = 'Releases that no longer get security updates keep every new vulnerability open.'
    Remediation = 'Upgrade to a supported macOS release (System Settings > General > Software Update), or replace hardware that cannot run one.'
    References  = @{ Iso27002 = @('8.8', '8.19'); CisControls = @('2.2', '7.3'); Nist = @('SA-22', 'SI-2') }
    Test        = {
        param($Provider, $Context, $Check)
        $major = [int](([string]$Context.OS.Version -split '\.')[0])
        $rel = @((Get-WCDataFile 'unix-lifecycle.json').macos) | Where-Object { [int]$_.major -eq $major } | Select-Object -First 1
        if (-not $rel) { return New-WCTestResult -Status Fail -Actual "macOS $($Context.OS.Version)" -Expected 'a supported release' -Message "macOS $major is not in the lifecycle table: it is either too old or newer than the table (update data/unix-lifecycle.json)" }
        $end = [datetime]::Parse([string]$rel.end, [Globalization.CultureInfo]::InvariantCulture)
        $days = [int]($end - $Context.Now).TotalDays
        $est = if ($rel.estimated) { ' (estimated)' } else { '' }
        if ($days -lt 0) { return New-WCTestResult -Status Fail -Actual $rel.name -Expected 'supported' -Message "$($rel.name) stopped receiving security updates around $($end.ToString('yyyy-MM-dd'))$est" }
        New-WCTestResult -Status Pass -Actual "$($rel.name) $($Context.OS.Version)" -Expected 'supported' -Message "$($rel.name) is supported until about $($end.ToString('yyyy-MM-dd'))$est"
    }
}

@{
    Id          = 'WC-MAC-UPD-007'
    Title       = 'No macOS updates are waiting and the last check is recent'
    Severity    = 'High'
    Category    = 'System configuration and updates'
    Description = 'Reads RecommendedUpdates and LastFullSuccessfulDate from com.apple.SoftwareUpdate (the result of the last background check; nothing is downloaded).'
    Rationale   = 'Published security fixes are quickly turned into exploits.'
    Remediation = 'Install the pending updates (System Settings > General > Software Update or "softwareupdate -ia") and make sure automatic checks work.'
    References  = @{ Iso27002 = @('8.8'); CisControls = @('7.3', '7.4'); Nist = @('SI-2') }
    Test        = {
        param($Provider, $Context, $Check)
        $maxAge = [int](Get-WCParameter $Context 'MaxPatchAgeDays' 35)
        $pending = @($Provider.GetPreference('com.apple.SoftwareUpdate', 'RecommendedUpdates') | Where-Object { $_ })
        if ($pending.Count) {
            $names = @($pending | ForEach-Object { $n = Get-WCValue $_ 'Display Name'; $v = Get-WCValue $_ 'Display Version'; "$n $v".Trim() })
            return New-WCTestResult -Status Fail -Actual $names -Expected 'no pending updates' -Message "Pending updates: $($names -join ', ')"
        }
        $last = $Provider.GetPreference('com.apple.SoftwareUpdate', 'LastFullSuccessfulDate')
        if (-not $last) { return New-WCTestResult -Status Fail -Actual '(never)' -Expected "checked within $maxAge days" -Message 'No successful software update check is recorded' }
        $when = [datetime]::Parse([string]$last, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal)
        $age = [int]($Context.Now.ToUniversalTime() - $when).TotalDays
        New-WCTestResult -Status $(if ($age -le $maxAge) { 'Pass' } else { 'Fail' }) -Actual "last check $age day(s) ago" -Expected "checked within $maxAge days" `
            -Message "No pending updates; last successful check $($when.ToString('yyyy-MM-dd')) ($age day(s) ago)"
    }
}

@{
    Id          = 'WC-MAC-MAL-001'
    Title       = 'XProtect malware definitions are current'
    Severity    = 'Medium'
    Category    = 'Malware protection'
    Description = 'Checks the date of the XProtect definitions bundle (updated by Apple every few weeks).'
    Rationale   = 'XProtect is the built-in anti-malware of macOS; old definitions miss recent malware.'
    Remediation = 'Turn on "Install Security Responses and system files" (WC-MAC-UPD-004) and run "sudo softwareupdate --background-critical" (or "xprotect update" on macOS 15).'
    References  = @{ Iso27002 = @('8.7'); CisControls = @('10.2'); Nist = @('SI-3(2)') }
    Test        = {
        param($Provider, $Context, $Check)
        $max = 60
        $paths = '/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist', '/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist'
        $i = $paths | ForEach-Object { $Provider.GetFileInfo($_) } | Where-Object { $_ } | Select-Object -First 1
        if (-not $i) { return New-WCTestResult -Status Fail -Actual '(missing)' -Expected 'XProtect present' -Message 'The XProtect bundle was not found' }
        $age = [int]($Context.Now - [datetime](Get-WCValue $i 'LastWriteTime')).TotalDays
        $ver = $Provider.GetPreference((Get-WCValue $i 'Path'), 'CFBundleShortVersionString')
        New-WCTestResult -Status $(if ($age -le $max) { 'Pass' } else { 'Fail' }) -Actual "version $ver, $age day(s) old" -Expected "<= $max days old" -Message "XProtect definitions version $ver were updated $age day(s) ago"
    }
}

@{
    Id          = 'WC-MAC-ACC-020'
    Title       = 'Minimum password length is enforced'
    Severity    = 'High'
    Category    = 'Accounts and password policy'
    Description = 'Checks the password policy (configuration profile minLength or pwpolicy) against the profile parameter MinPasswordLength.'
    Rationale   = 'Short passwords are guessed and cracked quickly.'
    Remediation = 'Deploy a Passcode configuration profile with minLength = 14 (or set it with "pwpolicy -setaccountpolicies").'
    References  = @{ Iso27002 = @('5.17', '8.5'); CisControls = @('5.2'); Nist = @('IA-5(1)') }
    Test        = {
        param($Provider, $Context, $Check)
        $min = [int](Get-WCParameter $Context 'MinPasswordLength' 14)
        $p = Get-WCMacPasswordPolicy $Provider
        if ($null -eq $p.MinLength) { return New-WCTestResult -Status Fail -Actual '(not set)' -Expected ">= $min" -Message 'No minimum password length is configured' }
        New-WCTestResult -Status $(if ($p.MinLength -ge $min) { 'Pass' } else { 'Fail' }) -Actual $p.MinLength -Expected ">= $min" -Message "Minimum password length $($p.MinLength) ($($p.Source -join ', '))"
    }
}

@{
    Id          = 'WC-MAC-ACC-021'
    Title       = 'Accounts are locked after repeated failed logins'
    Severity    = 'Medium'
    Category    = 'Accounts and password policy'
    Description = 'Checks maxFailedAttempts (configuration profile or pwpolicy) is between 1 and the profile parameter LockoutThreshold.'
    Rationale   = 'Without lockout, passwords can be guessed indefinitely.'
    Remediation = 'Deploy a Passcode configuration profile with maxFailedAttempts = 5 and minutesUntilFailedLoginReset = 15.'
    References  = @{ Iso27002 = @('8.5'); CisControls = @('4.10'); Nist = @('AC-7') }
    Test        = {
        param($Provider, $Context, $Check)
        $max = [int](Get-WCParameter $Context 'LockoutThreshold' 5)
        $p = Get-WCMacPasswordPolicy $Provider
        if ($null -eq $p.MaxFailedAttempts) { return New-WCTestResult -Status Fail -Actual '(not set)' -Expected "1..$max" -Message 'No account lockout is configured' }
        $ok = $p.MaxFailedAttempts -ge 1 -and $p.MaxFailedAttempts -le $max
        New-WCTestResult -Status $(if ($ok) { 'Pass' } else { 'Fail' }) -Actual $p.MaxFailedAttempts -Expected "1..$max" -Message "Accounts lock after $($p.MaxFailedAttempts) failed attempts"
    }
}

@{
    Id          = 'WC-MAC-ACC-022'
    Title       = 'Passwords expire within the maximum password age'
    Severity    = 'Low'
    Category    = 'Accounts and password policy'
    Description = 'Checks maxPINAgeInDays (configuration profile or pwpolicy) against the profile parameter MaxPasswordAgeDays.'
    Rationale   = 'Limits how long a leaked password can be used. (NIST SP 800-63B prefers change on compromise; adjust the profile if you follow it.)'
    Remediation = 'Deploy a Passcode configuration profile with maxPINAgeInDays = 365.'
    References  = @{ Iso27002 = @('5.17'); CisControls = @('5.2'); Nist = @('IA-5') }
    Level       = 'high'
    Test        = {
        param($Provider, $Context, $Check)
        $max = [int](Get-WCParameter $Context 'MaxPasswordAgeDays' 365)
        $p = Get-WCMacPasswordPolicy $Provider
        if ($null -eq $p.MaxAgeDays) { return New-WCTestResult -Status Fail -Actual '(not set)' -Expected "1..$max days" -Message 'Passwords never expire' }
        $ok = $p.MaxAgeDays -ge 1 -and $p.MaxAgeDays -le $max
        New-WCTestResult -Status $(if ($ok) { 'Pass' } else { 'Fail' }) -Actual $p.MaxAgeDays -Expected "1..$max days" -Message "Passwords expire after $($p.MaxAgeDays) days"
    }
}

@{
    Id          = 'WC-MAC-ACC-023'
    Title       = 'Password reuse is prevented'
    Severity    = 'Low'
    Category    = 'Accounts and password policy'
    Description = 'Checks pinHistory (configuration profile or pwpolicy) against the profile parameter PasswordHistory.'
    Rationale   = 'Without history users can switch back to a password that has leaked.'
    Remediation = 'Deploy a Passcode configuration profile with pinHistory = 24 (macOS allows at most 50).'
    References  = @{ Iso27002 = @('5.17'); CisControls = @('5.2'); Nist = @('IA-5(1)') }
    Level       = 'high'
    Test        = {
        param($Provider, $Context, $Check)
        $min = [int](Get-WCParameter $Context 'PasswordHistory' 24)
        $p = Get-WCMacPasswordPolicy $Provider
        if ($null -eq $p.History) { return New-WCTestResult -Status Fail -Actual '(not set)' -Expected ">= $min" -Message 'No password history is configured' }
        New-WCTestResult -Status $(if ($p.History -ge $min) { 'Pass' } else { 'Fail' }) -Actual $p.History -Expected ">= $min" -Message "Password history remembers $($p.History) password(s)"
    }
}

@{
    Id          = 'WC-MAC-ACC-024'
    Title       = 'The root account is disabled'
    Severity    = 'Medium'
    Category    = 'Accounts and password policy'
    Description = 'Checks that the root user has no AuthenticationAuthority (dscl . -read /Users/root).'
    Rationale   = 'An enabled root account is a shared, highly privileged login without personal accountability.'
    Remediation = 'Run "sudo dsenableroot -d" or Directory Utility > Edit > Disable Root User.'
    References  = @{ Iso27002 = @('8.2', '5.16'); CisControls = @('5.4'); Nist = @('AC-6', 'IA-2') }
    Test        = {
        param($Provider, $Context, $Check)
        $r = $Provider.RunCommand('dscl', [string[]]@('.', '-read', '/Users/root', 'AuthenticationAuthority'))
        if (-not $r) { return New-WCTestResult -Status Error -Message 'dscl is not available' }
        $text = (@($r.Output) + @($r.Error)) -join ' '
        $enabled = $r.ExitCode -eq 0 -and $text -match 'AuthenticationAuthority:\s*\S' -and $text -notmatch 'No such key'
        New-WCTestResult -Status $(if ($enabled) { 'Fail' } else { 'Pass' }) -Actual $(if ($enabled) { 'enabled' } else { 'disabled' }) -Expected 'disabled' -Message "The root account is $(if ($enabled) { 'enabled' } else { 'disabled' })"
    }
}

@{
    Id          = 'WC-MAC-ACC-025'
    Title       = 'Few accounts are administrators'
    Severity    = 'Medium'
    Category    = 'Accounts and password policy'
    Description = 'Counts the members of the admin group (profile MaxLocalAdmins).'
    Rationale   = 'Everyday work as an administrator lets malware change the whole system; keep admin accounts few and separate.'
    Remediation = 'Make everyday accounts Standard users (System Settings > Users & Groups) and use a separate admin account or a privilege management tool.'
    References  = @{ Iso27002 = @('8.2', '5.18'); CisControls = @('5.4'); Nist = @('AC-6(5)') }
    Test        = {
        param($Provider, $Context, $Check)
        $max = [int](Get-WCParameter $Context 'MaxLocalAdmins' 3)
        $r = $Provider.RunCommand('dscl', [string[]]@('.', '-read', '/Groups/admin', 'GroupMembership'))
        if (-not $r -or $r.ExitCode -ne 0) { return New-WCTestResult -Status Error -Message 'The admin group could not be read' }
        $members = @(((@($r.Output) -join ' ') -replace '^\s*GroupMembership:\s*', '') -split '\s+' | Where-Object { $_ -and $_ -ne 'root' })
        New-WCTestResult -Status $(if ($members.Count -le $max) { 'Pass' } else { 'Fail' }) -Actual $members.Count -Expected "<= $max" -Message "$($members.Count) administrator(s)$(if ($members.Count) { ": $($members -join ', ')" })"
    }
}

@{
    Id          = 'WC-MAC-FILE-001'
    Title       = 'Home folders are not readable by other users'
    Severity    = 'Medium'
    Category    = 'File permissions'
    Description = 'Checks the folders in /Users (except Shared and Guest) for mode 0711 or stricter.'
    Rationale   = 'Users must not be able to browse each other''s documents, keychains and keys.'
    Remediation = 'Run "sudo chmod -R og-rw /Users/<user>" (or chmod 700) for each listed folder.'
    References  = @{ Iso27002 = @('8.3', '5.15'); CisControls = @('3.3'); Nist = @('AC-3', 'AC-6') }
    Test        = {
        param($Provider, $Context, $Check)
        $homes = @($Provider.GetDirectoryEntries('/Users') | Where-Object { $_ -notin 'Shared', 'Guest', 'Deleted Users' -and -not $_.StartsWith('.') })
        $rows = foreach ($h in $homes) { $i = $Provider.GetFileInfo("/Users/$h"); if ($i -and (Get-WCValue $i 'Type') -eq 'Directory') { [pscustomobject]@{ Name = $h; Mode = Get-WCValue $i 'Mode' } } }
        $rows = @($rows)
        $bad = @($rows | Where-Object { -not (Test-WCOperator -Actual $_.Mode -Operator 'modeMax' -Expected '0711') })
        New-WCTestResult -Status $(if ($bad.Count) { 'Fail' } else { 'Pass' }) -Actual @($rows | ForEach-Object { "$($_.Name) $($_.Mode)" }) -Expected '0711 or stricter' `
            -Message $(if ($bad.Count) { "Readable home folders: $(@($bad | ForEach-Object { "$($_.Name) ($($_.Mode))" }) -join ', ')" } else { "$($rows.Count) home folder(s) are private" })
    }
}

@{
    Id          = 'WC-MAC-FILE-002'
    Title       = 'Applications are not world-writable'
    Severity    = 'Medium'
    Category    = 'File permissions'
    Description = 'Checks the applications in /Applications for world-writable bundles.'
    Rationale   = 'A world-writable application can be modified by any user or malware and is then run by others.'
    Remediation = 'Run "sudo chmod -R o-w /Applications/<app>.app" for each listed application.'
    References  = @{ Iso27002 = @('8.19', '8.3'); CisControls = @('2.5', '3.3'); Nist = @('CM-5', 'AC-3') }
    Test        = {
        param($Provider, $Context, $Check)
        $apps = @($Provider.GetDirectoryEntries('/Applications') | Where-Object { $_ -like '*.app' })
        $bad = @(foreach ($a in $apps) { $i = $Provider.GetFileInfo("/Applications/$a"); $m = ConvertTo-WCFileMode (Get-WCValue $i 'Mode'); if ($null -ne $m -and ($m -band 2)) { $a } })
        New-WCTestResult -Status $(if ($bad.Count) { 'Fail' } else { 'Pass' }) -Actual $(if ($bad.Count) { $bad } else { '(none)' }) -Expected '(none)' `
            -Message $(if ($bad.Count) { "World-writable applications: $($bad -join ', ')" } else { "$($apps.Count) application(s) checked" })
    }
}
