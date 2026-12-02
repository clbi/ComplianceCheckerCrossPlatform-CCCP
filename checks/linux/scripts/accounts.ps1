# Script checks: Linux accounts, password storage, umask, session timeout and administrators.

@{
    Id          = 'WC-LNX-ACC-020'
    Title       = 'No account has an empty password'
    Severity    = 'Critical'
    Category    = 'Accounts and password policy'
    Description = 'Checks /etc/shadow (and /etc/passwd) for accounts with an empty password field.'
    Rationale   = 'An account without a password can be used by anyone who can reach a login prompt.'
    Remediation = 'Lock the account ("passwd -l <user>") or set a password.'
    References  = @{ Iso27002 = @('5.17', '8.5'); CisControls = @('5.2'); Nist = @('IA-5') }
    RequiresAdmin = $true
    Test        = {
        param($Provider, $Context, $Check)
        $empty = @(Get-WCUnixShadow $Provider | Where-Object { $_.Hash -eq '' } | ForEach-Object Name) + @(Get-WCUnixAccount $Provider | Where-Object { $_.Password -eq '' } | ForEach-Object Name)
        $empty = @($empty | Select-Object -Unique)
        New-WCTestResult -Status $(if ($empty.Count) { 'Fail' } else { 'Pass' }) -Actual $(if ($empty.Count) { $empty } else { '(none)' }) -Expected '(none)' `
            -Message $(if ($empty.Count) { "Accounts without a password: $($empty -join ', ')" } else { 'Every account has a password or is locked' })
    }
}

@{
    Id          = 'WC-LNX-ACC-021'
    Title       = 'Only root has user id 0'
    Severity    = 'Critical'
    Category    = 'Accounts and password policy'
    Description = 'Checks /etc/passwd for accounts other than root with UID 0.'
    Rationale   = 'Extra UID 0 accounts are full administrators that are easy to overlook (a classic backdoor).'
    Remediation = 'Remove the account or give it a unique, non-zero UID.'
    References  = @{ Iso27002 = @('8.2', '5.16'); CisControls = @('5.4'); Nist = @('AC-6', 'IA-2') }
    Test        = {
        param($Provider, $Context, $Check)
        $zero = @(Get-WCUnixAccount $Provider | Where-Object { $_.Uid -eq 0 } | ForEach-Object Name)
        $extra = @($zero | Where-Object { $_ -ne 'root' })
        New-WCTestResult -Status $(if ($extra.Count) { 'Fail' } else { 'Pass' }) -Actual $zero -Expected 'root' -Message "UID 0 accounts: $($zero -join ', ')"
    }
}

@{
    Id          = 'WC-LNX-ACC-022'
    Title       = 'User and group ids and names are unique'
    Severity    = 'Medium'
    Category    = 'Accounts and password policy'
    Description = 'Checks /etc/passwd and /etc/group for duplicate UIDs, GIDs, user names and group names.'
    Rationale   = 'Shared ids mix up file ownership and audit trails: actions cannot be tied to one person.'
    Remediation = 'Give every account and group a unique id (usermod -u / groupmod -g) and fix file ownership.'
    References  = @{ Iso27002 = @('5.16', '8.15'); CisControls = @('5.1'); Nist = @('IA-2', 'AC-2') }
    Test        = {
        param($Provider, $Context, $Check)
        $users = @(Get-WCUnixAccount $Provider)
        $groups = @(@($Provider.GetFileContent('/etc/group')) | Where-Object { $_ -match '^[^#:]+:[^:]*:\d+:' } | ForEach-Object { $f = $_.Split(':'); [pscustomobject]@{ Name = $f[0]; Gid = $f[2] } })
        $dups = @()
        $dups += @($users | Group-Object Uid | Where-Object Count -GT 1 | ForEach-Object { "UID $($_.Name): $($_.Group.Name -join ', ')" })
        $dups += @($users | Group-Object Name | Where-Object Count -GT 1 | ForEach-Object { "user $($_.Name) x$($_.Count)" })
        $dups += @($groups | Group-Object Gid | Where-Object Count -GT 1 | ForEach-Object { "GID $($_.Name): $($_.Group.Name -join ', ')" })
        $dups += @($groups | Group-Object Name | Where-Object Count -GT 1 | ForEach-Object { "group $($_.Name) x$($_.Count)" })
        New-WCTestResult -Status $(if ($dups.Count) { 'Fail' } else { 'Pass' }) -Actual $(if ($dups.Count) { $dups } else { '(none)' }) -Expected '(no duplicates)' `
            -Message $(if ($dups.Count) { "Duplicates: $($dups -join '; ')" } else { "$($users.Count) users and $($groups.Count) groups, no duplicates" })
    }
}

@{
    Id          = 'WC-LNX-ACC-023'
    Title       = 'System accounts cannot log in'
    Severity    = 'Medium'
    Category    = 'Accounts and password policy'
    Description = 'Checks that accounts with a UID below UID_MIN (except root, sync, shutdown and halt) have nologin or false as shell.'
    Rationale   = 'Service accounts with a shell can be used interactively if their password or key leaks.'
    Remediation = 'Run "usermod -s $(command -v nologin) <account>" for each listed account.'
    References  = @{ Iso27002 = @('5.16', '8.2'); CisControls = @('5.3', '4.7'); Nist = @('AC-2', 'CM-6') }
    Test        = {
        param($Provider, $Context, $Check)
        $uidMin = [int64](Get-WCLoginDefsValue $Provider 'UID_MIN' 1000)
        $bad = @(Get-WCUnixAccount $Provider | Where-Object {
                $_.Uid -lt $uidMin -and $_.Name -notin 'root', 'sync', 'shutdown', 'halt' -and $_.Uid -ne 65534 -and
                $_.Shell -and $_.Shell -notmatch '/(nologin|false)$' } | ForEach-Object { "$($_.Name) ($($_.Shell))" })
        New-WCTestResult -Status $(if ($bad.Count) { 'Fail' } else { 'Pass' }) -Actual $(if ($bad.Count) { $bad } else { '(none)' }) -Expected 'nologin / false' `
            -Message $(if ($bad.Count) { "System accounts with a login shell: $($bad -join ', ')" } else { 'All system accounts use nologin or false' })
    }
}

@{
    Id          = 'WC-LNX-ACC-024'
    Title       = 'Default umask is 027 or stricter'
    Severity    = 'Low'
    Category    = 'Accounts and password policy'
    Description = 'Checks UMASK in /etc/login.defs and umask lines in /etc/profile, /etc/profile.d/*.sh and /etc/bash.bashrc (bashrc).'
    Rationale   = 'A permissive umask makes new files readable by every user on the system.'
    Remediation = 'Set "UMASK 027" in /etc/login.defs and "umask 027" in /etc/profile.d/50-umask.sh.'
    References  = @{ Iso27002 = @('8.3'); CisControls = @('3.3'); Nist = @('AC-3') }
    Level       = 'high'
    Test        = {
        param($Provider, $Context, $Check)
        $values = @()
        $ld = Get-WCLoginDefsValue $Provider 'UMASK' $null
        if ($ld) { $values += [pscustomobject]@{ Source = '/etc/login.defs'; Value = $ld } }
        $files = @('/etc/profile', '/etc/bash.bashrc', '/etc/bashrc') + @($Provider.GetDirectoryEntries('/etc/profile.d') | Where-Object { $_ -like '*.sh' } | ForEach-Object { "/etc/profile.d/$_" })
        foreach ($f in $files) { foreach ($l in @($Provider.GetFileContent($f))) { if ($l -match '^\s*umask\s+(\d{3,4})\b') { $values += [pscustomobject]@{ Source = $f; Value = $Matches[1] } } } }
        if (-not $values.Count) { return New-WCTestResult -Status Fail -Actual '(not set)' -Expected '027 or stricter' -Message 'No default umask is configured (the shell default 022 applies)' }
        $weak = @($values | Where-Object { $m = [Convert]::ToInt32($_.Value, 8); ($m -band 0x17) -ne 0x17 })   # 027 = group w, other rwx
        New-WCTestResult -Status $(if ($weak.Count) { 'Fail' } else { 'Pass' }) -Actual @($values | ForEach-Object { "$($_.Source): $($_.Value)" }) -Expected '027 or stricter' `
            -Message $(if ($weak.Count) { "Permissive umask in: $(@($weak | ForEach-Object { "$($_.Source) ($($_.Value))" }) -join ', ')" } else { 'The default umask is 027 or stricter' })
    }
}

@{
    Id          = 'WC-LNX-ACC-025'
    Title       = 'Idle shell sessions time out'
    Severity    = 'Low'
    Category    = 'Accounts and password policy'
    Description = 'Checks for TMOUT (1 .. profile InactivityTimeoutSeconds) in /etc/profile, /etc/profile.d/*.sh or /etc/bash.bashrc.'
    Rationale   = 'Unattended shells, especially root shells, can be taken over.'
    Remediation = 'Create /etc/profile.d/50-tmout.sh with "readonly TMOUT=900; export TMOUT".'
    References  = @{ Iso27002 = @('7.7', '8.1'); CisControls = @('4.3'); Nist = @('AC-12') }
    Test        = {
        param($Provider, $Context, $Check)
        $max = [int](Get-WCParameter $Context 'InactivityTimeoutSeconds' 900)
        $files = @('/etc/profile', '/etc/bash.bashrc', '/etc/bashrc') + @($Provider.GetDirectoryEntries('/etc/profile.d') | Where-Object { $_ -like '*.sh' } | ForEach-Object { "/etc/profile.d/$_" })
        $found = foreach ($f in $files) { foreach ($l in @($Provider.GetFileContent($f))) { if ($l -match '^\s*(readonly\s+|export\s+|declare\s+-[rx]+\s+|typeset\s+-[rx]+\s+)?TMOUT=(\d+)') { [pscustomobject]@{ File = $f; Value = [int]$Matches[2] } } } }
        $found = @($found)
        if (-not $found.Count) { return New-WCTestResult -Status Fail -Actual '(not set)' -Expected "1..$max seconds" -Message 'TMOUT is not set' }
        $ok = @($found | Where-Object { $_.Value -ge 1 -and $_.Value -le $max }).Count -eq $found.Count
        New-WCTestResult -Status $(if ($ok) { 'Pass' } else { 'Fail' }) -Actual @($found | ForEach-Object { "$($_.File): TMOUT=$($_.Value)" }) -Expected "1..$max seconds" -Message "TMOUT = $(@($found.Value) -join ', ')"
    }
}

@{
    Id          = 'WC-LNX-ACC-026'
    Title       = 'Existing passwords expire within the maximum password age'
    Severity    = 'Medium'
    Category    = 'Accounts and password policy'
    Description = 'Checks the maximum password age of every account with a password in /etc/shadow (profile MaxPasswordAgeDays).'
    Rationale   = 'login.defs only applies to new accounts; existing accounts keep the old setting.'
    Remediation = 'Run "chage --maxdays 365 <user>" for each listed account.'
    References  = @{ Iso27002 = @('5.17'); CisControls = @('5.2'); Nist = @('IA-5') }
    RequiresAdmin = $true
    Test        = {
        param($Provider, $Context, $Check)
        $max = [int](Get-WCParameter $Context 'MaxPasswordAgeDays' 365)
        $withPw = @(Get-WCUnixShadow $Provider | Where-Object { $_.Hash -and $_.Hash -notmatch '^[!*]' })
        $bad = @($withPw | Where-Object { $null -eq $_.MaxDays -or $_.MaxDays -gt $max -or $_.MaxDays -lt 1 } | ForEach-Object { "$($_.Name) ($(if ($null -eq $_.MaxDays) { 'none' } else { $_.MaxDays }))" })
        New-WCTestResult -Status $(if ($bad.Count) { 'Fail' } else { 'Pass' }) -Actual $(if ($bad.Count) { $bad } else { '(none)' }) -Expected "<= $max days" `
            -Message $(if ($bad.Count) { "Accounts with a longer or no maximum password age: $($bad -join ', ')" } else { "$($withPw.Count) account(s) with a password, all expire within $max days" })
    }
}

@{
    Id          = 'WC-LNX-ACC-027'
    Title       = 'Stored password hashes use strong algorithms'
    Severity    = 'High'
    Category    = 'Accounts and password policy'
    Description = 'Checks that no password in /etc/shadow uses DES or MD5 ($1$) hashing.'
    Rationale   = 'DES and MD5-crypt hashes are cracked in minutes once the shadow file leaks.'
    Remediation = 'Make sure ENCRYPT_METHOD is SHA512 or YESCRYPT and have the listed users change their password (passwd -e <user>).'
    References  = @{ Iso27002 = @('8.24', '5.17'); CisControls = @('3.11'); Nist = @('IA-5(1)') }
    RequiresAdmin = $true
    Test        = {
        param($Provider, $Context, $Check)
        $weak = @(Get-WCUnixShadow $Provider | Where-Object { $h = $_.Hash -replace '^!+', ''; $h -and $h -notmatch '^\*' -and ($h -match '^\$1\$' -or $h -notmatch '^\$') } | ForEach-Object Name)
        New-WCTestResult -Status $(if ($weak.Count) { 'Fail' } else { 'Pass' }) -Actual $(if ($weak.Count) { $weak } else { '(none)' }) -Expected 'SHA-512 / yescrypt' `
            -Message $(if ($weak.Count) { "Weak password hashes for: $($weak -join ', ')" } else { 'No DES or MD5 password hashes' })
    }
}

@{
    Id          = 'WC-LNX-ACC-028'
    Title       = 'Locked accounts stay locked long enough'
    Severity    = 'Low'
    Category    = 'Accounts and password policy'
    Description = 'Checks unlock_time in /etc/security/faillock.conf (0 = until an administrator unlocks, otherwise >= profile LockoutDurationMinutes).'
    Rationale   = 'A short lockout only slows password guessing down a little.'
    Remediation = 'Set "unlock_time = 900" (seconds) in /etc/security/faillock.conf.'
    References  = @{ Iso27002 = @('8.5'); CisControls = @('4.10'); Nist = @('AC-7') }
    Test        = {
        param($Provider, $Context, $Check)
        $min = 60 * [int](Get-WCParameter $Context 'LockoutDurationMinutes' 15)
        $lines = $Provider.GetFileContent('/etc/security/faillock.conf')
        $v = if ($lines) { Get-WCConfigValue -Lines $lines -Key 'unlock_time' -Separator '=' } else { $null }
        if ($null -eq $v) {
            $pam = foreach ($f in '/etc/pam.d/common-auth', '/etc/pam.d/system-auth') { foreach ($l in @($Provider.GetFileContent($f))) { if ($l -match 'pam_faillock\.so.*unlock_time=(\d+)') { $Matches[1] } } }
            $v = @($pam) | Select-Object -Last 1
        }
        if ($null -eq $v) { $v = 600 }   # pam_faillock default
        $ok = [int]$v -eq 0 -or [int]$v -ge $min
        New-WCTestResult -Status $(if ($ok) { 'Pass' } else { 'Fail' }) -Actual "$v seconds" -Expected "0 or >= $min seconds" -Message "unlock_time = $v seconds"
    }
}

@{
    Id          = 'WC-LNX-ACC-029'
    Title       = 'Password reuse is prevented'
    Severity    = 'Low'
    Category    = 'Accounts and password policy'
    Description = 'Checks remember in /etc/security/pwhistory.conf or on the pam_pwhistory / pam_unix line (>= profile PasswordHistory).'
    Rationale   = 'Without history users can switch back to a password that has leaked.'
    Remediation = 'Add "password requisite pam_pwhistory.so remember=24 use_authtok" before pam_unix in the PAM password stack, or set "remember = 24" in /etc/security/pwhistory.conf.'
    References  = @{ Iso27002 = @('5.17'); CisControls = @('5.2'); Nist = @('IA-5(1)') }
    Test        = {
        param($Provider, $Context, $Check)
        $min = [int](Get-WCParameter $Context 'PasswordHistory' 24)
        $v = $null
        $conf = $Provider.GetFileContent('/etc/security/pwhistory.conf')
        $pamOn = $false
        foreach ($f in '/etc/pam.d/common-password', '/etc/pam.d/system-auth', '/etc/pam.d/password-auth') {
            foreach ($l in @($Provider.GetFileContent($f))) {
                if ($l -match '^\s*#') { continue }
                if ($l -match 'pam_pwhistory\.so') { $pamOn = $true }
                if ($l -match 'pam_(pwhistory|unix)\.so.*\bremember=(\d+)') { $v = [int]$Matches[2]; $pamOn = $true }
            }
        }
        if ($null -eq $v -and $pamOn -and $conf) { $c = Get-WCConfigValue -Lines $conf -Key 'remember' -Separator '='; if ($null -ne $c) { $v = [int]$c } }
        if (-not $pamOn) { return New-WCTestResult -Status Fail -Actual '(not configured)' -Expected ">= $min" -Message 'Neither pam_pwhistory nor pam_unix remember= is configured' }
        if ($null -eq $v) { $v = 10 }   # pam_pwhistory default
        New-WCTestResult -Status $(if ($v -ge $min) { 'Pass' } else { 'Fail' }) -Actual $v -Expected ">= $min" -Message "Password history remembers $v password(s)"
    }
}

@{
    Id          = 'WC-LNX-ACC-030'
    Title       = 'The desktop locks the screen when idle'
    Severity    = 'Medium'
    Category    = 'Accounts and password policy'
    Description = 'Checks GNOME system settings (dconf databases in /etc/dconf/db) for lock-enabled=true and idle-delay between 1 and the profile inactivity limit. Not applicable without GNOME.'
    Rationale   = 'An unlocked, unattended desktop gives anyone nearby the user''s access.'
    Remediation = 'Create /etc/dconf/db/local.d/00-screensaver with [org/gnome/desktop/session] idle-delay=uint32 900 and [org/gnome/desktop/screensaver] lock-enabled=true lock-delay=uint32 0, lock the keys in /etc/dconf/db/local.d/locks and run "dconf update".'
    References  = @{ Iso27002 = @('7.7', '8.1'); CisControls = @('4.3'); Nist = @('AC-11') }
    Platforms   = @('Client')
    Test        = {
        param($Provider, $Context, $Check)
        if (-not (Get-WCInstalledPackage $Provider '^(gnome-shell|gdm3|gdm)$')) { return New-WCTestResult -Status NotApplicable -Message 'GNOME is not installed; check the screen lock of the desktop in use manually' }
        $max = [int](Get-WCParameter $Context 'InactivityTimeoutSeconds' 900)
        $idle = $null; $lock = $null
        foreach ($db in @($Provider.GetDirectoryEntries('/etc/dconf/db') | Where-Object { $_ -like '*.d' })) {
            foreach ($f in @($Provider.GetDirectoryEntries("/etc/dconf/db/$db") | Where-Object { $_ -ne 'locks' })) {
                foreach ($l in @($Provider.GetFileContent("/etc/dconf/db/$db/$f"))) {
                    if ($l -match '^\s*idle-delay\s*=\s*(uint32\s+)?(\d+)') { $idle = [int]$Matches[2] }
                    if ($l -match '^\s*lock-enabled\s*=\s*(true|false)') { $lock = $Matches[1] -eq 'true' }
                }
            }
        }
        $ok = $lock -eq $true -and $null -ne $idle -and $idle -ge 1 -and $idle -le $max
        New-WCTestResult -Status $(if ($ok) { 'Pass' } else { 'Fail' }) -Actual "idle-delay=$(if ($null -eq $idle) { '(not set)' } else { $idle }), lock-enabled=$(if ($null -eq $lock) { '(not set)' } else { $lock })" `
            -Expected "idle-delay 1..$max, lock-enabled=true" -Message "GNOME system settings: idle-delay $(if ($null -eq $idle) { 'not set' } else { "$idle s" }), lock-enabled $(if ($null -eq $lock) { 'not set' } else { $lock })"
    }
}

@{
    Id          = 'WC-LNX-PRIV-010'
    Title       = 'Few accounts have administrator (sudo) rights'
    Severity    = 'Medium'
    Category    = 'Privileged access'
    Description = 'Counts the members of the sudo, wheel and admin groups (profile MaxLocalAdmins).'
    Rationale   = 'Every administrator account is a path to full control; keep the number small and reviewed.'
    Remediation = 'Remove accounts that do not need administrator rights from the sudo/wheel/admin groups (gpasswd -d <user> sudo).'
    References  = @{ Iso27002 = @('8.2', '5.18'); CisControls = @('5.4'); Nist = @('AC-6(5)') }
    Test        = {
        param($Provider, $Context, $Check)
        $max = [int](Get-WCParameter $Context 'MaxLocalAdmins' 3)
        $members = @(foreach ($g in 'sudo', 'wheel', 'admin') { $m = Get-WCUnixGroupMember $Provider $g; if ($m) { $m } }) | Where-Object { $_ -and $_ -ne 'root' } | Select-Object -Unique
        $members = @($members)
        New-WCTestResult -Status $(if ($members.Count -le $max) { 'Pass' } else { 'Fail' }) -Actual $members.Count -Expected "<= $max" `
            -Message "$($members.Count) administrator(s)$(if ($members.Count) { ": $($members -join ', ')" })"
    }
}
