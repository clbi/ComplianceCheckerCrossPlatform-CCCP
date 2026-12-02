# Script checks: Linux release lifecycle, security updates, package signing and disk space.

@{
    Id          = 'WC-LNX-UPD-001'
    Title       = 'Linux distribution release is still supported'
    Severity    = 'Critical'
    Category    = 'System configuration and updates'
    Description = 'Compares ID and VERSION_ID from /etc/os-release with the lifecycle table in data/unix-lifecycle.json.'
    Rationale   = 'Releases without security support receive no fixes, so new vulnerabilities stay open forever.'
    Remediation = 'Upgrade to a supported release (do-release-upgrade, leapp, dnf system-upgrade ...), or buy extended support and exclude this check in your profile.'
    References  = @{ Iso27002 = @('8.8', '8.19'); CisControls = @('2.2', '7.3'); Nist = @('SA-22', 'SI-2') }
    Test        = {
        param($Provider, $Context, $Check)
        $os = $Context.OS
        $data = Get-WCDataFile 'unix-lifecycle.json'
        $id = [string]$os.Distribution; $ver = [string]$os.Version
        if ($id -in @($data.rolling)) { return New-WCTestResult -Status Pass -Actual "$($os.Caption)" -Expected 'a supported release' -Message "$id is a rolling release (kept current by regular updates)" }
        $rows = @($data.linux | Where-Object { $_.id -eq $id })
        if (-not $rows.Count) {
            return New-WCTestResult -Status NotApplicable -Actual "$id $ver" -Message "The distribution '$id' is not in data/unix-lifecycle.json; verify its support status manually or add it to the table"
        }
        $rel = $rows | Where-Object { $ver -eq $_.version -or $ver.StartsWith("$($_.version).") } | Sort-Object { $_.version.Length } -Descending | Select-Object -First 1
        if (-not $rel) {
            return New-WCTestResult -Status Fail -Actual "$($os.Caption)" -Expected 'a supported release' -Message "$id $ver is not in the lifecycle table: it is either too old or newer than the table (update data/unix-lifecycle.json)"
        }
        $end = [datetime]::Parse([string]$rel.end, [Globalization.CultureInfo]::InvariantCulture)
        $days = [int]($end - $Context.Now).TotalDays
        if ($days -lt 0) { return New-WCTestResult -Status Fail -Actual $rel.name -Expected 'supported' -Message "$($rel.name) reached the end of security support on $($end.ToString('yyyy-MM-dd'))" }
        New-WCTestResult -Status Pass -Actual $rel.name -Expected 'supported' -Message "$($rel.name) is supported until $($end.ToString('yyyy-MM-dd')) ($days days left)"
    }
}

@{
    Id          = 'WC-LNX-UPD-002'
    Title       = 'No security updates are waiting to be installed'
    Severity    = 'High'
    Category    = 'System configuration and updates'
    Description = 'Asks the package manager (apt, dnf/yum or zypper, from the local cache, no network access) for pending security updates and checks that the package lists are recent.'
    Rationale   = 'Published security fixes are quickly turned into exploits; unpatched systems are the most common way in.'
    Remediation = 'Install the updates (apt-get update && apt-get upgrade, dnf upgrade --security, zypper patch --category security) and enable automatic security updates.'
    References  = @{ Iso27002 = @('8.8', '8.19'); CisControls = @('7.3', '7.4'); Nist = @('SI-2', 'RA-5') }
    Test        = {
        param($Provider, $Context, $Check)
        $os = $Context.OS
        $maxAge = [int](Get-WCParameter $Context 'MaxPatchAgeDays' 35)
        if (Test-WCLinuxFamily $os debian) {
            $stamp = @('/var/lib/apt/periodic/update-success-stamp', '/var/cache/apt/pkgcache.bin', '/var/lib/apt/lists') | ForEach-Object { $Provider.GetFileInfo($_) } | Where-Object { $_ } | Select-Object -First 1
            $r = $Provider.RunCommand('apt-get', [string[]]@('-s', '-o', 'Debug::NoLocking=1', 'upgrade'))
            if (-not $r) { return New-WCTestResult -Status Error -Message 'apt-get is not available' }
            $sec = @($r.Output | Where-Object { $_ -match '^Inst\s' -and $_ -match '(?i)securi' } | ForEach-Object { ($_ -split '\s+')[1] })
            $all = @($r.Output | Where-Object { $_ -match '^Inst\s' }).Count
            if ($sec.Count) { return New-WCTestResult -Status Fail -Actual "$($sec.Count) security update(s)" -Expected 'none pending' -Message "$($sec.Count) security update(s) pending: $(($sec | Select-Object -First 15) -join ', ')$(if ($sec.Count -gt 15) { ' ...' })" }
            if ($stamp -and $stamp.LastWriteTime) {
                $age = [int]($Context.Now - [datetime]$stamp.LastWriteTime).TotalDays
                if ($age -gt $maxAge) { return New-WCTestResult -Status Fail -Actual "package lists $age days old" -Expected "refreshed within $maxAge days" -Message "The package lists were last refreshed $age days ago, so pending updates are unknown (run apt-get update regularly)" }
            }
            return New-WCTestResult -Status Pass -Actual 'none pending' -Expected 'none pending' -Message "No security updates pending ($all other update(s) available)"
        }
        if (Test-WCLinuxFamily $os redhat) {
            $r = $Provider.RunCommand('dnf', [string[]]@('-q', '--cacheonly', 'updateinfo', 'list', '--security'))
            if (-not $r) { $r = $Provider.RunCommand('yum', [string[]]@('-q', '-C', 'updateinfo', 'list', 'security')) }
            if (-not $r) { return New-WCTestResult -Status Error -Message 'Neither dnf nor yum is available' }
            if ($r.ExitCode -ne 0) { return New-WCTestResult -Status Error -Message "The package manager could not list security updates (exit code $($r.ExitCode)): $($r.Error)" }
            $sec = @($r.Output | Where-Object { $_ -match '/Sec\.|security|^\S+-\d{4}:\d+' } | ForEach-Object { ($_ -split '\s+')[-1] } | Select-Object -Unique)
            if ($sec.Count) { return New-WCTestResult -Status Fail -Actual "$($sec.Count) package(s)" -Expected 'none pending' -Message "Security updates pending for: $(($sec | Select-Object -First 15) -join ', ')$(if ($sec.Count -gt 15) { ' ...' })" }
            return New-WCTestResult -Status Pass -Actual 'none pending' -Expected 'none pending' -Message 'No security updates pending in the local repository metadata'
        }
        if (Test-WCLinuxFamily $os suse) {
            $r = $Provider.RunCommand('zypper', [string[]]@('--non-interactive', '--no-refresh', 'list-patches', '--category', 'security'))
            if (-not $r) { return New-WCTestResult -Status Error -Message 'zypper is not available' }
            $sec = @($r.Output | Where-Object { $_ -match '\|\s*security\s*\|' })
            if ($sec.Count) { return New-WCTestResult -Status Fail -Actual "$($sec.Count) patch(es)" -Expected 'none pending' -Message "$($sec.Count) security patch(es) pending" }
            return New-WCTestResult -Status Pass -Actual 'none pending' -Expected 'none pending' -Message 'No security patches pending'
        }
        New-WCTestResult -Status NotApplicable -Message "No supported package manager check for $($os.Distribution); verify patching manually"
    }
}

@{
    Id          = 'WC-LNX-UPD-003'
    Title       = 'Security updates are installed automatically'
    Severity    = 'Medium'
    Category    = 'System configuration and updates'
    Description = 'Checks unattended-upgrades (Debian/Ubuntu) or dnf-automatic (RHEL family) is installed and enabled.'
    Rationale   = 'Automatic security updates close the window between a fix being published and installed.'
    Remediation = 'Debian/Ubuntu: apt install unattended-upgrades && dpkg-reconfigure -plow unattended-upgrades. RHEL: dnf install dnf-automatic, set apply_updates = yes (upgrade_type = security) in /etc/dnf/automatic.conf and "systemctl enable --now dnf-automatic.timer". If patching is done by a central tool (Ansible, Satellite, Landscape ...) exclude this check in your profile.'
    References  = @{ Iso27002 = @('8.8'); CisControls = @('7.3'); Nist = @('SI-2(2)') }
    Test        = {
        param($Provider, $Context, $Check)
        $os = $Context.OS
        if (Test-WCLinuxFamily $os debian) {
            if (-not (Get-WCInstalledPackage $Provider '^unattended-upgrades$')) { return New-WCTestResult -Status Fail -Actual 'not installed' -Expected 'unattended-upgrades enabled' -Message 'unattended-upgrades is not installed' }
            $files = @('/etc/apt/apt.conf.d/20auto-upgrades', '/etc/apt/apt.conf.d/10periodic') + @($Provider.GetDirectoryEntries('/etc/apt/apt.conf.d') | ForEach-Object { "/etc/apt/apt.conf.d/$_" })
            $on = $false
            foreach ($f in $files | Select-Object -Unique) {
                foreach ($l in @($Provider.GetFileContent($f))) { if ($l -match '^\s*APT::Periodic::Unattended-Upgrade\s+"?(\d+)"?') { $on = [int]$Matches[1] -gt 0 } }
            }
            return New-WCTestResult -Status $(if ($on) { 'Pass' } else { 'Fail' }) -Actual $(if ($on) { 'enabled' } else { 'disabled' }) -Expected 'enabled' -Message "APT::Periodic::Unattended-Upgrade is $(if ($on) { 'enabled' } else { 'not enabled' })"
        }
        if (Test-WCLinuxFamily $os redhat) {
            $timers = @('dnf-automatic-install.timer', 'dnf-automatic.timer', 'dnf5-automatic.timer', 'yum-cron.service')
            $enabled = @($timers | Where-Object { $s = $Provider.GetService($_); $s -and (Get-WCValue $s 'Enabled') })
            if (-not $enabled) { return New-WCTestResult -Status Fail -Actual 'no timer enabled' -Expected 'dnf-automatic enabled' -Message 'No dnf-automatic timer (or yum-cron) is enabled' }
            if ($enabled -contains 'dnf-automatic-install.timer') { return New-WCTestResult -Status Pass -Actual $enabled -Expected 'enabled' -Message 'dnf-automatic-install.timer installs updates' }
            $apply = Get-WCConfigValue -Lines @($Provider.GetFileContent('/etc/dnf/automatic.conf')) -Key 'apply_updates'
            $ok = $enabled -contains 'yum-cron.service' -or (ConvertTo-WCBool $apply)
            return New-WCTestResult -Status $(if ($ok) { 'Pass' } else { 'Fail' }) -Actual "apply_updates = $apply" -Expected 'apply_updates = yes' -Message "$($enabled -join ', ') enabled; apply_updates = $apply"
        }
        New-WCTestResult -Status NotApplicable -Message "No automatic update check for $($os.Distribution); verify manually"
    }
}

@{
    Id          = 'WC-LNX-UPD-004'
    Title       = 'Package signatures are verified'
    Severity    = 'High'
    Category    = 'System configuration and updates'
    Description = 'Checks that APT repositories are not marked trusted=yes and do not allow unauthenticated packages, or that dnf/yum gpgcheck is on for the main configuration and every repository.'
    Rationale   = 'Without signature checks a compromised mirror or a man in the middle can install malicious packages as root.'
    Remediation = 'Remove [trusted=yes] / "Trusted: yes" and APT::Get::AllowUnauthenticated, or set gpgcheck=1 in /etc/dnf/dnf.conf (/etc/yum.conf) and in every file in /etc/yum.repos.d.'
    References  = @{ Iso27002 = @('8.19', '8.8'); CisControls = @('2.5'); Nist = @('CM-14', 'SI-7') }
    Test        = {
        param($Provider, $Context, $Check)
        $os = $Context.OS
        $read = { param($dir, $filter) foreach ($n in @($Provider.GetDirectoryEntries($dir))) { if ($n -like $filter) { $p = "$dir/$n"; foreach ($l in @($Provider.GetFileContent($p))) { [pscustomobject]@{ File = $p; Line = $l } } } } }
        if (Test-WCLinuxFamily $os debian) {
            $lines = @(@($Provider.GetFileContent('/etc/apt/sources.list') | ForEach-Object { [pscustomobject]@{ File = '/etc/apt/sources.list'; Line = $_ } }) +
                @(& $read '/etc/apt/sources.list.d' '*.list') + @(& $read '/etc/apt/sources.list.d' '*.sources') + @(& $read '/etc/apt/apt.conf.d' '*'))
            $bad = @($lines | Where-Object { $_.Line -notmatch '^\s*(#|//)' -and $_.Line -match '(?i)(trusted\s*=\s*yes|^\s*Trusted:\s*yes|AllowUnauthenticated\s+"?(true|1)|AllowInsecureRepositories\s+"?(true|1)|AllowDowngradeToInsecureRepositories\s+"?(true|1))' })
            if ($bad.Count) { return New-WCTestResult -Status Fail -Actual @($bad | ForEach-Object { "$($_.File): $($_.Line.Trim())" }) -Expected 'signatures required' -Message "Signature checking is weakened in: $(@($bad.File | Select-Object -Unique) -join ', ')" }
            return New-WCTestResult -Status Pass -Actual 'signatures required' -Expected 'signatures required' -Message 'APT requires signed repositories'
        }
        if (Test-WCLinuxFamily $os redhat) {
            $main = @('/etc/dnf/dnf.conf', '/etc/yum.conf') | Where-Object { $null -ne $Provider.GetFileContent($_) } | Select-Object -First 1
            $g = if ($main) { Get-WCConfigValue -Lines @($Provider.GetFileContent($main)) -Key 'gpgcheck' -Separator '=' } else { $null }
            $repoOff = @(& $read '/etc/yum.repos.d' '*.repo' | Where-Object { $_.Line -match '^\s*(gpgcheck|repo_gpgcheck)\s*=\s*(0|false|no)\b' -and $_.Line -notmatch 'repo_gpgcheck' })
            $problems = @()
            if (-not (ConvertTo-WCBool $g)) { $problems += "gpgcheck = $(if ($null -eq $g) { '(not set)' } else { $g }) in $main" }
            if ($repoOff.Count) { $problems += "gpgcheck=0 in $(@($repoOff.File | Select-Object -Unique) -join ', ')" }
            return New-WCTestResult -Status $(if ($problems) { 'Fail' } else { 'Pass' }) -Actual $(if ($problems) { $problems } else { 'gpgcheck=1' }) -Expected 'gpgcheck=1 everywhere' -Message $(if ($problems) { $problems -join '; ' } else { 'gpgcheck is enabled for the main configuration and all repositories' })
        }
        New-WCTestResult -Status NotApplicable -Message "No package signature check for $($os.Distribution); verify manually"
    }
}

@{
    Id          = 'WC-LNX-UPD-005'
    Title       = 'No restart is pending after updates'
    Severity    = 'Medium'
    Category    = 'System configuration and updates'
    Description = 'Checks /var/run/reboot-required (Debian/Ubuntu) or "needs-restarting -r" (RHEL family).'
    Rationale   = 'Kernel and core library fixes only take effect after a restart.'
    Remediation = 'Restart the system in the next maintenance window (or use live patching).'
    References  = @{ Iso27002 = @('8.8'); CisControls = @('7.3'); Nist = @('SI-2') }
    Test        = {
        param($Provider, $Context, $Check)
        if ($Provider.GetFileInfo('/var/run/reboot-required') -or $Provider.GetFileInfo('/run/reboot-required')) {
            $pkgs = @($Provider.GetFileContent('/var/run/reboot-required.pkgs'))
            return New-WCTestResult -Status Fail -Actual 'restart required' -Expected 'no restart pending' -Message "A restart is required$(if ($pkgs) { " (packages: $(($pkgs | Select-Object -Unique) -join ', '))" })"
        }
        $r = $Provider.RunCommand('needs-restarting', [string[]]@('-r'))
        if ($r -and $r.ExitCode -eq 1) { return New-WCTestResult -Status Fail -Actual 'restart required' -Expected 'no restart pending' -Message "needs-restarting: $(($r.Output | Select-Object -First 3) -join ' ')" }
        New-WCTestResult -Status Pass -Actual 'no restart pending' -Expected 'no restart pending' -Message 'No pending restart was found'
    }
}

@{
    Id          = 'WC-LNX-UPD-006'
    Title       = 'System file systems have enough free space'
    Severity    = 'Low'
    Category    = 'System configuration and updates'
    Description = 'Checks free space on /, /var, /var/log and /tmp (df) against the profile parameter MinFreeDiskPercent.'
    Rationale   = 'Full disks stop logging, updates and services (availability).'
    Remediation = 'Free up or add disk space; rotate and archive logs.'
    References  = @{ Iso27002 = @('8.6', '8.14'); CisControls = @('8.3'); Nist = @('AU-4', 'CP-2(2)') }
    Test        = {
        param($Provider, $Context, $Check)
        $min = [double](Get-WCParameter $Context 'MinFreeDiskPercent' 10)
        $r = $Provider.RunCommand('df', [string[]]@('-P', '-k'))
        if (-not $r -or $r.ExitCode -ne 0) { return New-WCTestResult -Status Error -Message 'df failed' }
        $rows = foreach ($l in $r.Output | Select-Object -Skip 1) {
            $f = $l -split '\s+'
            if ($f.Count -ge 6 -and $f[5] -in '/', '/var', '/var/log', '/tmp' -and [double]$f[1] -gt 0) { [pscustomobject]@{ Mount = $f[5]; Free = [math]::Round(100 * [double]$f[3] / [double]$f[1], 1) } }
        }
        $rows = @($rows)
        $low = @($rows | Where-Object { $_.Free -lt $min })
        New-WCTestResult -Status $(if ($low.Count) { 'Fail' } else { 'Pass' }) -Actual @($rows | ForEach-Object { "$($_.Mount) $($_.Free)% free" }) -Expected ">= $min% free" `
            -Message $(if ($low.Count) { "Low disk space: $(@($low | ForEach-Object { "$($_.Mount) $($_.Free)%" }) -join ', ')" } else { "$($rows.Count) file system(s) above $min% free" })
    }
}
