# Script checks: Linux host firewall, mandatory access control, anti-malware, file integrity,
# disk encryption and time synchronisation.

@{
    Id          = 'WC-LNX-NET-020'
    Title       = 'A host firewall is active'
    Severity    = 'High'
    Category    = 'Network security'
    Description = 'Checks that ufw, firewalld, nftables or iptables filters incoming traffic.'
    Rationale   = 'A host firewall limits which services can be reached, even when a service is started by mistake.'
    Remediation = 'Ubuntu: "ufw default deny incoming && ufw allow ssh && ufw enable". RHEL family: "systemctl enable --now firewalld". Or load an nftables ruleset with an input chain (systemctl enable --now nftables).'
    References  = @{ Iso27002 = @('8.20', '8.22', '8.1'); CisControls = @('4.4', '4.5'); Nist = @('SC-7') }
    RequiresAdmin = $true
    Test        = {
        param($Provider, $Context, $Check)
        $fw = Get-WCLinuxFirewall $Provider
        if ($fw.Active) { return New-WCTestResult -Status Pass -Actual $fw.Product -Expected 'an active host firewall' -Message "$($fw.Product) is active ($($fw.Detail))" }
        New-WCTestResult -Status Fail -Actual 'none' -Expected 'an active host firewall' -Message "No active host firewall was found ($($fw.Detail))"
    }
}

@{
    Id          = 'WC-LNX-NET-021'
    Title       = 'The host firewall blocks incoming traffic by default'
    Severity    = 'High'
    Category    = 'Network security'
    Description = 'Checks the default incoming policy: ufw "deny/reject (incoming)", a firewalld zone target other than ACCEPT, an nftables input chain with policy drop, or iptables INPUT policy DROP.'
    Rationale   = 'Default deny means only explicitly allowed services can be reached.'
    Remediation = 'ufw default deny incoming / firewall-cmd --set-default-zone=public (target default or DROP) / "policy drop;" in the nftables input chain / iptables -P INPUT DROP (with rules for loopback, established traffic and needed services).'
    References  = @{ Iso27002 = @('8.20', '8.22'); CisControls = @('4.4', '4.5'); Nist = @('SC-7(5)') }
    RequiresAdmin = $true
    Test        = {
        param($Provider, $Context, $Check)
        $fw = Get-WCLinuxFirewall $Provider
        if (-not $fw.Active) { return New-WCTestResult -Status Fail -Actual 'no firewall' -Expected 'default deny' -Message 'No active host firewall' }
        New-WCTestResult -Status $(if ($fw.DefaultDeny) { 'Pass' } else { 'Fail' }) -Actual "$($fw.Product): $($fw.Policy)" -Expected 'default deny' -Message "$($fw.Product) incoming default: $($fw.Policy)"
    }
}

@{
    Id          = 'WC-LNX-MAL-001'
    Title       = 'Mandatory access control (SELinux or AppArmor) is enforcing'
    Severity    = 'High'
    Category    = 'Malware protection'
    Description = 'Checks that SELinux is in enforcing mode, or that AppArmor is enabled with profiles loaded.'
    Rationale   = 'Mandatory access control confines services, so a compromised daemon cannot read or change the rest of the system.'
    Remediation = 'RHEL family: SELINUX=enforcing in /etc/selinux/config and "setenforce 1". Debian/Ubuntu/SUSE: install apparmor and apparmor-profiles, "systemctl enable --now apparmor", put profiles in enforce mode (aa-enforce).'
    References  = @{ Iso27002 = @('8.3', '8.7', '8.9'); CisControls = @('10.5', '3.3'); Nist = @('AC-3(3)', 'SC-39') }
    Test        = {
        param($Provider, $Context, $Check)
        $se = $Provider.GetFileContent('/sys/fs/selinux/enforce')
        if ($null -ne $se) {
            $cfg = Get-WCConfigValue -Lines @($Provider.GetFileContent('/etc/selinux/config')) -Key 'SELINUX' -Separator '='
            $now = if ("$($se[0])".Trim() -eq '1') { 'enforcing' } else { 'permissive' }
            $ok = $now -eq 'enforcing' -and ($null -eq $cfg -or $cfg -eq 'enforcing')
            return New-WCTestResult -Status $(if ($ok) { 'Pass' } else { 'Fail' }) -Actual "SELinux $now (config: $cfg)" -Expected 'enforcing' -Message "SELinux is $now; /etc/selinux/config SELINUX=$cfg"
        }
        $aa = $Provider.GetFileContent('/sys/module/apparmor/parameters/enabled')
        if ($null -ne $aa -and "$($aa[0])".Trim() -eq 'Y') {
            $profiles = $null
            try { $profiles = $Provider.GetFileContent('/sys/kernel/security/apparmor/profiles') } catch { $profiles = $null }
            if ($null -eq $profiles) { return New-WCTestResult -Status Pass -Actual 'AppArmor enabled' -Expected 'enforcing' -Message 'AppArmor is enabled (run as root to count the loaded profiles)' }
            $enforce = @($profiles | Where-Object { $_ -match '\(enforce\)' }).Count
            $complain = @($profiles | Where-Object { $_ -match '\(complain\)' }).Count
            $ok = $enforce -gt 0
            return New-WCTestResult -Status $(if ($ok) { 'Pass' } else { 'Fail' }) -Actual "AppArmor: $enforce enforce, $complain complain" -Expected 'enforcing' -Message "AppArmor is enabled with $enforce profile(s) in enforce and $complain in complain mode"
        }
        New-WCTestResult -Status Fail -Actual 'none' -Expected 'SELinux enforcing or AppArmor enabled' -Message 'Neither SELinux nor AppArmor is active'
    }
}

@{
    Id          = 'WC-LNX-MAL-002'
    Title       = 'Anti-malware or EDR software is installed'
    Severity    = 'Medium'
    Category    = 'Malware protection'
    Description = 'Looks for common anti-malware / EDR agents: Microsoft Defender for Endpoint (mdatp), CrowdStrike Falcon, SentinelOne, Sophos, Trend Micro, ESET, Carbon Black, Elastic Defend, ClamAV daemon and others.'
    Rationale   = 'ISO 27002 8.7 expects protection against malware on all endpoints, servers included; EDR also gives detection and response.'
    Remediation = 'Deploy the organisation''s EDR / anti-malware agent. If malware protection is handled by other controls (immutable images, application allow-listing), document that and exclude this check in your profile.'
    References  = @{ Iso27002 = @('8.7', '8.16'); CisControls = @('10.1', '13.2'); Nist = @('SI-3', 'SI-4') }
    Test        = {
        param($Provider, $Context, $Check)
        $hits = @(Get-WCInstalledPackage $Provider '^(mdatp|falcon-sensor|sentinelagent|SentinelAgent|sophos-spl.*|savlinux|ds-agent|ds_agent|eset.*|cb-psc-sensor|cbagentd|cylance.*|elastic-agent|bitdefender.*|clamav-daemon|clamd|clamav-server|f-secure.*|withsecure.*|kesl|mcafee.*|trellix.*)$')
        $dirs = @('/opt/CrowdStrike', '/opt/microsoft/mdatp', '/opt/sentinelone', '/opt/sophos-spl') | Where-Object { $Provider.GetFileInfo($_) }
        if ($hits.Count -or $dirs.Count) {
            $names = @($hits | ForEach-Object { Get-WCValue $_ 'Name' }) + @($dirs)
            return New-WCTestResult -Status Pass -Actual $names -Expected 'an anti-malware / EDR agent' -Message "Found: $($names -join ', ')"
        }
        New-WCTestResult -Status Fail -Actual '(none)' -Expected 'an anti-malware / EDR agent' -Message 'No known anti-malware or EDR agent was found'
    }
}

@{
    Id          = 'WC-LNX-MAL-003'
    Title       = 'File integrity monitoring is installed'
    Severity    = 'Medium'
    Category    = 'Malware protection'
    Description = 'Checks for AIDE, Tripwire, Samhain, OSSEC or Wazuh.'
    Rationale   = 'File integrity monitoring detects unauthorised changes to system binaries and configuration.'
    Remediation = 'Install AIDE (apt install aide / dnf install aide), initialise the database (aideinit / aide --init) and schedule a daily check.'
    References  = @{ Iso27002 = @('8.16', '8.9', '8.7'); CisControls = @('3.14'); Nist = @('SI-7') }
    Test        = {
        param($Provider, $Context, $Check)
        $hits = @(Get-WCInstalledPackage $Provider '^(aide|aide-common|tripwire|samhain|ossec-hids|ossec-hids-agent|wazuh-agent)$')
        if ($hits.Count) { return New-WCTestResult -Status Pass -Actual @($hits | ForEach-Object { Get-WCValue $_ 'Name' }) -Expected 'a FIM tool' -Message "Installed: $(@($hits | ForEach-Object { Get-WCValue $_ 'Name' }) -join ', ')" }
        New-WCTestResult -Status Fail -Actual '(none)' -Expected 'a FIM tool' -Message 'No file integrity monitoring tool is installed'
    }
}

@{
    Id          = 'WC-LNX-CRY-001'
    Title       = 'The root file system is encrypted'
    Severity    = 'High'
    Category    = 'Cryptography'
    Description = 'Checks with lsblk that the device holding / is (or sits on) a LUKS/dm-crypt volume.'
    Rationale   = 'Full disk encryption protects data on lost or stolen laptops and on disposed disks.'
    Remediation = 'Encrypt the disk with LUKS (choose encryption during installation; existing systems need reinstallation or an offline re-encryption with cryptsetup reencrypt).'
    References  = @{ Iso27002 = @('8.24', '7.9', '7.10', '7.14', '8.1'); CisControls = @('3.6', '3.11'); Nist = @('SC-28', 'MP-5') }
    Platforms   = @('Client')
    Test        = {
        param($Provider, $Context, $Check)
        $r = $Provider.RunCommand('lsblk', [string[]]@('-J', '-o', 'NAME,TYPE,MOUNTPOINT'))
        if (-not $r -or $r.ExitCode -ne 0) { return New-WCTestResult -Status Error -Message 'lsblk failed' }
        $tree = ($r.Output -join "`n") | ConvertFrom-Json
        $found = $null
        $walk = {
            param($node, [bool]$crypt)
            $c = $crypt -or $node.type -eq 'crypt'
            if ($node.mountpoint -eq '/') { $script:wcRootCrypt = $c; $script:wcRootFound = $node.name }
            foreach ($ch in @($node.children)) { if ($ch) { & $walk $ch $c } }
        }
        $script:wcRootCrypt = $false; $script:wcRootFound = $null
        foreach ($d in @($tree.blockdevices)) { & $walk $d $false }
        $found = $script:wcRootFound
        if (-not $found) { return New-WCTestResult -Status NotApplicable -Message 'The root file system is not on a local block device (container, network or virtual root)' }
        New-WCTestResult -Status $(if ($script:wcRootCrypt) { 'Pass' } else { 'Fail' }) -Actual $(if ($script:wcRootCrypt) { "$found (encrypted)" } else { "$found (not encrypted)" }) -Expected 'LUKS / dm-crypt' `
            -Message "The root file system on $found is $(if ($script:wcRootCrypt) { '' } else { 'not ' })encrypted"
    }
}

@{
    Id          = 'WC-LNX-TIME-001'
    Title       = 'Time synchronisation is active'
    Severity    = 'Medium'
    Category    = 'Logging and auditing'
    Description = 'Checks that chrony, systemd-timesyncd, ntpd, ntpsec or OpenNTPD is running.'
    Rationale   = 'Correct time is needed to correlate logs, for Kerberos and for certificate validation.'
    Remediation = 'Enable one time service: "systemctl enable --now chronyd" (RHEL) or "systemctl enable --now systemd-timesyncd" / chrony (Debian/Ubuntu).'
    References  = @{ Iso27002 = @('8.17', '8.15'); CisControls = @('8.4'); Nist = @('AU-8') }
    Test        = {
        param($Provider, $Context, $Check)
        $active = @(Get-WCActiveService $Provider @('chrony.service', 'chronyd.service', 'systemd-timesyncd.service', 'ntp.service', 'ntpd.service', 'ntpsec.service', 'openntpd.service'))
        if ($active.Count) { return New-WCTestResult -Status Pass -Actual $active -Expected 'a running time service' -Message "Running: $($active -join ', ')" }
        New-WCTestResult -Status Fail -Actual '(none)' -Expected 'a running time service' -Message 'No time synchronisation service is running'
    }
}

@{
    Id          = 'WC-LNX-TIME-002'
    Title       = 'An authoritative time source is configured'
    Severity    = 'Low'
    Category    = 'Logging and auditing'
    Description = 'Checks for server/pool lines in chrony or ntp configuration, or NTP= in systemd-timesyncd configuration.'
    Rationale   = 'All systems should use the organisation''s (or a trusted) time source so logs line up.'
    Remediation = 'Add "server ntp.example.org iburst" to chrony.conf (or sources.d), or NTP=ntp.example.org to /etc/systemd/timesyncd.conf.'
    References  = @{ Iso27002 = @('8.17'); CisControls = @('8.4'); Nist = @('AU-8(1)') }
    Test        = {
        param($Provider, $Context, $Check)
        $files = @('/etc/chrony/chrony.conf', '/etc/chrony.conf', '/etc/ntp.conf', '/etc/ntpsec/ntp.conf', '/etc/openntpd/ntpd.conf', '/etc/systemd/timesyncd.conf') +
            @($Provider.GetDirectoryEntries('/etc/chrony/sources.d') | ForEach-Object { "/etc/chrony/sources.d/$_" }) +
            @($Provider.GetDirectoryEntries('/etc/systemd/timesyncd.conf.d') | ForEach-Object { "/etc/systemd/timesyncd.conf.d/$_" })
        $hits = foreach ($f in $files) { foreach ($l in @($Provider.GetFileContent($f))) { if ($l -match '^\s*(server|pool|servers)\s+\S|^\s*(NTP|FallbackNTP)=\S') { "$(Split-Path -Leaf $f): $($l.Trim())" } } }
        $hits = @($hits)
        New-WCTestResult -Status $(if ($hits.Count) { 'Pass' } else { 'Fail' }) -Actual $(if ($hits.Count) { @($hits | Select-Object -First 5) } else { '(none)' }) -Expected 'a configured time source' `
            -Message $(if ($hits.Count) { "$($hits.Count) time source line(s) configured" } else { 'No time source is configured' })
    }
}
