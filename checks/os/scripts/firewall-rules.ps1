# Script check: no enabled inbound allow rule opens RDP, SMB or WinRM to any remote address.
@{
    Id          = 'WC-NET-032'
    Title       = 'RDP, SMB and WinRM are not allowed inbound from any remote address'
    Severity    = 'High'
    Category    = 'Network security'
    Description = 'Lists enabled inbound allow rules in the effective firewall policy (ActiveStore) that open TCP 3389 (RDP), 445/139 (SMB) or 5985/5986 (WinRM), or every port, with RemoteAddress Any.'
    Rationale   = 'Remote administration and file sharing ports reachable from any address are the main paths for brute force, credential relay and lateral movement (ransomware typically spreads over SMB, RDP and WinRM). Limiting them to management and server networks shrinks the attack surface.'
    Remediation = 'Restrict the Remote addresses of the listed rules to administration jump hosts, management subnets or LocalSubnet (GPO: Windows Defender Firewall with Advanced Security > Inbound Rules > rule > Scope), or disable rules that are not needed. Example: Set-NetFirewallRule -DisplayName "<rule>" -RemoteAddress 10.0.10.0/24.'
    References  = @{ Iso27002 = @('8.20', '8.22', '8.21'); CisControls = @('4.4', '4.5', '13.4'); Nist = @('SC-7', 'SC-7(5)', 'AC-17') }
    Test        = {
        param($Provider, $Context, $Check)
        $rules = $Provider.GetFirewallRules()
        if ($null -eq $rules) { throw 'Firewall rules could not be read (Get-NetFirewallRule is unavailable)' }
        $services = @{ '3389' = 'RDP'; '445' = 'SMB'; '139' = 'SMB'; '5985' = 'WinRM'; '5986' = 'WinRM' }
        $bad = foreach ($r in @($rules)) {
            if ([string]$r.Enabled -ne 'True' -or [string]$r.Direction -ne 'Inbound' -or [string]$r.Action -ne 'Allow') { continue }
            if ([string]$r.Protocol -notin 'TCP', '6', 'Any', '') { continue }
            $remote = @($r.RemoteAddress | ForEach-Object { [string]$_ })
            if (-not ($remote | Where-Object { $_ -in 'Any', '*', '0.0.0.0/0', '0.0.0.0-255.255.255.255', '::/0' })) { continue }
            $hit = @()
            foreach ($lp in @($r.LocalPort | ForEach-Object { [string]$_ })) {
                if ($lp -eq 'Any' -and [string]$r.Program -in 'Any', '' -and [string]$r.Service -in 'Any', '') { $hit += 'all ports'; continue }
                if ($lp -match '^(\d+)(-(\d+))?$') {
                    $lo = [int]$Matches[1]; $hi = if ($Matches[3]) { [int]$Matches[3] } else { $lo }
                    foreach ($port in $services.Keys) { if ([int]$port -ge $lo -and [int]$port -le $hi) { $hit += "$($services[$port]) $port" } }
                }
            }
            if ($hit.Count) { "$(if ($r.DisplayName) { $r.DisplayName } else { $r.Name }) ($(@($hit | Select-Object -Unique) -join ', '), profile $($r.Profile))" }
        }
        $bad = @($bad | Select-Object -Unique)
        if ($bad.Count) { return New-WCTestResult -Status Fail -Actual $bad -Expected 'no RDP/SMB/WinRM allow rule from Any' -Message "Open to any address: $($bad -join '; ')" -Evidence $bad }
        New-WCTestResult -Status Pass -Actual '(none)' -Expected 'no RDP/SMB/WinRM allow rule from Any' -Message "$(@($rules).Count) firewall rule(s) checked"
    }
}
