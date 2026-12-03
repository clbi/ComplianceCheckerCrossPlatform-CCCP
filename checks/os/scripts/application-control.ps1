# Script check: an application allowlisting policy (App Control for Business / WDAC or AppLocker) is enforced.
@{
    Id          = 'WC-MAL-030'
    Title       = 'An application allowlisting policy (WDAC or AppLocker) is enforced'
    Severity    = 'High'
    Level       = 'high'
    Category    = 'Malware protection'
    Description = 'Passes when a user-mode App Control for Business (WDAC) policy is enforced (Win32_DeviceGuard UsermodeCodeIntegrityPolicyEnforcementStatus = 2), or when AppLocker executable rules are enforced and the Application Identity service (AppIDSvc) is running.'
    Rationale   = 'Allowlisting stops unknown executables, scripts and installers from running, which blocks most commodity malware and ransomware even when other controls miss it.'
    Remediation = 'Deploy App Control for Business (WDAC) in enforced mode (Intune: Endpoint security > Application control, or the WDAC Wizard), or AppLocker rules for Executable/Script/Windows Installer with enforcement on and the Application Identity service set to Automatic. Start in audit mode and review event logs first.'
    References  = @{ Iso27002 = @('8.7', '8.19', '8.1'); CisControls = @('2.5', '2.6', '2.7'); Nist = @('CM-7(5)', 'CM-11', 'SI-3') }
    Test        = {
        param($Provider, $Context, $Check)
        $notes = @()
        $dg = @($Provider.GetCimInstance('root\Microsoft\Windows\DeviceGuard', 'Win32_DeviceGuard', $null)) | Select-Object -First 1
        $umci = if ($dg) { Get-WCValue $dg 'UsermodeCodeIntegrityPolicyEnforcementStatus' } else { $null }
        if ($null -ne $umci -and [int]$umci -eq 2) {
            return New-WCTestResult -Status Pass -Actual 'WDAC user-mode policy: enforced' -Expected 'WDAC or AppLocker enforced' -Message 'App Control for Business (WDAC) enforces a user-mode code integrity policy'
        }
        if ($null -ne $umci -and [int]$umci -eq 1) { $notes += 'WDAC user-mode policy is in audit mode only' }

        $exe = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\SrpV2\Exe'
        $rules = @($Provider.GetRegistrySubKeys($exe))
        if ($rules.Count) {
            $mode = $Provider.GetRegistryValue($exe, 'EnforcementMode')
            $svc = $Provider.GetService('AppIDSvc')
            $running = $svc -and [string]$svc.Status -eq 'Running'
            if ($null -ne $mode -and [int]$mode -eq 0) { $notes += "AppLocker has $($rules.Count) executable rule(s) in audit mode only" }
            elseif (-not $running) { $notes += "AppLocker has $($rules.Count) executable rule(s) but the Application Identity service (AppIDSvc) is not running, so nothing is enforced" }
            else {
                return New-WCTestResult -Status Pass -Actual "AppLocker: $($rules.Count) executable rule(s), enforced" -Expected 'WDAC or AppLocker enforced' -Message "AppLocker enforces $($rules.Count) executable rule(s); AppIDSvc is running"
            }
        }
        if (-not $notes) { $notes = @('No WDAC user-mode policy and no AppLocker executable rules') }
        New-WCTestResult -Status Fail -Actual ($notes -join '; ') -Expected 'WDAC or AppLocker enforced' -Message ($notes -join '; ')
    }
}
