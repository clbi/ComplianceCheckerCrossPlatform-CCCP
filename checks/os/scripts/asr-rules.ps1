# Script check: Attack Surface Reduction rules recommended by Microsoft are in Block (1) or Warn (6) mode.
@{
    Id          = 'WC-MAL-013'
    Title       = 'Recommended Attack Surface Reduction (ASR) rules are enforced'
    Severity    = 'High'
    Category    = 'Malware protection'
    Description = 'Checks that the standard-protection ASR rules (and the Office/script rules) are configured in Block or Warn mode.'
    Rationale   = 'ASR rules block common malware techniques: Office spawning child processes, credential theft from LSASS, obfuscated scripts, executable e-mail content and abuse of vulnerable drivers.'
    Remediation = 'Configure the rules with Intune/GPO (Microsoft Defender Exploit Guard > Attack Surface Reduction > Configure Attack Surface Reduction rules) or Add-MpPreference -AttackSurfaceReductionRules_Ids <GUID> -AttackSurfaceReductionRules_Actions Enabled. Run in Audit mode first to find false positives.'
    References  = @{ Iso27002 = @('8.7'); CisControls = @('10.5'); Nist = @('SI-3', 'SI-16') }
    Test        = {
        param($Provider, $Context, $Check)
        $rules = [ordered]@{
            '56a863a9-875e-4185-98a7-b882c64b5ce5' = 'Block abuse of exploited vulnerable signed drivers'
            '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2' = 'Block credential stealing from LSASS'
            'e6db77e5-3df2-4cf1-b95a-636979351e5b' = 'Block persistence through WMI event subscription'
            'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550' = 'Block executable content from email client and webmail'
            'd4f940ab-401b-4efc-aadc-ad5f3c50688a' = 'Block all Office applications from creating child processes'
            '3b576869-a4ec-4529-8536-b80a7769e899' = 'Block Office applications from creating executable content'
            '75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84' = 'Block Office applications from injecting code into other processes'
            '92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b' = 'Block Win32 API calls from Office macros'
            '5beb7efe-fd9a-4556-801d-275e5ffc04cc' = 'Block execution of potentially obfuscated scripts'
            'd3e037e1-3eb8-44c8-a917-57927947596d' = 'Block JavaScript or VBScript from launching downloaded executable content'
            'b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4' = 'Block untrusted and unsigned processes that run from USB'
            '26190899-1602-49e8-8b27-eb1d0a1ce869' = 'Block Office communication application from creating child processes'
        }
        $status = $Provider.GetDefenderStatus()
        if (-not $status) { return New-WCTestResult -Status NotApplicable -Message 'Microsoft Defender Antivirus is not available; ASR requires Defender' }
        if ([string]$status.AMRunningMode -match 'Passive|EDR') { return New-WCTestResult -Status NotApplicable -Message 'Defender is in passive mode; ASR rules are not enforced' }
        $pref = $Provider.GetDefenderPreference()
        $ids = @($pref.AttackSurfaceReductionRules_Ids | ForEach-Object { ([string]$_).ToLowerInvariant() })
        $actions = @($pref.AttackSurfaceReductionRules_Actions)
        $configured = @{}
        for ($i = 0; $i -lt $ids.Count; $i++) { $configured[$ids[$i]] = [int]$actions[$i] }
        $missing = @($rules.Keys | Where-Object { -not $configured.ContainsKey($_) -or $configured[$_] -notin 1, 6 })
        $ok = $rules.Count - $missing.Count
        if ($missing.Count -eq 0) {
            return New-WCTestResult -Status Pass -Actual "$ok/$($rules.Count) rules in Block/Warn" -Expected "$($rules.Count)/$($rules.Count)" -Message 'All recommended ASR rules are enforced'
        }
        New-WCTestResult -Status Fail -Actual "$ok/$($rules.Count) rules in Block/Warn" -Expected "$($rules.Count)/$($rules.Count)" `
            -Message ("Not enforced: " + (($missing | ForEach-Object { $rules[$_] }) -join '; '))
    }
}
