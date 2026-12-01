# Script check: some anti-malware product is active (Defender or a registered third-party product).
@{
    Id          = 'WC-MAL-001'
    Title       = 'An anti-malware product is active and up to date'
    Severity    = 'Critical'
    Category    = 'Malware protection'
    Description = 'Checks that Microsoft Defender Antivirus or a third-party anti-malware product registered in Windows Security Center is enabled.'
    Rationale   = 'Endpoints without active anti-malware protection are easily compromised by commodity malware.'
    Remediation = 'Enable Microsoft Defender Antivirus or install/repair the organisation''s approved anti-malware product.'
    References  = @{ Iso27002 = @('8.7', '8.1'); CisControls = @('10.1'); Nist = @('SI-3') }
    Test        = {
        param($Provider, $Context, $Check)
        $mp = $Provider.GetDefenderStatus()
        if ($mp -and $mp.AntivirusEnabled -and $mp.RealTimeProtectionEnabled -and [string]$mp.AMRunningMode -notmatch 'Passive|EDR') {
            return New-WCTestResult -Status Pass -Actual 'Microsoft Defender Antivirus' -Expected 'active anti-malware' -Message 'Microsoft Defender Antivirus is active with real-time protection'
        }
        # Windows Security Center (client SKUs only). productState bits 12-15: 1 = on; bits 4-7: 0 = up to date.
        $products = @($Provider.GetCimInstance('root\SecurityCenter2', 'AntiVirusProduct', $null))
        $active = @($products | Where-Object { $_ -and ((([int]$_.productState) -shr 12) -band 0xF) -eq 1 })
        if ($active.Count) {
            $names = @($active | ForEach-Object { $_.displayName })
            $stale = @($active | Where-Object { ((([int]$_.productState) -shr 4) -band 0xF) -ne 0 })
            if ($stale.Count) {
                return New-WCTestResult -Status Fail -Actual $names -Expected 'active and up-to-date anti-malware' -Message "Active but signatures out of date: $($stale.displayName -join ', ')"
            }
            return New-WCTestResult -Status Pass -Actual $names -Expected 'active anti-malware' -Message "Active product(s): $($names -join ', ')"
        }
        New-WCTestResult -Status Fail -Actual 'none' -Expected 'active anti-malware' -Message 'No active anti-malware product was found'
    }
}
