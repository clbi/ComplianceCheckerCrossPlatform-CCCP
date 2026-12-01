@{
    Id          = 'WC-PLT-001'
    Title       = 'UEFI Secure Boot is enabled'
    Severity    = 'High'
    Category    = 'Platform security'
    Description = 'Checks that the computer boots with UEFI Secure Boot enabled.'
    Rationale   = 'Secure Boot prevents bootkits and unsigned boot loaders, and is required for VBS, Credential Guard and BitLocker integrity validation.'
    Remediation = 'Enable Secure Boot in the UEFI firmware (the disk must use GPT/UEFI boot; convert with mbr2gpt if needed).'
    References  = @{ Iso27002 = @('8.1', '8.7', '8.9'); CisControls = @('4.1', '10.5'); Nist = @('SI-7(9)', 'CM-6') }
    Test        = {
        param($Provider, $Context, $Check)
        $sb = $Provider.GetSecureBoot()
        if ($null -eq $sb) { return New-WCTestResult -Status Fail -Actual 'Unsupported/legacy BIOS' -Expected 'Enabled' -Message 'Secure Boot state unavailable (legacy BIOS boot or not supported)' }
        New-WCTestResult -Status $(if ($sb) { 'Pass' } else { 'Fail' }) -Actual $(if ($sb) { 'Enabled' } else { 'Disabled' }) -Expected 'Enabled' -Message "Secure Boot is $(if ($sb) { 'enabled' } else { 'disabled' })"
    }
}
