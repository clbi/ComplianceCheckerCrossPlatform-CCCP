@{
    Id          = 'WC-CRY-001'
    Title       = 'TPM is present and ready'
    Severity    = 'Medium'
    Category    = 'Cryptography'
    Description = 'Checks that a Trusted Platform Module is present, enabled and ready for use.'
    Rationale   = 'The TPM protects BitLocker keys, Windows Hello credentials and enables measured boot and VBS features.'
    Remediation = 'Enable the TPM (2.0) in UEFI firmware settings and initialise it (tpm.msc).'
    References  = @{ Iso27002 = @('8.24', '8.1'); CisControls = @('3.11'); Nist = @('SC-12', 'SC-28') }
    Platforms   = @('Client', 'Server')
    Test        = {
        param($Provider, $Context, $Check)
        $t = $Provider.GetTpm()
        if ($null -eq $t) { return New-WCTestResult -Status Error -Message 'TPM state could not be read (run elevated)' }
        if (-not $t.TpmPresent) { return New-WCTestResult -Status Fail -Actual 'Not present' -Expected 'Present and ready' -Message 'No TPM found' }
        if (-not $t.TpmReady) { return New-WCTestResult -Status Fail -Actual 'Present, not ready' -Expected 'Present and ready' -Message 'TPM is present but not ready' }
        New-WCTestResult -Status Pass -Actual 'Present and ready' -Expected 'Present and ready' -Message 'TPM is present and ready'
    }
}
