# BitLocker checks.
$common = @{ Category = 'Cryptography' }
@(
    $common + @{
        Id          = 'WC-CRY-002'
        Title       = 'Operating system drive is protected by BitLocker'
        Severity    = 'High'
        Description = 'Checks that the OS volume is encrypted and BitLocker protection is on.'
        Rationale   = 'Without full-disk encryption anyone with physical access (lost or stolen laptop, disposed disk) can read all data and offline-tamper with the system.'
        Remediation = 'Enable BitLocker with a TPM protector and escrow the recovery key to AD/Entra ID: Enable-BitLocker -MountPoint C: -EncryptionMethod XtsAes256 -TpmProtector.'
        References  = @{ Iso27002 = @('8.24', '7.9', '7.10', '7.14', '8.1'); CisControls = @('3.6', '3.11'); Nist = @('SC-28', 'MP-5') }
        Test        = {
            param($Provider, $Context, $Check)
            $vols = Get-WCBitLockerVolume $Provider
            $os = $vols | Where-Object { $_.VolumeType -eq 'OperatingSystem' } | Select-Object -First 1
            if (-not $os) { return New-WCTestResult -Status Fail -Actual 'No OS volume reported' -Expected 'Protection On' -Message 'BitLocker reports no operating system volume' }
            $ok = $os.ProtectionStatus -eq 'On'
            New-WCTestResult -Status $(if ($ok) { 'Pass' } else { 'Fail' }) -Actual "$($os.MountPoint) protection $($os.ProtectionStatus) $($os.VolumeStatus)".Trim() -Expected 'Protection On' `
                -Message "OS volume $($os.MountPoint): protection $($os.ProtectionStatus), $($os.EncryptionMethod)"
        }
    }
    $common + @{
        Id          = 'WC-CRY-003'
        Title       = 'Fixed data drives are protected by BitLocker'
        Severity    = 'Medium'
        Description = 'Checks that every fixed data volume is encrypted with BitLocker protection on.'
        Rationale   = 'Data volumes often hold the most sensitive information.'
        Remediation = 'Enable BitLocker on each fixed data drive (auto-unlock with the OS drive): Enable-BitLocker -MountPoint D: -RecoveryPasswordProtector; Enable-BitLockerAutoUnlock -MountPoint D:.'
        References  = @{ Iso27002 = @('8.24', '7.10', '7.14'); CisControls = @('3.11'); Nist = @('SC-28') }
        Test        = {
            param($Provider, $Context, $Check)
            $vols = @(Get-WCBitLockerVolume $Provider | Where-Object { $_.VolumeType -eq 'FixedData' })
            if ($vols.Count -eq 0) { return New-WCTestResult -Status NotApplicable -Message 'No fixed data drives' }
            $bad = @($vols | Where-Object { $_.ProtectionStatus -ne 'On' })
            New-WCTestResult -Status $(if ($bad.Count) { 'Fail' } else { 'Pass' }) -Actual @($vols | ForEach-Object { "$($_.MountPoint)=$($_.ProtectionStatus)" }) -Expected 'all On' `
                -Message $(if ($bad.Count) { "Unprotected: $(@($bad.MountPoint) -join ', ')" } else { "All $($vols.Count) fixed data drive(s) protected" })
        }
    }
    $common + @{
        Id          = 'WC-CRY-004'
        Title       = 'BitLocker uses XTS-AES encryption'
        Severity    = 'Low'
        Level       = 'high'
        Description = 'Checks that encrypted fixed volumes use XTS-AES 128 or 256.'
        Rationale   = 'XTS-AES is the recommended mode for fixed disks; AES-CBC without diffuser is weaker against manipulation.'
        Remediation = 'GPO: BitLocker Drive Encryption > Choose drive encryption method and cipher strength = XTS-AES 256-bit, then decrypt and re-encrypt the affected volumes.'
        References  = @{ Iso27002 = @('8.24'); CisControls = @('3.11'); Nist = @('SC-13') }
        Test        = {
            param($Provider, $Context, $Check)
            $vols = @(Get-WCBitLockerVolume $Provider | Where-Object { $_.VolumeType -in 'OperatingSystem', 'FixedData' -and $_.ProtectionStatus -eq 'On' })
            if ($vols.Count -eq 0) { return New-WCTestResult -Status NotApplicable -Message 'No BitLocker-protected fixed volumes' }
            $bad = @($vols | Where-Object { [string]$_.EncryptionMethod -notmatch '^(XtsAes|6|7)' })
            New-WCTestResult -Status $(if ($bad.Count) { 'Fail' } else { 'Pass' }) -Actual @($vols | ForEach-Object { "$($_.MountPoint)=$($_.EncryptionMethod)" }) -Expected 'XtsAes128 or XtsAes256' `
                -Message $(if ($bad.Count) { "Weaker method on: $(@($bad.MountPoint) -join ', ')" } else { 'All protected volumes use XTS-AES' })
        }
    }
)
