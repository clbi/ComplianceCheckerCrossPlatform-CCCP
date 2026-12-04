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
    $common + @{
        Id          = 'WC-CRY-005'
        Title       = 'BitLocker recovery key is backed up to AD DS or Entra ID'
        Severity    = 'Medium'
        Description = 'Checks that every BitLocker-protected fixed volume has a recovery password that has been escrowed: policy requires backup to AD DS before BitLocker is enabled (FVE OSActiveDirectoryBackup/OSRequireActiveDirectoryBackup = 1 for the OS drive, FDVActiveDirectoryBackup/FDVRequireActiveDirectoryBackup = 1 for data drives; Intune sets the same values), or the BitLocker Management event log records a successful backup to Entra ID (event 845) or AD DS (event 784).'
        Rationale   = 'Without an escrowed recovery key a TPM or firmware change, forgotten PIN or disk move makes the data unrecoverable, and an unmanaged key cannot be rotated after it has been shown to a user.'
        Remediation = 'GPO: BitLocker Drive Encryption > Operating System Drives (and Fixed Data Drives) > Choose how BitLocker-protected drives can be recovered = Enabled, Save BitLocker recovery information to AD DS + Do not enable BitLocker until recovery information is stored (Intune: Endpoint security > Disk encryption). Escrow an existing key: BackupToAAD-BitLockerKeyProtector or Backup-BitLockerKeyProtector -MountPoint C: -KeyProtectorId <id>.'
        References  = @{ Iso27002 = @('8.24', '8.13'); CisControls = @('3.11', '11.1'); Nist = @('SC-12', 'CP-9') }
        Test        = {
            param($Provider, $Context, $Check)
            $all = Get-WCBitLockerVolume $Provider
            $vols = @($all | Where-Object { $_.VolumeType -in 'OperatingSystem', 'FixedData' -and $_.ProtectionStatus -eq 'On' })
            if ($vols.Count -eq 0) { return New-WCTestResult -Status NotApplicable -Message 'No BitLocker-protected fixed volumes (see WC-CRY-002)' }
            $expected = 'recovery password escrowed to AD DS or Entra ID'
            $fve = 'HKLM:\SOFTWARE\Policies\Microsoft\FVE'
            $events = @($Provider.GetEventRecords('Microsoft-Windows-BitLocker/BitLocker Management', @(845, 784), 20))
            $logged = @(foreach ($e in $events) {
                    $where = if ([int](Get-WCValue $e 'Id') -eq 845) { 'Entra ID' } else { 'AD DS' }
                    $when = Get-WCValue $e 'TimeCreated'
                    "backup to $where logged$(if ($when) { " $when" })"
                }) | Select-Object -Unique
            $ok = @(); $bad = @()
            foreach ($v in $vols) {
                $protectors = @($v.KeyProtectors | ForEach-Object { [string]$_ })
                if ($protectors.Count -and -not ($protectors -match 'RecoveryPassword|^3$')) { $bad += "$($v.MountPoint) no recovery password protector ($($protectors -join ', '))"; continue }
                $prefix = if ($v.VolumeType -eq 'OperatingSystem') { 'OS' } else { 'FDV' }
                $backup = $Provider.GetRegistryValue($fve, "$($prefix)ActiveDirectoryBackup"); $require = $Provider.GetRegistryValue($fve, "$($prefix)RequireActiveDirectoryBackup")
                $evidence = @($logged)
                if ($null -ne $backup -and [int]$backup -eq 1 -and $null -ne $require -and [int]$require -eq 1) { $evidence += 'policy requires the key to be stored in AD DS before encryption' }
                if ($evidence.Count) { $ok += "$($v.MountPoint) $($evidence -join '; ')" }
                else { $bad += "$($v.MountPoint) no backup event and no policy requiring backup" }
            }
            if ($bad.Count) { return New-WCTestResult -Status Fail -Actual $bad -Expected $expected -Message "Recovery key not shown to be escrowed: $($bad -join '; ')" }
            New-WCTestResult -Status Pass -Actual $ok -Expected $expected -Message ($ok -join '; ')
        }
    }
)
