# Script checks: Windows service executables (unquoted paths, and binaries writable by non-administrators).
$common = @{ Category = 'Privileges and User Account Control'; Platforms = @('Client', 'Server', 'DomainController') }

@(
    $common + @{
        Id          = 'WC-PRIV-018'
        Title       = 'Service executable paths with spaces are quoted'
        Severity    = 'High'
        Description = 'Lists services (not disabled) whose PathName is unquoted and contains a space before the executable name, e.g. C:\Program Files\Vendor App\svc.exe.'
        Rationale   = 'Windows tries C:\Program.exe, C:\Program Files\Vendor.exe ... in turn for an unquoted path; a user who can write to one of those locations gets code execution as the service account (often SYSTEM).'
        Remediation = 'Quote the ImagePath of each listed service: HKLM\SYSTEM\CurrentControlSet\Services\<name>\ImagePath = "C:\Program Files\Vendor App\svc.exe" -args (or reinstall a fixed version from the vendor).'
        References  = @{ Iso27002 = @('8.2', '8.9', '8.19'); CisControls = @('4.1', '5.4'); Nist = @('CM-6', 'AC-6') }
        Test        = {
            param($Provider, $Context, $Check)
            $svc = @(Get-WCServiceList $Provider)
            if ($svc.Count -eq 0) { return New-WCTestResult -Status NotApplicable -Message 'No services reported' }
            $bad = @($svc | Where-Object {
                    -not $_.Quoted -and $_.StartMode -ne 'Disabled' -and $_.Image -match '\s' -and $_.Image -notmatch '^(\\\?\?\\|\\SystemRoot\\|%SystemRoot%)'
                } | ForEach-Object { "$($_.Name): $($_.PathName)" })
            if ($bad.Count) { return New-WCTestResult -Status Fail -Actual $bad -Expected 'no unquoted service paths with spaces' -Message "Unquoted service path(s): $($bad -join '; ')" -Evidence $bad }
            New-WCTestResult -Status Pass -Actual '(none)' -Expected 'no unquoted service paths with spaces' -Message "$($svc.Count) service path(s) checked"
        }
    }
    $common + @{
        Id          = 'WC-PRIV-019'
        Title       = 'Service executables cannot be modified by non-administrators'
        Severity    = 'High'
        Description = 'Reads the access control list of every service executable and fails when a principal other than SYSTEM, Administrators, TrustedInstaller or domain/enterprise admins has write, modify, delete, change-permission or take-ownership rights.'
        Rationale   = 'A user who can replace or modify a service binary runs code as the service account at the next service start, usually SYSTEM: a classic local privilege escalation.'
        Remediation = 'Reset the permissions on the listed files and their folders so that only SYSTEM, Administrators and TrustedInstaller can write (Users: Read & execute), e.g. icacls "<file>" /reset, or reinstall the software in %ProgramFiles%.'
        References  = @{ Iso27002 = @('8.2', '8.3', '8.19'); CisControls = @('3.3', '5.4'); Nist = @('AC-3', 'AC-6', 'CM-5') }
        RequiresAdmin = $false
        Test        = {
            param($Provider, $Context, $Check)
            $svc = @(Get-WCServiceList $Provider)
            if ($svc.Count -eq 0) { return New-WCTestResult -Status NotApplicable -Message 'No services reported' }
            $trusted = '^(S-1-5-18|S-1-5-32-544|S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464|S-1-3-0|S-1-5-21-.+-(512|519))$'
            # WriteData/AppendData/WriteExtendedAttributes/WriteAttributes/Delete/WRITE_DAC/WRITE_OWNER plus GENERIC_ALL/GENERIC_WRITE.
            $writeMask = 0x2 -bor 0x4 -bor 0x10 -bor 0x100 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000
            $checked = 0; $unreadable = @()
            $bad = foreach ($path in @($svc | ForEach-Object { $_.Image } | Where-Object { $_ } | Select-Object -Unique)) {
                $acl = $Provider.GetFileAcl($path)
                if ($null -eq $acl) { $unreadable += $path; continue }
                $checked++
                $who = foreach ($a in @($acl)) {
                    if ([string]$a.AccessControlType -ne 'Allow' -or $a.InheritOnly) { continue }
                    if ([string]$a.Sid -match $trusted) { continue }
                    $write = if ($null -ne $a.RightsValue -and "$($a.RightsValue)" -ne '') { ([int64]$a.RightsValue -band $writeMask) -ne 0 } else { [string]$a.Rights -match 'FullControl|Modify|Write|AppendData|CreateFiles|Delete|ChangePermissions|TakeOwnership' }
                    if ($write) { "$(if ($a.Identity) { $a.Identity } else { $a.Sid })=$($a.Rights)" }
                }
                if ($who) { "$($path): $(@($who) -join ', ')" }
            }
            $bad = @($bad)
            if ($bad.Count) { return New-WCTestResult -Status Fail -Actual $bad -Expected 'only administrators can write' -Message "Writable service executable(s): $($bad -join '; ')" -Evidence $bad }
            if ($checked -eq 0) { return New-WCTestResult -Status Error -Message "Could not read the permissions of any service executable ($($unreadable.Count) path(s))" }
            New-WCTestResult -Status Pass -Actual '(none)' -Expected 'only administrators can write' -Message "$checked service executable(s) checked$(if ($unreadable.Count) { ", $($unreadable.Count) not readable" })"
        }
    }
)
