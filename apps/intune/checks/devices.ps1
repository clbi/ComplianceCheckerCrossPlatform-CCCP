# Intune managed devices (Microsoft Graph: DeviceManagementManagedDevices.Read.All).
@(
    @{
        Id          = 'WC-INTUNE-003'
        Title       = 'Managed devices are compliant'
        Severity    = 'Medium'
        Category    = 'Microsoft Intune'
        Platforms   = @('Tenant'); OS = @('Tenant')
        Description = 'Counts Intune managed devices whose compliance state is noncompliant and compares the share with MaxNonCompliantDevicePercent.'
        Rationale   = 'Non-compliant devices lack encryption, updates or protection that the organisation requires, and are a way in for malware.'
        Remediation = 'Intune admin center > Devices > Monitor > Noncompliant devices: fix or retire the devices; require compliant devices in Conditional Access.'
        References  = @{ Iso27002 = @('8.1', '8.8'); CisControls = @('4.1'); Nist = @('CM-6') }
        Test        = {
            param($Provider, $Context, $Check)
            $max = [double](Get-WCParameter $Context 'MaxNonCompliantDevicePercent' 5)
            $devices = @(Get-WCGraph $Provider '/deviceManagement/managedDevices?$select=deviceName,operatingSystem,complianceState,userPrincipalName')
            if (-not $devices.Count) { return New-WCTestResult -Status NotApplicable -Message 'No devices are managed by Intune' }
            $bad = @($devices | Where-Object { [string]$_.complianceState -eq 'noncompliant' })
            $pct = [math]::Round(100 * $bad.Count / $devices.Count, 1)
            New-WCTestResult -Status $(if ($pct -le $max) { 'Pass' } else { 'Fail' }) -Actual "$pct %" -Expected "<= $max % noncompliant" `
                -Message "$($bad.Count) of $($devices.Count) devices are noncompliant$(if ($bad.Count) { ': ' + (Format-WCOffenderList @($bad | ForEach-Object { "$($_.deviceName) ($($_.operatingSystem))" })) })"
        }
    }
)
