# Script check: Microsoft Defender for Endpoint (EDR sensor) is onboarded and running.
@{
    Id          = 'WC-MAL-031'
    Title       = 'Microsoft Defender for Endpoint sensor is onboarded and running'
    Severity    = 'Medium'
    Level       = 'high'
    Category    = 'Malware protection'
    Description = 'Checks that the Windows Defender Advanced Threat Protection service (Sense) is running and the device is onboarded (HKLM\SOFTWARE\Microsoft\Windows Advanced Threat Protection\Status OnboardingState = 1).'
    Rationale   = 'An EDR sensor records process, network and file activity centrally, detects attacks that signature-based antivirus misses and lets responders isolate the device.'
    Remediation = 'Onboard the device to Microsoft Defender for Endpoint (Intune, Configuration Manager, GPO or the local onboarding script from the Defender portal). If the organisation uses another EDR product, exclude WC-MAL-031 in the profile and document the decision.'
    References  = @{ Iso27002 = @('8.7', '8.16'); CisControls = @('10.1', '13.2'); Nist = @('SI-4', 'SI-3', 'IR-4') }
    Test        = {
        param($Provider, $Context, $Check)
        $svc = $Provider.GetService('Sense')
        $state = $Provider.GetRegistryValue('HKLM:\SOFTWARE\Microsoft\Windows Advanced Threat Protection\Status', 'OnboardingState')
        $onboarded = $null -ne $state -and [int]$state -eq 1
        $expected = 'Sense running, OnboardingState = 1'
        if (-not $svc) {
            return New-WCTestResult -Status Fail -Actual 'Sense service not installed' -Expected $expected `
                -Message 'Microsoft Defender for Endpoint is missing: the Sense service is not installed. Onboard the device, or exclude this check if another EDR product is used.'
        }
        $actual = "Sense $($svc.Status) ($($svc.StartType)), OnboardingState = $(if ($null -eq $state) { 'not set' } else { $state })"
        if ([string]$svc.Status -ne 'Running' -or -not $onboarded) {
            $why = if (-not $onboarded) { 'the device is not onboarded to Microsoft Defender for Endpoint' } else { 'the Sense service is not running' }
            return New-WCTestResult -Status Fail -Actual $actual -Expected $expected -Message "Microsoft Defender for Endpoint is not active: $why."
        }
        New-WCTestResult -Status Pass -Actual $actual -Expected $expected -Message 'Defender for Endpoint sensor is onboarded and running'
    }
}
