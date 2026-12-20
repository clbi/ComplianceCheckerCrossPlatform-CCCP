# Script check: event logs are forwarded to a central collector (Windows counterpart of WC-LNX-LOG-022).
@{
    Id          = 'WC-LOG-061'
    Title       = 'Event logs are sent to a central log collector'
    Severity    = 'Medium'
    Category    = 'Logging and auditing'
    Description = 'Passes when Windows Event Forwarding has a subscription manager configured (HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager) and the WinRM service is running, or when a known log shipping agent service is running (Azure Monitor Agent, Log Analytics/SCOM, Splunk, Elastic, Winlogbeat, NXLog, Wazuh, WinCollect, Datadog, Fluent Bit, OpenTelemetry Collector, Graylog Sidecar, Rapid7, LogRhythm, Snare, socd-agent).'
    Rationale   = 'Logs kept only on the host can be cleared by an attacker with administrative rights; central collection preserves evidence and enables monitoring (SIEM).'
    Remediation = 'Configure Windows Event Forwarding (GPO: Administrative Templates > Windows Components > Event Forwarding > Configure target Subscription Manager = Server=http://collector:5985/wsman/SubscriptionManager/WEC) or install a log shipping agent. A different agent can be added to this check''s list.'
    References  = @{ Iso27002 = @('8.15', '8.16'); CisControls = @('8.9'); Nist = @('AU-4(1)', 'AU-6', 'AU-9(2)') }
    Test        = {
        param($Provider, $Context, $Check)
        $agents = [ordered]@{
            'AzureMonitorAgent' = 'Azure Monitor Agent'; 'HealthService' = 'Log Analytics / SCOM agent'; 'SplunkForwarder' = 'Splunk Universal Forwarder'
            'Elastic Agent' = 'Elastic Agent'; 'winlogbeat' = 'Winlogbeat'; 'nxlog' = 'NXLog'; 'WazuhSvc' = 'Wazuh agent'; 'OssecSvc' = 'OSSEC/Wazuh agent'
            'WinCollect' = 'IBM QRadar WinCollect'; 'datadogagent' = 'Datadog Agent'; 'fluent-bit' = 'Fluent Bit'; 'otelcol-contrib' = 'OpenTelemetry Collector'
            'graylog-sidecar' = 'Graylog Sidecar'; 'ir_agent' = 'Rapid7 Insight Agent'; 'scsm' = 'LogRhythm System Monitor'; 'Snare' = 'Snare agent'
            'socd-agent' = 'socd agent'
        }
        $found = @(foreach ($name in $agents.Keys) {
                $s = $Provider.GetService($name)
                if ($s -and [string]$s.Status -eq 'Running') { "$($agents[$name]) ($name)" }
            })
        $sm = $Provider.GetRegistryValues('HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager')
        $targets = @(if ($sm) { foreach ($k in $sm.Keys) { if ([string]$sm[$k] -match 'Server\s*=') { [string]$sm[$k] } } })
        if ($targets.Count) {
            $winrm = $Provider.GetService('WinRM')
            if ($winrm -and [string]$winrm.Status -eq 'Running') { $found += "Windows Event Forwarding -> $(($targets | ForEach-Object { ($_ -split ',')[0] -replace '^Server\s*=\s*', '' }) -join ', ')" }
            elseif (-not $found.Count) {
                return New-WCTestResult -Status Fail -Actual 'WEF subscription manager set, WinRM not running' -Expected 'WEF subscription or a running log agent' `
                    -Message 'A Windows Event Forwarding subscription manager is configured but the WinRM service is not running, so no events are forwarded'
            }
        }
        if ($found.Count) { return New-WCTestResult -Status Pass -Actual $found -Expected 'WEF subscription or a running log agent' -Message "Logs are forwarded by: $($found -join '; ')" }
        New-WCTestResult -Status Fail -Actual '(none)' -Expected 'WEF subscription or a running log agent' -Message 'No Windows Event Forwarding subscription and no known log shipping agent is running'
    }
}
