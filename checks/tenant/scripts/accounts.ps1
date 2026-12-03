# Entra ID accounts and application credentials (Microsoft Graph: User.Read.All/Directory.Read.All, AuditLog.Read.All, Application.Read.All).

$common = @{ Category = 'Entra ID - accounts'; Platforms = @('Tenant'); OS = @('Tenant') }
$check = { param($h) $r = $common.Clone(); foreach ($k in $h.Keys) { $r[$k] = $h[$k] }; $r }

@(
    & $check @{
        Id          = 'WC-ENTRA-022'
        Title       = 'No inactive guest accounts'
        Severity    = 'Medium'
        Description = 'Lists enabled guest accounts that have not signed in within InactiveAccountDays (signInActivity needs Entra ID P1 and AuditLog.Read.All).'
        Rationale   = 'Forgotten guests keep access to Teams, SharePoint and applications after the collaboration has ended, and their home accounts are outside your control.'
        Remediation = 'Remove or disable inactive guests, and use access reviews (Entra ID Governance) for guests in groups and Teams.'
        References  = @{ Iso27002 = @('5.18', '5.19'); CisControls = @('5.3'); Nist = @('AC-2(3)'); Other = @('CIS Microsoft 365 Foundations 5.3.2') }
        Test        = {
            param($Provider, $Context, $Check)
            $r = Get-WCInactiveAccount $Provider $Context 'Guest'
            New-WCOffenderResult -Offenders $r.Stale -Checked $r.Users.Count -What 'enabled guest accounts' -Expected "sign-in within $($r.Days) days" -Problem "have not signed in for $($r.Days) days"
        }
    }
    & $check @{
        Id          = 'WC-ENTRA-023'
        Title       = 'No inactive member accounts'
        Severity    = 'Medium'
        Description = 'Lists enabled member accounts older than InactiveAccountDays that have not signed in within that time.'
        Rationale   = 'Accounts of people who have left, or that were never used, are an easy way in: nobody notices when they are used.'
        Remediation = 'Disable or delete accounts that are no longer needed and fix the leaver process; shared mailboxes and resource accounts should be disabled for sign-in.'
        References  = @{ Iso27002 = @('5.18', '5.16'); CisControls = @('5.3'); Nist = @('AC-2(3)') }
        Test        = {
            param($Provider, $Context, $Check)
            $r = Get-WCInactiveAccount $Provider $Context 'Member'
            New-WCOffenderResult -Offenders $r.Stale -Checked $r.Users.Count -What 'enabled member accounts' -Expected "sign-in within $($r.Days) days" -Problem "have not signed in for $($r.Days) days"
        }
    }
    & $check @{
        Id          = 'WC-ENTRA-024'
        Title       = 'Application client secrets have a limited lifetime'
        Severity    = 'Low'
        Description = 'Lists app registrations with client secrets valid for longer than MaxAppSecretDays.'
        Rationale   = 'Long-lived secrets end up in scripts and configuration files and stay valid long after they leak; certificates or managed identities are better.'
        Remediation = 'Replace long-lived secrets with certificates, federated credentials or managed identities, or with secrets of at most the allowed lifetime. An app management policy can enforce the limit.'
        References  = @{ Iso27002 = @('5.17', '8.24'); CisControls = @('5.2'); Nist = @('IA-5(1)') }
        Test        = {
            param($Provider, $Context, $Check)
            $max = [int](Get-WCParameter $Context 'MaxAppSecretDays' 365)
            $apps = @(Get-WCGraph $Provider '/applications?$select=displayName,appId,passwordCredentials')
            $withSecrets = @($apps | Where-Object { @($_.passwordCredentials).Count })
            $bad = foreach ($a in $withSecrets) {
                $long = @($a.passwordCredentials | Where-Object {
                        $s = ConvertTo-WCUtcDate $_.startDateTime; $e = ConvertTo-WCUtcDate $_.endDateTime
                        $s -and $e -and ($e - $s).TotalDays -gt $max + 1 -and $e -gt (ConvertTo-WCUtcDate $Context.Now)
                    })
                if ($long.Count) { "$($a.displayName) ($($long.Count) secret(s))" }
            }
            New-WCOffenderResult -Offenders @($bad) -Checked $withSecrets.Count -What 'applications with client secrets' -Expected "secrets valid <= $max days" -Problem "have secrets valid for more than $max days"
        }
    }
    & $check @{
        Id          = 'WC-TENANT-001'
        Title       = 'Microsoft Secure Score meets the target'
        Severity    = 'Medium'
        Category    = 'Microsoft 365 - posture'
        Description = 'Reads the latest Microsoft Secure Score and compares it (percent of the maximum) with the profile parameter MinSecureScorePercent.'
        Rationale   = "Secure Score summarises Microsoft's own recommendations for identity, devices, apps and data; a low or falling score shows that the tenant drifts from good practice."
        Remediation = 'Microsoft Defender portal > Exposure management > Secure Score: work through the recommended actions, starting with the ones with the highest impact.'
        References  = @{ Iso27002 = @('5.36', '8.8'); CisControls = @('4.1'); Nist = @('CA-7') }
        Test        = {
            param($Provider, $Context, $Check)
            $min = [double](Get-WCParameter $Context 'MinSecureScorePercent' 60)
            $s = @(Get-WCGraph $Provider '/security/secureScores?$top=1')[0]
            if (-not $s -or -not $s.maxScore) { return New-WCTestResult -Status Skipped -Message 'No Secure Score is available for this tenant yet' }
            $pct = [math]::Round(100 * [double]$s.currentScore / [double]$s.maxScore, 1)
            New-WCTestResult -Status $(if ($pct -ge $min) { 'Pass' } else { 'Fail' }) -Actual "$pct %" -Expected ">= $min %" -Message "Secure Score $([math]::Round([double]$s.currentScore, 1)) of $([math]::Round([double]$s.maxScore, 1)) ($pct %) on $((ConvertTo-WCUtcDate $s.createdDateTime).ToString('yyyy-MM-dd'))"
        }
    }
)
