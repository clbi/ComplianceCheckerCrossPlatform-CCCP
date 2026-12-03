# Mail domains (SPF and DMARC in public DNS) and shared mailboxes.
# Microsoft Graph (Domain.Read.All, User.Read.All), public DNS and Exchange Online (Get-Mailbox).

$common = @{ Category = 'Exchange Online - mail domains'; Platforms = @('Tenant'); OS = @('Tenant') }
$check = { param($h) $r = $common.Clone(); foreach ($k in $h.Keys) { $r[$k] = $h[$k] }; $r }

@(
    & $check @{
        Id          = 'WC-EXO-012'
        Title       = 'Every mail domain publishes an SPF record that ends in -all or ~all'
        Severity    = 'Medium'
        Description = 'For every verified domain that is used for email (not *.onmicrosoft.com), reads the SPF TXT record in public DNS.'
        Rationale   = 'SPF tells receivers which servers may send mail for the domain; without it, or with ?all/+all, anyone can spoof the domain.'
        Remediation = 'Publish a TXT record such as "v=spf1 include:spf.protection.outlook.com -all" (plus your other senders). Domains that do not send mail: "v=spf1 -all".'
        References  = @{ Iso27002 = @('8.23', '5.14'); CisControls = @('9.5'); Nist = @('SC-8'); Other = @('CIS Microsoft 365 Foundations 2.1.8') }
        Test        = {
            param($Provider, $Context, $Check)
            $domains = @(Get-WCMailDomain $Provider)
            $bad = foreach ($d in $domains) {
                $spf = @($Provider.ResolveDns($d, 'TXT') | Where-Object { $_ -match '^\s*v=spf1\b' })
                if ($spf.Count -eq 0) { "$d (no SPF record)" }
                elseif ($spf.Count -gt 1) { "$d ($($spf.Count) SPF records)" }
                elseif ($spf[0] -notmatch '\s[-~]all\s*$') { "$d ($($spf[0]))" }
            }
            New-WCOffenderResult -Offenders @($bad) -Checked $domains.Count -What 'mail domains' -Expected 'one SPF record ending in -all or ~all' -Problem 'have a missing or weak SPF record'
        }
    }
    & $check @{
        Id          = 'WC-EXO-013'
        Title       = 'Every mail domain publishes a DMARC policy of quarantine or reject'
        Severity    = 'Medium'
        Description = 'For every verified domain that is used for email (not *.onmicrosoft.com), reads the _dmarc TXT record in public DNS and checks p=quarantine or p=reject.'
        Rationale   = 'DMARC tells receivers what to do with mail that fails SPF and DKIM; p=none only reports and does not stop spoofing of your domains.'
        Remediation = 'Publish "_dmarc.<domain> TXT v=DMARC1; p=reject; rua=mailto:..." (start with p=quarantine and reporting, then move to reject).'
        References  = @{ Iso27002 = @('8.23', '5.14'); CisControls = @('9.5'); Nist = @('SC-8'); Other = @('CIS Microsoft 365 Foundations 2.1.10') }
        Test        = {
            param($Provider, $Context, $Check)
            $domains = @(Get-WCMailDomain $Provider)
            $bad = foreach ($d in $domains) {
                $rec = @($Provider.ResolveDns("_dmarc.$d", 'TXT') | Where-Object { $_ -match '^\s*v=DMARC1\b' })
                if (-not $rec.Count) { "$d (no DMARC record)" }
                elseif ($rec[0] -notmatch ';\s*p\s*=\s*(quarantine|reject)\b') { "$d ($($rec[0]))" }
            }
            New-WCOffenderResult -Offenders @($bad) -Checked $domains.Count -What 'mail domains' -Expected 'DMARC p=quarantine or p=reject' -Problem 'have no enforcing DMARC policy'
        }
    }
    & $check @{
        Id          = 'WC-EXO-014'
        Title       = 'Sign-in is blocked for shared mailboxes'
        Severity    = 'Medium'
        Category    = 'Exchange Online'
        Description = 'Lists shared mailboxes (Get-Mailbox -RecipientTypeDetails SharedMailbox) whose Entra ID account is enabled for sign-in.'
        Rationale   = 'Shared mailboxes are used through delegated access; an enabled account has a password nobody owns and can be signed in to directly.'
        Remediation = 'Microsoft 365 admin center > Users > Active users > the shared mailbox > Block sign-in, or Update-MgUser -UserId <id> -AccountEnabled:$false'
        References  = @{ Iso27002 = @('5.16', '8.5'); CisControls = @('5.3'); Nist = @('AC-2'); Other = @('CIS Microsoft 365 Foundations 1.2.2') }
        Test        = {
            param($Provider, $Context, $Check)
            $shared = @(Get-WCExo $Provider 'Get-Mailbox' @{ RecipientTypeDetails = 'SharedMailbox'; ResultSize = 'Unlimited' })
            $enabled = @(Get-WCGraph $Provider '/users?$select=displayName,userPrincipalName,userType,accountEnabled,createdDateTime,signInActivity' | Where-Object { $_.accountEnabled } | ForEach-Object { [string]$_.id })
            $bad = @($shared | Where-Object { [string]$_.ExternalDirectoryObjectId -in $enabled } | ForEach-Object { [string]$_.UserPrincipalName })
            New-WCOffenderResult -Offenders $bad -Checked $shared.Count -What 'shared mailboxes' -Expected 'sign-in blocked' -Problem 'can be signed in to'
        }
    }
)
