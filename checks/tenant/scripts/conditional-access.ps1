# Entra ID Conditional Access: multi-factor authentication, legacy authentication, risk and device code flow.
# Read through the tenant provider (Microsoft Graph: Policy.Read.All).

$common = @{ Category = 'Entra ID - Conditional Access'; Platforms = @('Tenant'); OS = @('Tenant') }
$check = { param($h) $r = $common.Clone(); foreach ($k in $h.Keys) { $r[$k] = $h[$k] }; $r }

@(
    & $check @{
        Id          = 'WC-ENTRA-011'
        Title       = 'Multi-factor authentication is required for all users'
        Severity    = 'Critical'
        Description = 'Checks that an enabled Conditional Access policy requires MFA (or an authentication strength) for all users and all cloud apps, or that security defaults are enabled.'
        Rationale   = 'Passwords alone are phished, sprayed and reused. MFA for every user stops the vast majority of account takeovers in Microsoft 365.'
        Remediation = 'Entra admin center > Protection > Conditional Access: create a policy for All users (exclude only emergency access accounts), All resources, Grant: Require multifactor authentication (or an authentication strength). Small tenants without Entra ID P1 can enable security defaults instead.'
        References  = @{ Iso27002 = @('8.5', '5.17'); CisControls = @('6.3', '6.4'); Nist = @('IA-2(1)', 'IA-2(2)'); Other = @('CIS Microsoft 365 Foundations 5.2.2.2') }
        Test        = {
            param($Provider, $Context, $Check)
            $m = @(Get-WCConditionalAccessPolicy $Provider | Where-Object { Test-WCCaPolicy $_ -Users All -AllApps -Grant mfa })
            if ($m.Count) { return New-WCTestResult -Status Pass -Actual $m[0].displayName -Expected 'MFA for all users and apps' -Message "Policy '$($m[0].displayName)' requires MFA for all users$(Get-WCCaExclusionNote $m[0])" }
            if (Test-WCSecurityDefault $Provider) { return New-WCTestResult -Status Pass -Actual 'Security defaults' -Expected 'MFA for all users and apps' -Message 'Security defaults are enabled (MFA registration and MFA when needed)' }
            New-WCTestResult -Status Fail -Actual 'none' -Expected 'MFA for all users and apps' -Message 'No enabled Conditional Access policy requires MFA for all users and all apps, and security defaults are off'
        }
    }
    & $check @{
        Id          = 'WC-ENTRA-012'
        Title       = 'Multi-factor authentication is required for administrator roles'
        Severity    = 'Critical'
        Description = 'Checks that enabled Conditional Access policies require MFA for the highly privileged directory roles (Global, Privileged Role, Security, Exchange, SharePoint, User, Conditional Access, Application administrators ...), or that security defaults are enabled.'
        Rationale   = 'A compromised administrator account gives control over the whole tenant.'
        Remediation = 'Conditional Access: a policy that includes the administrator directory roles (or all users), All resources, Grant: Require multifactor authentication or the built-in "Phishing-resistant MFA" authentication strength.'
        References  = @{ Iso27002 = @('8.5', '8.2'); CisControls = @('6.5'); Nist = @('IA-2(1)'); Other = @('CIS Microsoft 365 Foundations 5.2.2.1') }
        Test        = {
            param($Provider, $Context, $Check)
            $roles = [ordered]@{} + $script:WCEntraRoles
            $roles.Remove('Billing Administrator'); $roles.Remove('Helpdesk Administrator')
            $pols = @(Get-WCConditionalAccessPolicy $Provider | Where-Object { Test-WCCaPolicy $_ -Users @() -AllApps -Grant mfa })
            if (-not $pols.Count -and (Test-WCSecurityDefault $Provider)) { return New-WCTestResult -Status Pass -Actual 'Security defaults' -Expected 'MFA for every admin role' -Message 'Security defaults are enabled (administrators must always use MFA)' }
            $missing = foreach ($name in $roles.Keys) {
                $id = $roles[$name]
                $covered = @($pols | Where-Object { @(Get-WCTenantList $_ 'conditions/users/includeUsers') -contains 'All' -or @(Get-WCTenantList $_ 'conditions/users/includeRoles') -contains $id })
                if (-not $covered.Count) { $name }
            }
            $missing = @($missing)
            if (-not $missing.Count) { return New-WCTestResult -Status Pass -Actual "$($roles.Count) roles" -Expected 'MFA for every admin role' -Message "MFA is required for all $($roles.Count) administrator roles by: $((@($pols.displayName) | Select-Object -Unique) -join ', ')" }
            New-WCTestResult -Status Fail -Actual "$($missing.Count) roles without MFA" -Expected 'MFA for every admin role' -Message "No enabled policy requires MFA for: $($missing -join ', ')"
        }
    }
    & $check @{
        Id          = 'WC-ENTRA-013'
        Title       = 'Legacy authentication is blocked'
        Severity    = 'High'
        Description = 'Checks that an enabled Conditional Access policy blocks legacy authentication clients (Exchange ActiveSync and other clients) for all users, or that security defaults are enabled.'
        Rationale   = 'Legacy protocols (POP, IMAP, SMTP AUTH, older Office clients) cannot do MFA and are the main target of password spraying.'
        Remediation = 'Conditional Access: a policy for All users, All resources, Conditions > Client apps: Exchange ActiveSync clients and Other clients, Grant: Block access.'
        References  = @{ Iso27002 = @('8.5', '8.20'); CisControls = @('4.8', '6.3'); Nist = @('IA-2', 'CM-7'); Other = @('CIS Microsoft 365 Foundations 5.2.2.3') }
        Test        = {
            param($Provider, $Context, $Check)
            $m = @(Get-WCConditionalAccessPolicy $Provider | Where-Object { Test-WCCaPolicy $_ -Users All -AllApps -Grant block -ClientAppTypes 'exchangeActiveSync', 'other' })
            if ($m.Count) { return New-WCTestResult -Status Pass -Actual $m[0].displayName -Expected 'Legacy authentication blocked' -Message "Policy '$($m[0].displayName)' blocks legacy authentication$(Get-WCCaExclusionNote $m[0])" }
            if (Test-WCSecurityDefault $Provider) { return New-WCTestResult -Status Pass -Actual 'Security defaults' -Expected 'Legacy authentication blocked' -Message 'Security defaults are enabled (legacy authentication is blocked)' }
            New-WCTestResult -Status Fail -Actual 'none' -Expected 'Legacy authentication blocked' -Message 'No enabled Conditional Access policy blocks Exchange ActiveSync and other legacy clients for all users'
        }
    }
    & $check @{
        Id          = 'WC-ENTRA-014'
        Title       = 'Administrators must use phishing-resistant MFA'
        Severity    = 'High'
        Level       = 'high'
        Description = 'Checks that an enabled Conditional Access policy requires the built-in "Phishing-resistant MFA" authentication strength (FIDO2, passkeys, Windows Hello for Business, certificates) for Global Administrators.'
        Rationale   = 'Adversary-in-the-middle phishing kits capture ordinary MFA codes and push approvals; phishing-resistant methods are bound to the real sign-in site.'
        Remediation = 'Conditional Access: a policy that includes the administrator roles, All resources, Grant: Require authentication strength "Phishing-resistant MFA". Register FIDO2 keys or passkeys for administrators first.'
        References  = @{ Iso27002 = @('8.5', '8.2'); CisControls = @('6.5'); Nist = @('IA-2(6)'); Other = @('CIS Microsoft 365 Foundations 5.2.2.5') }
        Test        = {
            param($Provider, $Context, $Check)
            $ga = $script:WCEntraRoles['Global Administrator']
            $m = @(Get-WCConditionalAccessPolicy $Provider | Where-Object { Test-WCCaPolicy $_ -Users @($ga) -AllApps -Grant '00000000-0000-0000-0000-000000000004' })
            if ($m.Count) { return New-WCTestResult -Status Pass -Actual $m[0].displayName -Expected 'Phishing-resistant MFA for administrators' -Message "Policy '$($m[0].displayName)' requires phishing-resistant MFA" }
            New-WCTestResult -Status Fail -Actual 'none' -Expected 'Phishing-resistant MFA for administrators' -Message 'No enabled Conditional Access policy requires the "Phishing-resistant MFA" authentication strength for Global Administrators'
        }
    }
    & $check @{
        Id          = 'WC-ENTRA-015'
        Title       = 'Risky sign-ins require MFA or are blocked'
        Severity    = 'Medium'
        Level       = 'high'
        Description = 'Checks that an enabled Conditional Access policy for all users acts on high sign-in risk (Entra ID Protection, needs Entra ID P2) by requiring MFA or blocking.'
        Rationale   = 'Sign-in risk detects token theft, anonymous IP addresses, impossible travel and password spray; acting on it automatically stops attacks in progress.'
        Remediation = 'Conditional Access: All users, All resources, Conditions > Sign-in risk: High and Medium, Grant: Require multifactor authentication (Entra ID P2).'
        References  = @{ Iso27002 = @('8.5', '8.16'); CisControls = @('13.1'); Nist = @('SI-4', 'AC-7'); Other = @('CIS Microsoft 365 Foundations 5.2.2.7') }
        Test        = {
            param($Provider, $Context, $Check)
            $m = @(Get-WCConditionalAccessPolicy $Provider | Where-Object { Test-WCCaPolicy $_ -Users All -AllApps -Grant mfa -RiskKind signInRiskLevels -RiskLevels 'high' })
            if ($m.Count) { return New-WCTestResult -Status Pass -Actual $m[0].displayName -Expected 'Sign-in risk policy' -Message "Policy '$($m[0].displayName)' handles risky sign-ins (levels: $((Get-WCTenantProperty $m[0] 'conditions/signInRiskLevels') -join ', '))" }
            New-WCTestResult -Status Fail -Actual 'none' -Expected 'Sign-in risk policy' -Message 'No enabled Conditional Access policy requires MFA or blocks high-risk sign-ins for all users'
        }
    }
    & $check @{
        Id          = 'WC-ENTRA-016'
        Title       = 'High-risk users must change their password or are blocked'
        Severity    = 'Medium'
        Level       = 'high'
        Description = 'Checks that an enabled Conditional Access policy for all users acts on high user risk (leaked credentials, confirmed compromise; Entra ID P2) with a secure password change or a block.'
        Rationale   = 'Credentials found in leaks or flagged as compromised must be replaced before an attacker uses them.'
        Remediation = 'Conditional Access: All users, All resources, Conditions > User risk: High, Grant: Require risk remediation / password change (with MFA).'
        References  = @{ Iso27002 = @('5.17', '8.16'); CisControls = @('5.2'); Nist = @('IA-5'); Other = @('CIS Microsoft 365 Foundations 5.2.2.6') }
        Test        = {
            param($Provider, $Context, $Check)
            $m = @(Get-WCConditionalAccessPolicy $Provider | Where-Object { Test-WCCaPolicy $_ -Users All -AllApps -Grant passwordChange -RiskKind userRiskLevels -RiskLevels 'high' })
            if ($m.Count) { return New-WCTestResult -Status Pass -Actual $m[0].displayName -Expected 'User risk policy' -Message "Policy '$($m[0].displayName)' handles high-risk users" }
            New-WCTestResult -Status Fail -Actual 'none' -Expected 'User risk policy' -Message 'No enabled Conditional Access policy requires a password change or blocks high-risk users'
        }
    }
    & $check @{
        Id          = 'WC-ENTRA-017'
        Title       = 'Device code flow is blocked'
        Severity    = 'Medium'
        Level       = 'high'
        Description = 'Checks that an enabled Conditional Access policy blocks the device code authentication flow for all users (conditions.authenticationFlows).'
        Rationale   = 'Device code phishing lets an attacker obtain tokens for a user by sending a code to enter at microsoft.com/devicelogin; few organisations need this flow.'
        Remediation = 'Conditional Access: All users (exclude the few accounts that need it), All resources, Conditions > Authentication flows: Device code flow, Grant: Block access.'
        References  = @{ Iso27002 = @('8.5'); Nist = @('IA-2'); Other = @('CIS Microsoft 365 Foundations 5.2.2.12') }
        Test        = {
            param($Provider, $Context, $Check)
            $m = @(Get-WCConditionalAccessPolicy $Provider | Where-Object { (Test-WCCaPolicy $_ -Users All -AllApps -Grant block) -and ([string](Get-WCTenantProperty $_ 'conditions/authenticationFlows/transferMethods')) -match 'deviceCodeFlow' })
            if ($m.Count) { return New-WCTestResult -Status Pass -Actual $m[0].displayName -Expected 'Device code flow blocked' -Message "Policy '$($m[0].displayName)' blocks the device code flow$(Get-WCCaExclusionNote $m[0])" }
            New-WCTestResult -Status Fail -Actual 'none' -Expected 'Device code flow blocked' -Message 'No enabled Conditional Access policy blocks the device code flow for all users'
        }
    }
)
