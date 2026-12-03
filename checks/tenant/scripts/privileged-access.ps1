# Entra ID privileged roles and MFA registration (Microsoft Graph: RoleManagement.Read.Directory, AuditLog.Read.All).

$common = @{ Category = 'Entra ID - privileged access'; Platforms = @('Tenant'); OS = @('Tenant') }
$check = { param($h) $r = $common.Clone(); foreach ($k in $h.Keys) { $r[$k] = $h[$k] }; $r }

@(
    & $check @{
        Id          = 'WC-ENTRA-018'
        Title       = 'There are two to four Global Administrators'
        Severity    = 'High'
        Description = 'Counts the users with an active Global Administrator assignment and compares it with the profile parameters MinGlobalAdmins and MaxGlobalAdmins.'
        Rationale   = 'At least two avoid a lock-out when one administrator is unavailable; more than four multiplies the accounts that can take over the tenant.'
        Remediation = 'Entra admin center > Roles and administrators > Global Administrator: keep two to four (including emergency access accounts) and give everyone else a less privileged role, preferably eligible through PIM.'
        References  = @{ Iso27002 = @('8.2', '5.15'); CisControls = @('5.4'); Nist = @('AC-6(5)'); Other = @('CIS Microsoft 365 Foundations 1.1.3') }
        Test        = {
            param($Provider, $Context, $Check)
            $min = [int](Get-WCParameter $Context 'MinGlobalAdmins' 2); $max = [int](Get-WCParameter $Context 'MaxGlobalAdmins' 4)
            $ga = @(Get-WCPrivilegedRoleMember $Provider -RoleName 'Global Administrator')
            $names = @($ga | ForEach-Object { if ($_.UserPrincipalName) { $_.UserPrincipalName } else { $_.DisplayName } })
            New-WCTestResult -Status $(if ($ga.Count -ge $min -and $ga.Count -le $max) { 'Pass' } else { 'Fail' }) -Actual $ga.Count -Expected "$min-$max" -Message "$($ga.Count) Global Administrator(s): $(Format-WCOffenderList $names)"
        }
    }
    & $check @{
        Id          = 'WC-ENTRA-019'
        Title       = 'Administrator accounts are cloud-only'
        Severity    = 'High'
        Description = 'Checks that no member of a highly privileged directory role is synchronised from on-premises Active Directory (onPremisesSyncEnabled).'
        Rationale   = 'A synchronised administrator can be taken over from the on-premises domain, so a compromise of Active Directory spreads to Microsoft 365 and Azure.'
        Remediation = 'Create separate cloud-only administrator accounts (user@<tenant>.onmicrosoft.com) without mailbox licences and remove the roles from synchronised accounts.'
        References  = @{ Iso27002 = @('8.2', '8.22'); CisControls = @('5.4'); Nist = @('AC-6(5)'); Other = @('CIS Microsoft 365 Foundations 1.1.1') }
        Test        = {
            param($Provider, $Context, $Check)
            $members = @(Get-WCPrivilegedRoleMember $Provider)
            $users = @($members | Group-Object Id | ForEach-Object { $_.Group[0] })
            $synced = @($members | Where-Object OnPremisesSyncEnabled | Group-Object Id | ForEach-Object { "$($_.Group[0].UserPrincipalName) ($(($_.Group.Role | Select-Object -Unique) -join ', '))" })
            New-WCOffenderResult -Offenders $synced -Checked $users.Count -What 'privileged accounts' -Expected 'cloud-only accounts' -Problem 'are synchronised from on-premises'
        }
    }
    & $check @{
        Id          = 'WC-ENTRA-020'
        Title       = 'All administrators have registered for MFA'
        Severity    = 'High'
        Category    = 'Entra ID - authentication'
        Description = 'Checks the authentication methods registration report: every user with an administrator role is MFA capable (isMfaCapable).'
        Rationale   = 'An administrator without a registered MFA method can be signed in with a password alone, or forced to register a method chosen by an attacker.'
        Remediation = 'Have every administrator register Microsoft Authenticator, a passkey or a FIDO2 key; use a registration campaign or Temporary Access Pass.'
        References  = @{ Iso27002 = @('8.5', '8.2'); CisControls = @('6.5'); Nist = @('IA-2(1)'); Other = @('CIS Microsoft 365 Foundations 5.2.3.4') }
        Test        = {
            param($Provider, $Context, $Check)
            $reg = @(Get-WCGraph $Provider '/reports/authenticationMethods/userRegistrationDetails?$select=userPrincipalName,userType,isAdmin,isMfaCapable,isMfaRegistered')
            $admins = @($reg | Where-Object { $_.isAdmin })
            $bad = @($admins | Where-Object { -not $_.isMfaCapable } | ForEach-Object { [string]$_.userPrincipalName })
            New-WCOffenderResult -Offenders $bad -Checked $admins.Count -What 'administrators' -Expected 'all MFA capable' -Problem 'have not registered MFA'
        }
    }
    & $check @{
        Id          = 'WC-ENTRA-021'
        Title       = 'Users have registered for MFA'
        Severity    = 'Medium'
        Category    = 'Entra ID - authentication'
        Description = 'Checks the share of member users that are MFA capable in the authentication methods registration report against the profile parameter MinMfaRegisteredPercent.'
        Rationale   = 'Users without a registered method cannot be protected by MFA policies and are easy targets for an attacker who registers their own method.'
        Remediation = 'Run an authentication methods registration campaign (Entra admin center > Protection > Authentication methods > Registration campaign) and follow up on the remaining users.'
        References  = @{ Iso27002 = @('8.5', '5.17'); CisControls = @('6.3'); Nist = @('IA-2(1)') }
        Test        = {
            param($Provider, $Context, $Check)
            $min = [double](Get-WCParameter $Context 'MinMfaRegisteredPercent' 95)
            $reg = @(Get-WCGraph $Provider '/reports/authenticationMethods/userRegistrationDetails?$select=userPrincipalName,userType,isAdmin,isMfaCapable,isMfaRegistered')
            $members = @($reg | Where-Object { [string]$_.userType -ne 'guest' })
            if (-not $members.Count) { return New-WCTestResult -Status NotApplicable -Message 'No member users in the registration report' }
            $ok = @($members | Where-Object { $_.isMfaCapable }).Count
            $pct = [math]::Round(100 * $ok / $members.Count, 1)
            $missing = @($members | Where-Object { -not $_.isMfaCapable } | ForEach-Object { [string]$_.userPrincipalName })
            New-WCTestResult -Status $(if ($pct -ge $min) { 'Pass' } else { 'Fail' }) -Actual "$pct %" -Expected ">= $min %" `
                -Message "$ok of $($members.Count) users are MFA capable$(if ($missing.Count) { "; not registered: $(Format-WCOffenderList $missing)" })"
        }
    }
)
