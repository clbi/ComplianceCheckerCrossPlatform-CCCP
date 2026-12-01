# Script checks on enabled local user accounts. One file may return several checks.
$common = @{
    Category  = 'Accounts and password policy'
    Platforms = @('Client', 'Server')
}
@(
    $common + @{
        Id          = 'WC-ACC-032'
        Title       = 'No enabled local accounts have non-expiring passwords'
        Severity    = 'Low'
        Description = 'Lists enabled local accounts with "Password never expires".'
        Rationale   = 'Non-expiring passwords on interactive accounts are often shared or forgotten and never rotated.'
        Remediation = 'Clear "Password never expires" (Set-LocalUser -Name <user> -PasswordNeverExpires $false) or manage the account with LAPS / a vault.'
        References  = @{ Iso27002 = @('5.17'); CisControls = @('5.2'); Nist = @('IA-5') }
        Level       = 'high'
        Test        = {
            param($Provider, $Context, $Check)
            $bad = @($Provider.GetLocalUsers() | Where-Object { $_.Enabled -and $_.PasswordNeverExpires })
            $names = @($bad | ForEach-Object { $_.Name })
            New-WCTestResult -Status $(if ($bad.Count) { 'Fail' } else { 'Pass' }) -Actual $names -Expected '(none)' `
                -Message $(if ($bad.Count) { "Password never expires: $($names -join ', ')" } else { 'No enabled local account has a non-expiring password' })
        }
    }
    $common + @{
        Id          = 'WC-ACC-033'
        Title       = 'All enabled local accounts require a password'
        Severity    = 'High'
        Description = 'Lists enabled local accounts with the "password not required" flag.'
        Rationale   = 'Accounts without a required password may have an empty password.'
        Remediation = 'Set a password and clear the flag: net user <user> /passwordreq:yes'
        References  = @{ Iso27002 = @('5.17', '8.5'); CisControls = @('5.2'); Nist = @('IA-5') }
        Test        = {
            param($Provider, $Context, $Check)
            $bad = @($Provider.GetLocalUsers() | Where-Object { $_.Enabled -and -not $_.PasswordRequired })
            $names = @($bad | ForEach-Object { $_.Name })
            New-WCTestResult -Status $(if ($bad.Count) { 'Fail' } else { 'Pass' }) -Actual $names -Expected '(none)' `
                -Message $(if ($bad.Count) { "Password not required: $($names -join ', ')" } else { 'All enabled local accounts require a password' })
        }
    }
    $common + @{
        Id          = 'WC-ACC-034'
        Title       = 'No enabled local accounts are inactive'
        Severity    = 'Medium'
        Description = 'Lists enabled local accounts that have not logged on for more than InactiveAccountDays (default 90) days.'
        Rationale   = 'Dormant accounts are attractive to attackers because their misuse goes unnoticed.'
        Remediation = 'Disable or remove unused local accounts (Disable-LocalUser -Name <user>) and review accounts regularly.'
        References  = @{ Iso27002 = @('5.18', '5.16'); CisControls = @('5.3'); Nist = @('AC-2(3)') }
        Test        = {
            param($Provider, $Context, $Check)
            $days = [int](Get-WCParameter $Context 'InactiveAccountDays' 90)
            $limit = $Context.Now.AddDays(-$days)
            $bad = @($Provider.GetLocalUsers() | Where-Object {
                    $_.Enabled -and [string]$_.Sid -notmatch '-(500|501|503|504)$' -and (
                        ($_.LastLogon -and ([datetime]$_.LastLogon) -lt $limit) -or
                        (-not $_.LastLogon -and $_.PasswordLastSet -and ([datetime]$_.PasswordLastSet) -lt $limit))
                })
            $names = @($bad | ForEach-Object { "$($_.Name) (last logon: $(if ($_.LastLogon) { ([datetime]$_.LastLogon).ToString('yyyy-MM-dd') } else { 'never' }))" })
            New-WCTestResult -Status $(if ($bad.Count) { 'Fail' } else { 'Pass' }) -Actual $names -Expected "logon within $days days" `
                -Message $(if ($bad.Count) { "Inactive: $($names -join ', ')" } else { "No enabled local account inactive for more than $days days" })
        }
    }
)
