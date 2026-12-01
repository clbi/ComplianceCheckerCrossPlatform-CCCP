# Script check: the local Administrators group has few members.
@{
    Id          = 'WC-ACC-031'
    Title       = 'Local Administrators group has a limited number of members'
    Severity    = 'Medium'
    Category    = 'Accounts and password policy'
    Description = 'Counts the members of the local Administrators group (S-1-5-32-544) and compares with the profile parameter MaxLocalAdmins.'
    Rationale   = 'Every administrator account is a path to full control of the device; daily-use accounts should not be administrators.'
    Remediation = 'Remove unneeded members from the local Administrators group (use Restricted Groups / Intune Local user group membership). Users should use separate admin accounts or just-in-time elevation.'
    References  = @{ Iso27002 = @('8.2', '5.18', '5.15'); CisControls = @('5.4'); Nist = @('AC-6(5)', 'AC-2') }
    Platforms   = @('Client', 'Server')
    Test        = {
        param($Provider, $Context, $Check)
        $max = [int](Get-WCParameter $Context 'MaxLocalAdmins' 3)
        $members = @($Provider.GetLocalGroupMembers('S-1-5-32-544'))
        $names = @($members | ForEach-Object { $_.Name })
        $status = if ($members.Count -le $max) { 'Pass' } else { 'Fail' }
        New-WCTestResult -Status $status -Actual "$($members.Count) member(s)" -Expected "<= $max" -Message "Administrators: $($names -join ', ')" -Evidence $names
    }
}
