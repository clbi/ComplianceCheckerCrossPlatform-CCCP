# Script check: the "Pre-Windows 2000 Compatible Access" group does not contain Everyone or Anonymous Logon.
@{
    Id          = 'WC-ADDS-024'
    Title       = 'Pre-Windows 2000 Compatible Access does not contain Everyone or Anonymous Logon'
    Severity    = 'High'
    Category    = 'Active Directory Domain Services'
    Platforms   = @('DomainController')
    Description = 'Reads the members of the built-in group Pre-Windows 2000 Compatible Access (S-1-5-32-554) and fails when Everyone (S-1-1-0) or ANONYMOUS LOGON (S-1-5-7) is a member.'
    Rationale   = 'Members of this group can read most user and group attributes; with Everyone or Anonymous Logon in it, unauthenticated users can enumerate the domain over LDAP and SAMR (null sessions), which feeds password spraying and targeted attacks.'
    Remediation = 'Remove the members: Remove-ADGroupMember "Pre-Windows 2000 Compatible Access" -Members "S-1-1-0","S-1-5-7". Authenticated Users is the default since Windows Server 2003 and is enough for legacy applications; test old NT4-era applications first.'
    References  = @{ Iso27002 = @('8.3', '5.15', '8.2'); CisControls = @('3.3'); Nist = @('AC-14', 'AC-3') }
    Test        = {
        param($Provider, $Context, $Check)
        $g = @($Provider.SearchDirectory('domain', '(objectSid=S-1-5-32-554)', 'subtree', [string[]]@('member', 'cn'))) | Select-Object -First 1
        if (-not $g) { return New-WCTestResult -Status NotApplicable -Message 'The group Pre-Windows 2000 Compatible Access was not found' }
        $members = @(Get-WCValue $g 'member' | Where-Object { $_ } | ForEach-Object { [string]$_ })
        $bad = @($members | Where-Object { $_ -match '^CN=(S-1-1-0|S-1-5-7),' } | ForEach-Object { if ($_ -match '^CN=S-1-1-0,') { 'Everyone' } else { 'ANONYMOUS LOGON' } })
        $shown = @($members | ForEach-Object { ($_ -split ',')[0] -replace '^CN=', '' })
        if ($bad.Count) { return New-WCTestResult -Status Fail -Actual $shown -Expected 'no Everyone or Anonymous Logon' -Message "Pre-Windows 2000 Compatible Access contains $($bad -join ' and ')" }
        New-WCTestResult -Status Pass -Actual $shown -Expected 'no Everyone or Anonymous Logon' -Message "$($members.Count) member(s), none of them Everyone or Anonymous Logon"
    }
}
