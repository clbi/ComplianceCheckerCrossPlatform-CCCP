@{
    Id          = 'WC-NET-030'
    Title       = 'SMB shares do not grant write access to Everyone or anonymous users'
    Severity    = 'High'
    Category    = 'Network security'
    Description = 'Checks share-level permissions of non-administrative shares.'
    Rationale   = 'Shares writable by Everyone, Guests or Anonymous let anyone on the network plant malware or exfiltrate data.'
    Remediation = 'Grant share permissions only to specific groups: Revoke-SmbShareAccess -Name <share> -AccountName Everyone; Grant-SmbShareAccess -Name <share> -AccountName <group> -AccessRight Change.'
    References  = @{ Iso27002 = @('8.3', '5.15'); CisControls = @('3.3'); Nist = @('AC-3', 'AC-6') }
    Test        = {
        param($Provider, $Context, $Check)
        $shares = @($Provider.GetSmbShares() | Where-Object { $_ -and -not $_.Special -and $_.Name -notmatch '\$$' })
        if ($shares.Count -eq 0) { return New-WCTestResult -Status Pass -Actual '(no shares)' -Expected 'no broad write access' -Message 'No non-administrative shares' }
        $broad = 'Everyone|ANONYMOUS LOGON|Guests|Gäster|Alla|Authenticated Users|Autentiserade användare'
        $bad = foreach ($s in $shares) {
            foreach ($a in @($s.Access)) {
                if ($a.AccessControlType -eq 'Allow' -and $a.AccessRight -in 'Full', 'Change' -and ([string]$a.AccountName) -match $broad) { "$($s.Name): $($a.AccountName)=$($a.AccessRight)" }
            }
        }
        $bad = @($bad)
        New-WCTestResult -Status $(if ($bad.Count) { 'Fail' } else { 'Pass' }) -Actual $bad -Expected 'no broad write access' `
            -Message $(if ($bad.Count) { "Broad write access: $($bad -join '; ')" } else { "$($shares.Count) share(s) checked" })
    }
}
