@{
    Id          = 'WC-FS-005'
    Title       = 'File shares use access-based enumeration'
    Severity    = 'Low'
    Level       = 'high'
    Category    = 'File and Storage Services'
    Description = 'Checks that every non-administrative share has access-based enumeration (FolderEnumerationMode AccessBased).'
    Rationale   = 'Users then only see the folders they have access to, which hides the structure of sensitive data.'
    Remediation = 'Set-SmbShare -Name <share> -FolderEnumerationMode AccessBased'
    References  = @{ Iso27002 = @('8.3', '5.15'); CisControls = @('3.3'); Nist = @('AC-3') }
    Platforms   = @('Server', 'DomainController')
    Test        = {
        param($Provider, $Context, $Check)
        $shares = @($Provider.GetSmbShares() | Where-Object { $_ -and -not $_.Special -and $_.Name -notmatch '\$$' })
        if ($shares.Count -eq 0) { return New-WCTestResult -Status NotApplicable -Message 'No non-administrative shares' }
        $bad = @($shares | Where-Object { [string](Get-WCValue $_ 'FolderEnumerationMode') -ne 'AccessBased' } | ForEach-Object { $_.Name })
        New-WCTestResult -Status $(if ($bad.Count) { 'Fail' } else { 'Pass' }) -Actual $(if ($bad.Count) { $bad } else { 'AccessBased' }) -Expected 'AccessBased on every share' `
            -Message $(if ($bad.Count) { "Without access-based enumeration: $($bad -join ', ')" } else { "$($shares.Count) share(s) use access-based enumeration" })
    }
}
