@{
    Id          = 'WC-UPD-002'
    Title       = 'Windows updates were installed recently'
    Severity    = 'High'
    Category    = 'System configuration and updates'
    Description = 'Checks that the most recent Windows update (hotfix) was installed within MaxPatchAgeDays (default 35) days.'
    Rationale   = 'Monthly cumulative updates fix actively exploited vulnerabilities; a long gap means known holes are open.'
    Remediation = 'Install the latest cumulative update (Windows Update, WSUS, Intune) and make sure update deployment rings complete within your patch SLA.'
    References  = @{ Iso27002 = @('8.8'); CisControls = @('7.3'); Nist = @('SI-2') }
    Test        = {
        param($Provider, $Context, $Check)
        $max = [int](Get-WCParameter $Context 'MaxPatchAgeDays' 35)
        $dated = @($Provider.GetHotFixes() | Where-Object { $_.InstalledOn } | ForEach-Object { [datetime]$_.InstalledOn } | Sort-Object -Descending)
        if ($dated.Count -eq 0) { return New-WCTestResult -Status Fail -Actual 'unknown' -Expected "within $max days" -Message 'No installed updates with an install date were found' }
        $age = [int]($Context.Now - $dated[0]).TotalDays
        New-WCTestResult -Status $(if ($age -le $max) { 'Pass' } else { 'Fail' }) -Actual "$age days ago ($($dated[0].ToString('yyyy-MM-dd')))" -Expected "within $max days" `
            -Message "Latest update installed $($dated[0].ToString('yyyy-MM-dd')) ($age days ago)"
    }
}
