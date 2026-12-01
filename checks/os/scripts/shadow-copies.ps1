@{
    Id          = 'WC-SYS-051'
    Title       = 'Restore points / shadow copies exist'
    Severity    = 'Low'
    Level       = 'high'
    Category    = 'System configuration and updates'
    Description = 'Checks that at least one Volume Shadow Copy exists (System Restore, File History or backup software).'
    Rationale   = 'Local snapshots give a fast recovery path. They do not replace offline/immutable backups (verify those manually under ISO 27002 8.13).'
    Remediation = 'Enable System Protection for the system drive (Enable-ComputerRestore -Drive C:\) or schedule shadow copies; verify central backups separately.'
    References  = @{ Iso27002 = @('8.13'); CisControls = @('11.2'); Nist = @('CP-9') }
    Test        = {
        param($Provider, $Context, $Check)
        $copies = @($Provider.GetCimInstance('root\cimv2', 'Win32_ShadowCopy', $null) | Where-Object { $_ })
        if ($copies.Count -eq 0) { return New-WCTestResult -Status Fail -Actual 0 -Expected '>= 1' -Message 'No shadow copies found' }
        $latest = @($copies | Where-Object { $_.InstallDate } | ForEach-Object { [datetime]$_.InstallDate } | Sort-Object -Descending) | Select-Object -First 1
        New-WCTestResult -Status Pass -Actual $copies.Count -Expected '>= 1' -Message "$($copies.Count) shadow copies$(if ($latest) { ", newest $($latest.ToString('yyyy-MM-dd'))" })"
    }
}
