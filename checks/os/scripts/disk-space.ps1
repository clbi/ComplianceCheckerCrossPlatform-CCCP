@{
    Id          = 'WC-SYS-050'
    Title       = 'System drive has enough free space'
    Severity    = 'Low'
    Category    = 'System configuration and updates'
    Description = 'Checks that the system drive has at least MinFreeDiskPercent (default 10) percent free space.'
    Rationale   = 'Low disk space breaks updates, logging and backups.'
    Remediation = 'Free disk space (Storage Sense, cleanmgr, remove old data) or extend the volume.'
    References  = @{ Iso27002 = @('8.6'); Nist = @('AU-4', 'CP-2(2)') }
    Test        = {
        param($Provider, $Context, $Check)
        $min = [double](Get-WCParameter $Context 'MinFreeDiskPercent' 10)
        $sysDrive = if ($env:SystemDrive) { $env:SystemDrive } else { 'C:' }
        $disk = @($Provider.GetCimInstance('root\cimv2', 'Win32_LogicalDisk', 'DriveType=3')) | Where-Object { $_.DeviceID -eq $sysDrive } | Select-Object -First 1
        if (-not $disk -or -not $disk.Size) { return New-WCTestResult -Status Error -Message "Could not read size of $sysDrive" }
        $pct = [math]::Round(100 * [double]$disk.FreeSpace / [double]$disk.Size, 1)
        New-WCTestResult -Status $(if ($pct -ge $min) { 'Pass' } else { 'Fail' }) -Actual "$pct% free" -Expected ">= $min% free" -Message "$sysDrive has $pct% free ($([math]::Round([double]$disk.FreeSpace / 1GB, 1)) GB)"
    }
}
