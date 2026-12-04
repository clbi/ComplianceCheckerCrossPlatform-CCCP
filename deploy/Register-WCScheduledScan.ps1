<#
.SYNOPSIS
Creates (or removes) a scheduled task that runs a WinCompliance scan as SYSTEM and delivers the result.

.DESCRIPTION
For computers that cannot be reached with PowerShell remoting (laptops, DMZ, other networks) the computer
scans itself on a schedule and delivers the result to a file share, to Azure Blob Storage and/or to CCCP Server.
Collect share and blob results with "wincompliance.ps1 merge"; CCCP Server keeps the history itself.

Works in Windows PowerShell 5.1 and PowerShell 7. Run it elevated: from a GPO computer startup script, an
Intune platform script / Win32 app, SCCM, or by hand.

The script copies Invoke-WCHostScan.ps1 to -InstallPath (default %ProgramData%\WinCompliance). With -CopyTool the
tool itself is also copied there, so the task does not need the share to run (good for Intune and laptops).
Without -CopyTool the task reads the tool from -ToolPath on every run, so updating the share updates all clients.

.EXAMPLE
# GPO / domain: tool and results on a share
.\Register-WCScheduledScan.ps1 -ToolPath \\srv\WinCompliance$\tool -ResultPath \\srv\WinCompliance$\results -ScanArguments '--profile','baseline'

.EXAMPLE
# Intune: tool in the package, results to a blob container (SAS with create/write permission only)
.\Register-WCScheduledScan.ps1 -ToolPath .\wincompliance-tool.zip -CopyTool -UploadUrl 'https://acct.blob.core.windows.net/wincompliance?sv=...'

.EXAMPLE
# CCCP Server: the token is saved in %ProgramData%\WinCompliance\enrollment-token (SYSTEM and Administrators only)
.\Register-WCScheduledScan.ps1 -ToolPath .\wincompliance-tool.zip -CopyTool -ServerUrl https://cccp.example.com -EnrollmentToken $token -Format json,cyclonedx

.EXAMPLE
.\Register-WCScheduledScan.ps1 -Unregister
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    # Folder or .zip with the tool. Default: the folder above this script.
    [string]$ToolPath,
    # Folder/share for results. The computer account (SYSTEM) needs write access.
    [string]$ResultPath,
    # Azure Blob container URL with SAS token, as an alternative or addition to -ResultPath.
    [string]$UploadUrl,
    # CCCP Server to send results to.
    [string]$ServerUrl,
    # The server's enrollment token. Saved for the task in <InstallPath>\enrollment-token, readable only by SYSTEM
    # and Administrators, so it never appears in the task's command line.
    [string]$EnrollmentToken,
    # Options for "wincompliance.ps1 scan", e.g. '--profile','baseline'.
    [string[]]$ScanArguments = @(),
    [string[]]$Format = @('json', 'html'),
    [ValidateSet('Daily', 'Weekly')][string]$Schedule = 'Weekly',
    [System.DayOfWeek]$DayOfWeek = [System.DayOfWeek]::Monday,
    [string]$At = '09:00',
    # Spread the start over this many minutes so not every computer scans at the same moment.
    [int]$RandomDelayMinutes = 240,
    [double]$TimeoutSeconds = 3600,
    [string]$TaskName = 'WinCompliance scan',
    [string]$InstallPath = (Join-Path $env:ProgramData 'WinCompliance'),
    [switch]$CopyTool,
    # Also start the scan once right after registering.
    [switch]$RunNow,
    [switch]$Unregister
)
$ErrorActionPreference = 'Stop'

if ($Unregister) {
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
        if ($PSCmdlet.ShouldProcess($TaskName, 'Remove scheduled task')) { Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false }
        Write-Output "Removed scheduled task '$TaskName'."
    }
    else { Write-Output "Scheduled task '$TaskName' does not exist." }
    return
}

if (-not $ResultPath -and -not $UploadUrl -and -not $ServerUrl) { throw 'Give -ResultPath (folder/share), -UploadUrl (Azure Blob container SAS URL) and/or -ServerUrl (CCCP Server).' }
if (-not $ToolPath) { $ToolPath = Split-Path -Parent $PSScriptRoot }
if (-not (Test-Path -LiteralPath $ToolPath)) { throw "Tool path not found: $ToolPath" }

if (-not (Test-Path -LiteralPath $InstallPath)) { $null = New-Item -ItemType Directory -Path $InstallPath -Force }
$hostScript = Join-Path $InstallPath 'Invoke-WCHostScan.ps1'
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'Invoke-WCHostScan.ps1') -Destination $hostScript -Force

if ($EnrollmentToken) {
    $tokenFile = Join-Path $InstallPath 'enrollment-token'
    if (-not (Test-Path -LiteralPath $tokenFile)) { $null = New-Item -ItemType File -Path $tokenFile }
    # Restrict before writing: SYSTEM and Administrators only.
    $acl = New-Object System.Security.AccessControl.FileSecurity
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier $sid), 'FullControl', 'Allow')))
    }
    Set-Acl -LiteralPath $tokenFile -AclObject $acl
    [IO.File]::WriteAllText($tokenFile, $EnrollmentToken, (New-Object System.Text.UTF8Encoding $false))
}

$taskTool = $ToolPath
if ($CopyTool) {
    $localTool = Join-Path $InstallPath 'tool'
    if (Test-Path -LiteralPath $localTool) { Remove-Item -LiteralPath $localTool -Recurse -Force }
    if ((Get-Item -LiteralPath $ToolPath).PSIsContainer) {
        $null = New-Item -ItemType Directory -Path $localTool -Force
        foreach ($item in 'wincompliance.ps1', 'WinCompliance.psd1', 'WinCompliance.psm1', 'src', 'checks', 'apps', 'profiles', 'data', 'content') {
            $src = Join-Path $ToolPath $item
            if (Test-Path -LiteralPath $src) { Copy-Item -LiteralPath $src -Destination $localTool -Recurse -Force }
        }
    }
    else {
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [IO.Compression.ZipFile]::ExtractToDirectory((Resolve-Path -LiteralPath $ToolPath).Path, $localTool)
    }
    $taskTool = $localTool
}

function ConvertTo-PSLiteral([string]$Value) { "'" + $Value.Replace("'", "''") + "'" }
$cmd = '& ' + (ConvertTo-PSLiteral $hostScript) + ' -ToolPath ' + (ConvertTo-PSLiteral $taskTool) + " -TimeoutSeconds $TimeoutSeconds"
if ($ResultPath) { $cmd += ' -ResultPath ' + (ConvertTo-PSLiteral $ResultPath) }
if ($UploadUrl) { $cmd += ' -UploadUrl ' + (ConvertTo-PSLiteral $UploadUrl) }
if ($ServerUrl) { $cmd += ' -ServerUrl ' + (ConvertTo-PSLiteral $ServerUrl) }
if ($ScanArguments.Count) { $cmd += ' -ScanArguments ' + (@($ScanArguments | ForEach-Object { ConvertTo-PSLiteral $_ }) -join ',') }
if ($Format.Count) { $cmd += ' -Format ' + (@($Format | ForEach-Object { ConvertTo-PSLiteral $_ }) -join ',') }
$cmd += ' *> ' + (ConvertTo-PSLiteral (Join-Path $InstallPath 'last-run.log')) + '; exit $LASTEXITCODE'
# -EncodedCommand avoids every quoting problem in the task's command line.
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))
if ($encoded.Length -gt 30000) { throw 'The task command is too long (check -UploadUrl / -ScanArguments).' }

$action = New-ScheduledTaskAction -Execute (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe') `
    -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -EncodedCommand $encoded"
$time = [datetime]::ParseExact($At, 'HH:mm', [Globalization.CultureInfo]::InvariantCulture)
$trigger = if ($Schedule -eq 'Daily') { New-ScheduledTaskTrigger -Daily -At $time } else { New-ScheduledTaskTrigger -Weekly -DaysOfWeek $DayOfWeek -At $time }
if ($RandomDelayMinutes -gt 0) { $trigger.RandomDelay = 'PT{0}M' -f $RandomDelayMinutes }
$principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit (New-TimeSpan -Seconds ([int]$TimeoutSeconds + 900)) -MultipleInstances IgnoreNew

if ($PSCmdlet.ShouldProcess($TaskName, 'Register scheduled task')) {
    $null = Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings `
        -Description 'Read-only WinCompliance security compliance scan (https://github.com/clbi/ComplianceCheckerCrossPlatform-CCCP).' -Force
    Write-Output "Registered scheduled task '$TaskName' ($Schedule $At, random delay $RandomDelayMinutes min). Tool: $taskTool"
    if ($RunNow) { Start-ScheduledTask -TaskName $TaskName; Write-Output ('Scan started. Log: ' + (Join-Path $InstallPath 'last-run.log')) }
}
