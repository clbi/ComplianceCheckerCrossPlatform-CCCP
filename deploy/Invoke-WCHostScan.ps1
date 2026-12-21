<#
.SYNOPSIS
Runs a WinCompliance scan on this computer and delivers the result.

.DESCRIPTION
Stand-alone wrapper that works in Windows PowerShell 5.1 and PowerShell 7. It copies the WinCompliance tool to
a temporary folder, runs a read-only scan with a time limit and then delivers the JSON (and HTML) result. The
scan runs in PowerShell 7 (pwsh) when it is installed, otherwise in the built-in Windows PowerShell 5.1, so
nothing has to be installed on the computer:

  * to a folder or file share   (-ResultPath \\server\WinCompliance$\results)
  * to Azure Blob Storage        (-UploadUrl 'https://<account>.blob.core.windows.net/<container>?<SAS>')
  * to CCCP Server               (-ServerUrl https://cccp.example.com; the computer registers itself the first
                                  time with the enrollment token and then uses its own upload key)
  * back to the caller           (-PassThru, as gzip+base64 in JsonGzip; used by "wincompliance.ps1 remote")

With -Format ...,cyclonedx,spdx an SBOM of the computer (installed software) is delivered as well.

It is used in three ways:
  1. By "wincompliance.ps1 remote", which sends this script and the tool (as -PackageBase64) over WinRM.
  2. By a scheduled task created with Register-WCScheduledScan.ps1 (GPO, Intune, SCCM or by hand).
  3. Interactively, for a one-off scan that is saved to a share.

macOS and Linux computers use deploy/wincompliance-host-scan.sh instead (POSIX sh, no PowerShell needed).

A status file <COMPUTER>.status.json is written next to the result on every run, also when the scan fails,
so "wincompliance.ps1 merge" can show which computers failed and why.

Exit codes: the scan's own exit code (0 = compliant, 1 = findings, 2 = errors), 3 = PowerShell not found,
4 = timeout, 5 = other failure (tool missing, delivery failed ...).

.EXAMPLE
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Invoke-WCHostScan.ps1 -ToolPath \\srv\WinCompliance$\tool -ResultPath \\srv\WinCompliance$\results -ScanArguments '--profile','baseline'
#>
[CmdletBinding(PositionalBinding = $false)]
param(
    # Folder or .zip with the WinCompliance tool (wincompliance.ps1 at its root). Default: the folder above this script.
    [string]$ToolPath,
    # Base64-encoded .zip of the tool (used by remote scans).
    [string]$PackageBase64,
    # Options for "wincompliance.ps1 scan", e.g. '--profile','baseline'. --format/--output/--name are set by this script.
    [string[]]$ScanArguments = @(),
    # Folder or UNC share to copy <COMPUTER>.json, <COMPUTER>.html and <COMPUTER>.status.json to.
    [string]$ResultPath,
    # Azure Blob container URL with a SAS token (needs create/write permission only).
    [string]$UploadUrl,
    # CCCP Server to send the report (and SBOM) to. The enrollment token is read from -EnrollmentToken,
    # WINCOMPLIANCE_ENROLLMENT_TOKEN or %ProgramData%\WinCompliance\enrollment-token (Register-WCScheduledScan.ps1).
    [string]$ServerUrl,
    # The server's enrollment token, only needed the first time (the computer then has its own key).
    [string]$EnrollmentToken,
    # Report formats to deliver (json is always included). Add cyclonedx and/or spdx to also deliver an SBOM
    # of the computer (<NAME>.cdx.json / <NAME>.spdx.json), made by "wincompliance.ps1 sbom" after the scan.
    [string[]]$Format = @('json', 'html'),
    # Explicit path to the PowerShell to scan with (pwsh.exe or powershell.exe). Default: pwsh from PATH,
    # %ProgramFiles%\PowerShell\7 or %ProgramData%\WinCompliance\pwsh, otherwise Windows PowerShell 5.1.
    [string]$PwshPath,
    # Maximum scan time before the scan process is stopped.
    [double]$TimeoutSeconds = 1800,
    # File base name for delivered files. Default: the computer name.
    [string]$Name,
    # Return a result object (with the JSON text) instead of only writing files.
    [switch]$PassThru,
    # Like -PassThru, but print the result as one line "WINCOMPLIANCE-RESULT:<json>".
    [switch]$PassThruJson,
    # Keep the temporary folder (for troubleshooting).
    [switch]$KeepFiles
)

$ErrorActionPreference = 'Stop'
if ($PassThruJson) { $PassThru = [switch]$true }
$ScanArguments = @($ScanArguments | Where-Object { $_ })
# "powershell -File ... -ScanArguments '--profile baseline'" passes one string: split it into options.
if ($ScanArguments.Count -eq 1 -and $ScanArguments[0] -match '^\s*--?\w' -and $ScanArguments[0] -match '\s') {
    $ScanArguments = @($ScanArguments[0] -split '\s+' | Where-Object { $_ })
}
$computer = $env:COMPUTERNAME
if (-not $computer) { $computer = [Environment]::MachineName }
if (-not $Name) { $Name = $computer }
$sw = [Diagnostics.Stopwatch]::StartNew()
$result = [ordered]@{
    ComputerName    = $computer
    Status          = 'Failed'
    ExitCode        = $null
    Message         = $null
    PwshPath        = $null
    PwshVersion     = $null
    JsonGzip        = $null
    Sbom            = @()
    Output          = $null
    DurationSeconds = $null
    Delivered       = @()
    FinishedAt      = $null
}
$work = $null

function ConvertTo-WCQuotedArgument([string]$Value) {
    # Windows command-line quoting (CommandLineToArgvW rules); Windows PowerShell 5.1 has no ProcessStartInfo.ArgumentList.
    # Same as ConvertTo-QuotedArgument in src/Fleet/Ssh.ps1 (this script runs without the module): keep both in step.
    if ($Value -eq '') { return '""' }
    if ($Value -notmatch '[\s"]') { return $Value }
    $escaped = [regex]::Replace($Value, '(\\*)"', { param($m) ($m.Groups[1].Value * 2) + '\"' })
    $escaped = [regex]::Replace($escaped, '(\\+)$', { param($m) $m.Groups[1].Value * 2 })
    return '"' + $escaped + '"'
}

function Find-WCPwsh([string]$Explicit) {
    $candidates = @()
    if ($Explicit) { $candidates = @($Explicit) }
    else {
        $cmd = Get-Command -Name pwsh -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($cmd) { $candidates += $cmd.Source }
        if ($env:ProgramFiles) { $candidates += (Join-Path $env:ProgramFiles 'PowerShell\7\pwsh.exe') }
        if ($env:ProgramData) { $candidates += (Join-Path $env:ProgramData 'WinCompliance\pwsh\pwsh.exe') }
        # No PowerShell 7: use the built-in Windows PowerShell 5.1 (Sysnative = the 64-bit one from a 32-bit process).
        if ($env:SystemRoot) {
            $candidates += (Join-Path $env:SystemRoot 'Sysnative\WindowsPowerShell\v1.0\powershell.exe')
            $candidates += (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe')
        }
    }
    $found = $candidates | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Leaf) } | Select-Object -First 1
    [pscustomobject]@{ Path = $found; Candidates = $candidates }
}

function Save-WCDelivery([string]$Source, [string]$FileName) {
    if ($ResultPath) {
        if (-not (Test-Path -LiteralPath $ResultPath)) { $null = New-Item -ItemType Directory -Path $ResultPath -Force }
        # Copy to a temporary name first so a collector never reads a half-written file.
        $tmp = Join-Path $ResultPath ($FileName + '.' + [guid]::NewGuid().ToString('N') + '.tmp')
        Copy-Item -LiteralPath $Source -Destination $tmp -Force
        Move-Item -LiteralPath $tmp -Destination (Join-Path $ResultPath $FileName) -Force
        $result.Delivered += (Join-Path $ResultPath $FileName)
    }
    if ($UploadUrl) {
        $parts = $UploadUrl.Split('?', 2)
        $uri = $parts[0].TrimEnd('/') + '/' + [uri]::EscapeDataString($FileName)
        if ($parts.Count -gt 1) { $uri += '?' + $parts[1] }
        if ($PSVersionTable.PSVersion.Major -lt 6) {
            [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        }
        $type = 'application/json'
        if ($FileName -like '*.html') { $type = 'text/html; charset=utf-8' }
        $null = Invoke-WebRequest -Uri $uri -Method Put -InFile $Source -ContentType $type -UseBasicParsing `
            -Headers @{ 'x-ms-blob-type' = 'BlockBlob'; 'x-ms-version' = '2020-10-02' }
        $result.Delivered += $parts[0].TrimEnd('/') + '/' + $FileName
    }
}

try {
    $pwsh = Find-WCPwsh $PwshPath
    if (-not $pwsh.Path) {
        $result.Status = 'NoPwsh'
        $result.Message = 'PowerShell (pwsh or powershell.exe) was not found. Looked in: ' + ($pwsh.Candidates -join '; ')
    }
    else {
        $result.PwshPath = $pwsh.Path
        if ((Split-Path -Leaf $pwsh.Path) -eq 'powershell.exe') { $result.PwshVersion = 'Windows PowerShell 5.1' }
        else { try { $result.PwshVersion = (Get-Item -LiteralPath $pwsh.Path).VersionInfo.ProductVersion } catch { $result.PwshVersion = $null } }

        $work = Join-Path ([IO.Path]::GetTempPath()) ('WinCompliance-' + [guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path $work -Force
        $tool = Join-Path $work 'tool'
        Add-Type -AssemblyName System.IO.Compression.FileSystem

        if ($PackageBase64) {
            $zip = Join-Path $work 'tool.zip'
            [IO.File]::WriteAllBytes($zip, [Convert]::FromBase64String($PackageBase64))
            [IO.Compression.ZipFile]::ExtractToDirectory($zip, $tool)
        }
        else {
            if (-not $ToolPath) {
                if ($PSScriptRoot) { $ToolPath = Split-Path -Parent $PSScriptRoot }
                else { throw 'Give -ToolPath (folder or .zip with WinCompliance).' }
            }
            if (-not (Test-Path -LiteralPath $ToolPath)) { throw "Tool path not found: $ToolPath" }
            if ((Get-Item -LiteralPath $ToolPath).PSIsContainer) {
                # Copy locally first: running from a share is slower and can be blocked by execution policy.
                $null = New-Item -ItemType Directory -Path $tool -Force
                foreach ($item in 'wincompliance.ps1', 'WinCompliance.psd1', 'WinCompliance.psm1', 'src', 'checks', 'apps', 'profiles', 'data', 'content') {
                    $src = Join-Path $ToolPath $item
                    if (Test-Path -LiteralPath $src) { Copy-Item -LiteralPath $src -Destination $tool -Recurse -Force }
                }
            }
            else { [IO.Compression.ZipFile]::ExtractToDirectory((Resolve-Path -LiteralPath $ToolPath).Path, $tool) }
        }
        $cli = Join-Path $tool 'wincompliance.ps1'
        if (-not (Test-Path -LiteralPath $cli)) { throw "wincompliance.ps1 was not found in the tool package ($ToolPath)." }

        $out = Join-Path $work 'out'
        $requested = @($Format | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim().ToLowerInvariant() -replace '^cdx$', 'cyclonedx' } | Where-Object { $_ })
        $sbomFormats = @($requested | Where-Object { $_ -in 'cyclonedx', 'spdx' } | Select-Object -Unique)
        $formats = @(@('json') + @($requested | Where-Object { $_ -notin 'console', 'json', 'cyclonedx', 'spdx' }))
        if ($PassThru -and -not $ResultPath -and -not $UploadUrl -and -not $ServerUrl) { $formats = @('json') }
        $argv = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $cli, 'scan') + @($ScanArguments) +
        @('--format', ($formats -join ','), '--output', $out, '--name', 'result', '--no-color', '--quiet')

        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $pwsh.Path
        $psi.Arguments = (@($argv | ForEach-Object { ConvertTo-WCQuotedArgument $_ }) -join ' ')
        $psi.WorkingDirectory = $tool
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $proc = [System.Diagnostics.Process]::Start($psi)
        $stdout = $proc.StandardOutput.ReadToEndAsync()
        $stderr = $proc.StandardError.ReadToEndAsync()
        $limitMs = [int][math]::Min([int]::MaxValue, [math]::Max(1, $TimeoutSeconds * 1000))
        if (-not $proc.WaitForExit($limitMs)) {
            try { $proc.Kill() } catch { Write-Verbose "Could not stop the scan process: $($_.Exception.Message)" }
            $result.Status = 'Timeout'
            $result.Message = "The scan did not finish within $TimeoutSeconds seconds and was stopped."
        }
        else {
            $proc.WaitForExit()
            $result.ExitCode = $proc.ExitCode
        }
        $null = $stdout.Wait(10000); $null = $stderr.Wait(10000)
        $text = ''
        if ($stdout.IsCompleted) { $text += $stdout.Result }
        if ($stderr.IsCompleted) { $text += "`n" + $stderr.Result }
        $text = $text.Trim()
        if ($text.Length -gt 4000) { $text = '...' + $text.Substring($text.Length - 4000) }
        $result.Output = $text

        if ($result.Status -ne 'Timeout') {
            $jsonFile = Join-Path $out 'result.json'
            if (Test-Path -LiteralPath $jsonFile) {
                $result.Status = 'Completed'
                if ($PassThru) {
                    # Gzip + base64 keeps the remoting traffic small (about 10% of the JSON size).
                    $bytes = [IO.File]::ReadAllBytes($jsonFile)
                    $ms = New-Object System.IO.MemoryStream
                    $gz = New-Object System.IO.Compression.GZipStream($ms, [System.IO.Compression.CompressionMode]::Compress)
                    $gz.Write($bytes, 0, $bytes.Length); $gz.Close()
                    $result.JsonGzip = [Convert]::ToBase64String($ms.ToArray())
                }
                if ($sbomFormats.Count) {
                    # The SBOM is a step of its own: a failure here does not change the scan result.
                    $sbomArgv = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $cli, 'sbom', '--format', ($sbomFormats -join ','), '--output', $out, '--name', 'result')
                    # An offline scan of a machine description (--data, for tests) gets the SBOM of the same description.
                    $dataAt = [array]::IndexOf([string[]]$ScanArguments, '--data')
                    if ($dataAt -ge 0 -and $dataAt + 1 -lt $ScanArguments.Count) { $sbomArgv += @('--data', $ScanArguments[$dataAt + 1]) }
                    $psi.Arguments = (@($sbomArgv | ForEach-Object { ConvertTo-WCQuotedArgument $_ }) -join ' ')
                    $sp = [System.Diagnostics.Process]::Start($psi)
                    $sOut = $sp.StandardOutput.ReadToEndAsync(); $sErr = $sp.StandardError.ReadToEndAsync()
                    if (-not $sp.WaitForExit(600000)) { try { $sp.Kill() } catch { Write-Verbose 'Could not stop the SBOM process' } }
                    $null = $sOut.Wait(5000); $null = $sErr.Wait(5000)
                    $sbomFiles = @(Get-ChildItem -LiteralPath $out -File -Filter 'result.*' | Where-Object { $_.Name -in 'result.cdx.json', 'result.spdx.json' })
                    if (-not $sbomFiles.Count) {
                        $sbomText = ''
                        if ($sOut.IsCompleted) { $sbomText += $sOut.Result }
                        if ($sErr.IsCompleted) { $sbomText += ' ' + $sErr.Result }
                        $sbomText = $sbomText.Trim()
                        $result.Message = ('No SBOM was written. ' + $sbomText).Trim()
                    }
                    if ($PassThru) {
                        $result.Sbom = @(foreach ($sf in $sbomFiles) {
                                $bytes = [IO.File]::ReadAllBytes($sf.FullName)
                                $ms = New-Object System.IO.MemoryStream
                                $gz = New-Object System.IO.Compression.GZipStream($ms, [System.IO.Compression.CompressionMode]::Compress)
                                $gz.Write($bytes, 0, $bytes.Length); $gz.Close()
                                [pscustomobject]@{ Extension = $sf.Name.Substring('result.'.Length); Gzip = [Convert]::ToBase64String($ms.ToArray()) }
                            })
                    }
                }
                foreach ($f in Get-ChildItem -LiteralPath $out -File) {
                    # result.json -> <NAME>.json, result.cdx.json -> <NAME>.cdx.json
                    if ($ResultPath -or $UploadUrl) { Save-WCDelivery -Source $f.FullName -FileName ($Name + $f.Name.Substring('result'.Length)) }
                }
                if ($ServerUrl) {
                    # "wincompliance.ps1 upload" registers the computer the first time and keeps its key in ProgramData.
                    $send = @(foreach ($n in 'result.json', 'result.cdx.json', 'result.spdx.json') { $p = Join-Path $out $n; if (Test-Path -LiteralPath $p) { $p } })
                    $upArgv = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $cli, 'upload') + $send + @('--server', $ServerUrl)
                    $psi.Arguments = (@($upArgv | ForEach-Object { ConvertTo-WCQuotedArgument $_ }) -join ' ')
                    # The token goes in the environment of the child process, never on its command line.
                    if ($EnrollmentToken) { $psi.EnvironmentVariables['WINCOMPLIANCE_ENROLLMENT_TOKEN'] = $EnrollmentToken }
                    $up = [System.Diagnostics.Process]::Start($psi)
                    $uOut = $up.StandardOutput.ReadToEndAsync(); $uErr = $up.StandardError.ReadToEndAsync()
                    if (-not $up.WaitForExit(600000)) { try { $up.Kill() } catch { Write-Verbose 'Could not stop the upload process' } }
                    $null = $uOut.Wait(5000); $null = $uErr.Wait(5000)
                    $upText = ''
                    if ($uOut.IsCompleted) { $upText += $uOut.Result }
                    if ($uErr.IsCompleted) { $upText += ' ' + $uErr.Result }
                    $upText = ($upText -replace '\s+', ' ').Trim()
                    if ($up.HasExited -and $up.ExitCode -eq 0) { $result.Delivered += $ServerUrl }
                    else {
                        $result.Status = 'Failed'
                        $result.Message = ("Delivery to $ServerUrl failed: $upText " + $result.Message).Trim()
                    }
                }
            }
            else {
                $result.Status = 'Failed'
                $result.Message = "The scan produced no result (exit code $($result.ExitCode)). Output: $text"
            }
        }
    }
}
catch {
    $result.Status = 'Failed'
    $result.Message = $_.Exception.Message
}
finally {
    if ($work -and -not $KeepFiles) { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
}

$result.DurationSeconds = [math]::Round($sw.Elapsed.TotalSeconds, 1)
$result.FinishedAt = (Get-Date).ToString('o')

if ($ResultPath -or $UploadUrl) {
    # The status file is written on every run so the collector can tell "failed" from "never ran".
    $status = [ordered]@{
        Tool       = [ordered]@{ Name = 'WinCompliance'; Kind = 'HostStatus' }
        HostStatus = [ordered]@{
            ComputerName = $computer; Status = $result.Status; ExitCode = $result.ExitCode; Message = $result.Message
            FinishedAt = $result.FinishedAt; DurationSeconds = $result.DurationSeconds; PwshVersion = $result.PwshVersion
        }
    }
    try {
        $tmpStatus = Join-Path ([IO.Path]::GetTempPath()) ($Name + '.status.json')
        [IO.File]::WriteAllText($tmpStatus, ($status | ConvertTo-Json -Depth 4), (New-Object System.Text.UTF8Encoding($false)))
        Save-WCDelivery -Source $tmpStatus -FileName ($Name + '.status.json')
        Remove-Item -LiteralPath $tmpStatus -Force -ErrorAction SilentlyContinue
    }
    catch {
        if ($result.Status -eq 'Completed') { $result.Status = 'Failed' }
        $result.Message = ("Delivery failed: " + $_.Exception.Message + ' ' + $result.Message).Trim()
    }
}

if ($PassThruJson) { Write-Output ('WINCOMPLIANCE-RESULT:' + (New-Object PSObject -Property $result | ConvertTo-Json -Compress -Depth 4)) }
elseif ($PassThru) { [pscustomobject]$result }
else {
    Write-Output ("WinCompliance {0}: {1}{2}" -f $computer, $result.Status, $(if ($result.Message) { ' - ' + $result.Message } else { '' }))
    foreach ($d in $result.Delivered) { Write-Output "  -> $d" }
}

if (-not $PassThru) {
    $code = 5
    switch ($result.Status) {
        'Completed' { $code = [int]$result.ExitCode }
        'NoPwsh' { $code = 3 }
        'Timeout' { $code = 4 }
    }
    exit $code
}
