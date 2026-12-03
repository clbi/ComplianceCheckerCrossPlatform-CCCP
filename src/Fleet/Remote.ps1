# Remote scans over PowerShell remoting (WinRM) and (optionally) installing PowerShell 7 on targets.
#
# How a remote scan works: the controller (Windows PowerShell 5.1 or PowerShell 7) zips the tool, then runs
# deploy/Invoke-WCHostScan.ps1 on every target with Invoke-Command (default endpoint = Windows PowerShell 5.1,
# which every supported Windows version has). That script unpacks the tool, starts the scan with a time limit
# (in pwsh when PowerShell 7 is installed, otherwise in the built-in Windows PowerShell 5.1) and returns the
# JSON result (gzip + base64). Nothing is installed or left behind.

Add-Type -AssemblyName System.IO.Compression

$script:WCHostScanScript = Join-Path $script:WCModuleRoot 'deploy/Invoke-WCHostScan.ps1'
$script:WCFleetHostStatuses = @('Completed', 'Unreachable', 'NoPwsh', 'Timeout', 'Failed', 'Missing', 'Stale')

# Runs the host scan script with named parameters (Invoke-Command only passes positional arguments).
$script:WCRemoteRunner = {
    param([string]$Code, [hashtable]$Parameters)
    & ([scriptblock]::Create($Code)) @Parameters
}

function Invoke-WCRemoteTransport {
    <#
    .SYNOPSIS
    Runs a script block on many computers with Invoke-Command -AsJob and streams one result per computer.
    .DESCRIPTION
    Kept separate so tests can replace it (Mock Invoke-WCRemoteTransport). Emits objects with the properties
    the host scan returns plus Target. Connection failures become Status 'Unreachable'; computers that do not
    answer before the deadline become 'Timeout'.
    #>
    param(
        [string[]]$ComputerName, [scriptblock]$ScriptBlock, [object[]]$ArgumentList,
        [hashtable]$ConnectionParameters = @{}, [int]$ThrottleLimit = 32, [int]$TimeoutSeconds = 7200
    )
    $job = Invoke-Command -ComputerName $ComputerName -ScriptBlock $ScriptBlock -ArgumentList $ArgumentList -ThrottleLimit $ThrottleLimit -AsJob @ConnectionParameters
    try {
        $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
        $pending = [System.Collections.Generic.List[object]]::new()
        foreach ($c in $job.ChildJobs) { $pending.Add($c) }
        while ($pending.Count) {
            foreach ($child in @($pending | Where-Object { $_.State -in 'Completed', 'Failed', 'Stopped', 'Disconnected' })) {
                $null = $pending.Remove($child)
                $errs = $null
                $data = @(Receive-Job -Job $child -ErrorAction SilentlyContinue -ErrorVariable errs)
                $res = $data | Where-Object { $_ -and $_.PSObject.Properties['Status'] } | Select-Object -Last 1
                if ($res) {
                    $o = [ordered]@{ Target = $child.Location }
                    foreach ($p in $res.PSObject.Properties) { if ($p.Name -notin 'PSComputerName', 'RunspaceId', 'PSShowComputerName') { $o[$p.Name] = $p.Value } }
                    [pscustomobject]$o
                }
                else {
                    $msg = if ($child.JobStateInfo.Reason) { $child.JobStateInfo.Reason.Message } elseif ($errs) { "$($errs[0])" } else { "Remote job ended with state $($child.State) and no result." }
                    [pscustomobject]@{ Target = $child.Location; Status = $(if ($child.State -eq 'Failed') { 'Unreachable' } else { 'Failed' }); Message = $msg.Trim() }
                }
            }
            if (-not $pending.Count) { break }
            if ((Get-Date) -gt $deadline) {
                foreach ($child in $pending) {
                    Stop-Job -Job $child -ErrorAction SilentlyContinue
                    [pscustomobject]@{ Target = $child.Location; Status = 'Timeout'; Message = "No answer within the run time limit ($TimeoutSeconds s)." }
                }
                break
            }
            Start-Sleep -Milliseconds 500
        }
    }
    finally { Remove-Job -Job $job -Force -ErrorAction SilentlyContinue }
}

function ConvertFrom-WCGzipBase64 {
    param([string]$Value)
    $in = [IO.MemoryStream]::new([Convert]::FromBase64String($Value))
    $gz = [IO.Compression.GZipStream]::new($in, [IO.Compression.CompressionMode]::Decompress)
    $reader = [IO.StreamReader]::new($gz, [Text.Encoding]::UTF8)
    try { $reader.ReadToEnd() } finally { $reader.Dispose() }
}

function Get-WCSafeFileName {
    param([string]$Name)
    ($Name -replace '[^\w.\-]', '_')
}

function Invoke-WCRemoteScan {
    <#
    .SYNOPSIS
    Scans many computers over PowerShell remoting (WinRM) or SSH and collects the results centrally.
    .DESCRIPTION
    Read-only. Runs in Windows PowerShell 5.1 or PowerShell 7 on this (controller) computer. Windows targets only
    need WinRM (-Transport WinRM): the scan runs in their built-in Windows PowerShell 5.1, or in PowerShell 7 when it
    is installed. macOS and Linux targets only need an SSH server with key authentication (-Transport SSH): the
    scan runs in their own sh and awk.

    Writes into <OutputDirectory>/fleet-<timestamp>/:
      hosts/<computer>.json|.html|...   one report per computer (formats from -Format)
      hosts/<computer>.cdx.json|.spdx.json   SBOM of every computer when -Format names cyclonedx and/or spdx
      fleet-report.html                  interactive overview of all computers
      fleet-summary.json, fleet-hosts.csv, fleet-findings.csv
    Returns the fleet summary object.
    .EXAMPLE
    Invoke-WCRemoteScan -ComputerName (Get-WCTargetList servers.txt) -ProfileName baseline -ThrottleLimit 50
    .EXAMPLE
    Invoke-WCRemoteScan -ComputerName (Get-WCTargetList linux.txt) -Transport SSH -SshUser audit -Sudo
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string[]]$ComputerName,
        [Alias('Profile')][string]$ProfileName = 'iso27002',
        [string[]]$App, [string[]]$CheckId, [string[]]$Control, [string[]]$Category, [string]$MinSeverity,
        [switch]$SkipOS, [switch]$NoManual,
        [string[]]$ContentPath,
        [string]$OutputDirectory = (Join-Path (Get-Location) 'reports'),
        [string[]]$Format = @('json', 'html'),
        [string]$FailOn = 'Low',
        [pscredential]$Credential,
        [int]$ThrottleLimit = 32,
        [int]$HostTimeoutSeconds = 1800,
        [switch]$UseSSL, [int]$Port, [string]$Authentication, [string]$ConfigurationName,
        [string]$PwshPath,
        [switch]$KeepRemoteFiles,
        [switch]$Quiet,
        # WinRM (Windows targets, default) or SSH (macOS and Linux; nothing to install on the targets).
        [ValidateSet('WinRM', 'SSH')][string]$Transport = 'WinRM',
        # SSH: user name (default: ssh config / current user), private key file, extra -o options, and sudo -n for the scan.
        [string]$SshUser, [string]$SshKey, [string[]]$SshOption, [switch]$Sudo
    )
    $targets = @(Get-WCTargetList -ComputerName $ComputerName)
    if (-not $targets.Count) { throw 'No computers to scan.' }
    $null = Get-WCProfile -Name $ProfileName -ContentPath $ContentPath   # fail early on a bad profile name

    $profileFile = if ($ProfileName -match '\.json$' -and (Test-Path -LiteralPath $ProfileName)) { $ProfileName } else { $null }
    $pkg = New-WCToolPackage -ContentPath $ContentPath -ProfileFile $profileFile -Format $(if ($Transport -eq 'SSH') { 'TarGz' } else { 'Zip' })
    # ConvertTo-WCScanArgument returns one array: unroll it so every option is its own argument.
    $filterArgs = ConvertTo-WCScanArgument -ProfileName $(if ($profileFile) { $null } else { $ProfileName }) -App $App -CheckId $CheckId -Control $Control `
            -Category $Category -MinSeverity $MinSeverity -SkipOS:$SkipOS -NoManual:$NoManual
    $scanArgs = [string[]](@($filterArgs | ForEach-Object { $_ }) + @($pkg.ScanArguments))

    $sbomFormats = @(Get-WCSbomFormat -Format $Format)
    $hostParams = @{
        PackageBase64  = [Convert]::ToBase64String($pkg.Bytes)
        ScanArguments  = [string[]]$scanArgs
        TimeoutSeconds = [double]$HostTimeoutSeconds
        PassThru       = $true
        KeepFiles      = [bool]$KeepRemoteFiles
    }
    if ($PwshPath) { $hostParams.PwshPath = $PwshPath }
    if ($sbomFormats.Count) { $hostParams.Format = [string[]](@('json') + $sbomFormats) }
    $conn = @{}
    if ($Credential) { $conn.Credential = $Credential }
    if ($UseSSL) { $conn.UseSSL = $true }
    if ($Port) { $conn.Port = $Port }
    if ($Authentication) { $conn.Authentication = $Authentication }
    if ($ConfigurationName) { $conn.ConfigurationName = $ConfigurationName }

    $runDir = Join-Path $OutputDirectory ('fleet-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
    $hostDir = Join-Path $runDir 'hosts'
    $null = New-Item -ItemType Directory -Path $hostDir -Force
    # Safety net on top of the per-host limit: every batch of ThrottleLimit hosts may use the full host timeout.
    $runTimeout = [int]($HostTimeoutSeconds * [math]::Ceiling($targets.Count / [math]::Max(1, $ThrottleLimit)) + 600)
    if (-not $Quiet) { Write-Host "Scanning $($targets.Count) computer(s), $ThrottleLimit at a time (max $HostTimeoutSeconds s per computer). Results: $runDir" }

    $records = [System.Collections.Generic.List[object]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $n = 0
    # A script block (not a variable) so results are processed while the other computers are still scanning.
    $runTransport = {
        if ($Transport -eq 'SSH') {
            $remote = New-WCSshRemoteCommand -ScanArguments $scanArgs -Sudo:$Sudo -SbomFormat $sbomFormats
            $sshArgs = @{ Target = $targets; Package = $pkg.Bytes; RemoteCommand = $remote; ThrottleLimit = $ThrottleLimit; TimeoutSeconds = ($HostTimeoutSeconds + 300) }
            if ($SshUser) { $sshArgs.User = $SshUser }
            if ($SshKey) { $sshArgs.IdentityFile = $SshKey }
            if ($Port) { $sshArgs.Port = $Port }
            if ($SshOption) { $sshArgs.SshOption = $SshOption }
            Invoke-WCSshTransport @sshArgs
        }
        else {
            $code = Get-Content -LiteralPath $script:WCHostScanScript -Raw -Encoding UTF8
            Invoke-WCRemoteTransport -ComputerName $targets -ScriptBlock $script:WCRemoteRunner -ArgumentList @($code, $hostParams) `
                -ConnectionParameters $conn -ThrottleLimit $ThrottleLimit -TimeoutSeconds $runTimeout
        }
    }
    & $runTransport | ForEach-Object {
        $r = $_
        $target = if ($r.Target) { [string]$r.Target } else { [string]$r.ComputerName }
        if (-not $seen.Add($target)) { return }
        $n++
        $name = if ($Transport -eq 'SSH') { (ConvertTo-WCSshTarget -Target $target).Name } else { $target }
        $rec = Save-WCRemoteResult -Result $r -Target $name -HostDirectory $hostDir -Format $Format
        $records.Add($rec)
        if (-not $Quiet) {
            $detail = if ($rec.Status -eq 'Completed') { "score $($rec.ScanResult.Summary.WeightedScore)%, $($rec.ScanResult.Summary.ByStatus.Fail) failed" } else { $rec.Message }
            $color = @{ Completed = 'Green'; Unreachable = 'Red'; NoPwsh = 'Yellow'; Timeout = 'Yellow'; Failed = 'Red' }[$rec.Status]
            Write-Host ("[{0}/{1}] {2,-30} {3,-12} {4}" -f $n, $targets.Count, $name, $rec.Status, $detail) -ForegroundColor $(if ($color) { $color } else { 'Gray' })
        }
    }
    foreach ($t in $targets) {
        if (-not $seen.Contains($t)) {
            $name = if ($Transport -eq 'SSH') { (ConvertTo-WCSshTarget -Target $t).Name } else { $t }
            $records.Add((New-WCFleetHost -Name $name -Status 'Failed' -Message 'No result was returned.'))
        }
    }

    $fleet = ConvertTo-WCFleetSummary -Hosts $records -FailOn $FailOn -Source 'remote'
    $files = @(Export-WCFleetReport -FleetSummary $fleet -OutputDirectory $runDir)
    if (-not $Quiet) {
        Write-WCFleetConsoleSummary -FleetSummary $fleet
        foreach ($f in $files) { Write-Host "Report written: $f" }
    }
    $fleet | Add-Member -NotePropertyName OutputDirectory -NotePropertyValue $runDir -PassThru
}

function Save-WCRemoteResult {
    <# Writes one remote result to disk and returns the fleet host record. #>
    param($Result, [string]$Target, [string]$HostDirectory, [string[]]$Format = @('json', 'html'))
    $status = if ($Result.Status -in $script:WCFleetHostStatuses) { [string]$Result.Status } else { 'Failed' }
    $message = [string]$Result.Message
    $scan = $null
    $report = $null
    if ($status -eq 'Completed') {
        try {
            $json = if ($Result.JsonGzip) { ConvertFrom-WCGzipBase64 $Result.JsonGzip } else { [string]$Result.Json }
            $scan = $json | ConvertFrom-Json
            $base = Get-WCSafeFileName $Target
            Write-WCTextFile -Path (Join-Path $HostDirectory "$base.json") -Value $json
            $other = @($Format | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ -and $_ -notin 'json', 'console', 'cyclonedx', 'cdx', 'spdx' })
            if ($other.Count) { $null = Export-WCReport -ScanResult $scan -Format $other -OutputDirectory $HostDirectory -BaseName $base }
            $report = if ($other -contains 'html') { "hosts/$base.html" } else { "hosts/$base.json" }
            foreach ($sb in @($Result.Sbom | Where-Object { $_ })) {
                $ext = [string](Get-WCValue $sb 'Extension')
                if ($ext -notin 'cdx.json', 'spdx.json') { continue }
                $text = if (Get-WCValue $sb 'Gzip') { ConvertFrom-WCGzipBase64 ([string](Get-WCValue $sb 'Gzip')) } else { [string](Get-WCValue $sb 'Json') }
                Write-WCTextFile -Path (Join-Path $HostDirectory "$base.$ext") -Value $text.TrimEnd()
            }
        }
        catch { $status = 'Failed'; $message = "Could not read the result: $($_.Exception.Message)"; $scan = $null }
    }
    if ($status -ne 'Completed' -and $Result.Output -and -not $message.Contains([string]$Result.Output)) {
        $message = "$message $($Result.Output)".Trim()
    }
    New-WCFleetHost -Name $Target -Status $status -Message $message -ExitCode $Result.ExitCode -DurationSeconds $Result.DurationSeconds -ScanResult $scan -Report $report
}

function Get-WCSbomFormat {
    <# The SBOM formats (cyclonedx, spdx) named in a report format list such as 'json,html,cyclonedx'. #>
    param([string[]]$Format)
    @($Format | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim().ToLowerInvariant() -replace '^cdx$', 'cyclonedx' } |
            Where-Object { $_ -in 'cyclonedx', 'spdx' } | Select-Object -Unique)
}

function Install-WCRemotePwsh {
    <#
    .SYNOPSIS
    Puts PowerShell 7 on remote computers that do not have it (explicit, changes the targets).
    .DESCRIPTION
    Optional: scans run in the built-in Windows PowerShell 5.1 when PowerShell 7 is missing.
    -PackagePath is the official PowerShell 7 package from https://github.com/PowerShell/PowerShell/releases:
      *.msi  installed silently (msiexec /qn), like a normal installation
      *.zip  unpacked to %ProgramData%\WinCompliance\pwsh as a portable copy that only WinCompliance uses
    Computers that already have pwsh are skipped. Returns one record per computer.
    .EXAMPLE
    Install-WCRemotePwsh -ComputerName (Get-WCTargetList servers.txt) -PackagePath .\PowerShell-7.4.6-win-x64.zip
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory)][string[]]$ComputerName,
        [Parameter(Mandatory)][string]$PackagePath,
        [pscredential]$Credential, [int]$ThrottleLimit = 16,
        [switch]$UseSSL, [int]$Port, [string]$Authentication
    )
    $pkg = (Resolve-Path -LiteralPath $PackagePath).Path
    if ($pkg -notmatch '\.(msi|zip)$') { throw 'PackagePath must be a PowerShell 7 .msi or .zip package.' }
    $targets = @(Get-WCTargetList -ComputerName $ComputerName)
    if (-not $PSCmdlet.ShouldProcess("$($targets.Count) computer(s)", "Install PowerShell 7 from $(Split-Path -Leaf $pkg)")) { return }
    $conn = @{}
    if ($Credential) { $conn.Credential = $Credential }
    if ($UseSSL) { $conn.UseSSL = $true }
    if ($Port) { $conn.Port = $Port }
    if ($Authentication) { $conn.Authentication = $Authentication }

    $errs = $null
    $sessions = @(New-PSSession -ComputerName $targets -ThrottleLimit $ThrottleLimit -ErrorAction SilentlyContinue -ErrorVariable errs @conn)
    foreach ($t in $targets | Where-Object { $_ -notin $sessions.ComputerName }) {
        $e = @($errs | Where-Object { "$_" -match [regex]::Escape($t) }) | Select-Object -First 1
        [pscustomobject]@{ ComputerName = $t; Status = 'Unreachable'; Message = $(if ($e) { "$e" } else { 'Could not connect.' }) }
    }
    if (-not $sessions.Count) { return }
    try {
        $state = @(Invoke-Command -Session $sessions -ScriptBlock {
                $paths = @()
                $cmd = Get-Command pwsh -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
                if ($cmd) { $paths += $cmd.Source }
                $paths += (Join-Path $env:ProgramFiles 'PowerShell\7\pwsh.exe'), (Join-Path $env:ProgramData 'WinCompliance\pwsh\pwsh.exe')
                [pscustomobject]@{ Existing = ($paths | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1); Temp = [IO.Path]::GetTempPath() }
            })
        $todo = foreach ($s in $sessions) {
            $st = $state | Where-Object PSComputerName -EQ $s.ComputerName | Select-Object -First 1
            if ($st.Existing) { [pscustomobject]@{ ComputerName = $s.ComputerName; Status = 'AlreadyInstalled'; Message = $st.Existing } }
            else { [pscustomobject]@{ Session = $s; Temp = $st.Temp } }
        }
        $todo | Where-Object Status
        Invoke-WCParallel -InputObject @($todo | Where-Object Session) -ThrottleLimit $ThrottleLimit -Arguments @{ Package = $pkg } -ScriptBlock {
            param($item, $a)
            $s = $item.Session
            $pkgPath = $a.Package
            try {
                $remote = Join-Path $item.Temp ('WinCompliance-pwsh-' + [guid]::NewGuid().ToString('N') + [IO.Path]::GetExtension($pkgPath))
                Copy-Item -LiteralPath $pkgPath -Destination $remote -ToSession $s -Force
                $r = Invoke-Command -Session $s -ArgumentList $remote -ScriptBlock {
                    param($File)
                    try {
                        if ($File -like '*.msi') {
                            $p = Start-Process msiexec.exe -ArgumentList '/i', "`"$File`"", '/qn', '/norestart', 'ADD_PATH=1' -Wait -PassThru
                            $ok = $p.ExitCode -in 0, 3010
                            [pscustomobject]@{ Status = $(if ($ok) { 'Installed' } else { 'Failed' }); Message = "msiexec exit code $($p.ExitCode)" }
                        }
                        else {
                            $dest = Join-Path $env:ProgramData 'WinCompliance\pwsh'
                            if (Test-Path -LiteralPath $dest) { Remove-Item -LiteralPath $dest -Recurse -Force }
                            Add-Type -AssemblyName System.IO.Compression.FileSystem
                            [IO.Compression.ZipFile]::ExtractToDirectory($File, $dest)
                            $exe = Join-Path $dest 'pwsh.exe'
                            [pscustomobject]@{ Status = $(if (Test-Path -LiteralPath $exe) { 'Installed' } else { 'Failed' }); Message = $exe }
                        }
                    }
                    finally { Remove-Item -LiteralPath $File -Force -ErrorAction SilentlyContinue }
                }
                [pscustomobject]@{ ComputerName = $s.ComputerName; Status = $r.Status; Message = $r.Message }
            }
            catch { [pscustomobject]@{ ComputerName = $s.ComputerName; Status = 'Failed'; Message = $_.Exception.Message } }
        }
    }
    finally { $sessions | Remove-PSSession -ErrorAction SilentlyContinue }
}
