# Remote scans of macOS and Linux computers over plain SSH. Nothing needs to be installed on the targets:
# the scan runs in POSIX sh and awk (unix/wincompliance.sh), which every Mac and Linux computer has.
#
# How it works: the controller starts one "ssh" process per target (OpenSSH client: built into Windows 10+,
# macOS and Linux) with key-based, non-interactive authentication. The tool is streamed as a .tar.gz over the
# SSH connection's standard input into a private temporary folder, unpacked with gzip and tar, and
# unix/remote-scan.sh runs the scan and prints the JSON result (gzip + base64) between marker lines.
# The temporary folder is removed when the connection ends. Nothing is installed or left behind.
# Windows computers are scanned over WinRM (they do not need sh).

$script:WCSshExitMarker = 'WINCOMPLIANCE-EXIT:'
$script:WCSshHostMarker = 'WINCOMPLIANCE-HOST:'
$script:WCSshErrorMarker = 'WINCOMPLIANCE-ERROR:'

function ConvertTo-WCSshTarget {
    <# Splits "user@host:port" / "host" into User, Host, Port and a display Name (the host). #>
    param([Parameter(Mandatory)][string]$Target, [string]$DefaultUser, [int]$DefaultPort)
    $user = $DefaultUser; $port = $DefaultPort; $h = $Target
    if ($h -match '^(?<u>[^@]+)@(?<h>.+)$') { $user = $Matches.u; $h = $Matches.h }
    if ($h -match '^\[(?<h>[^\]]+)\](:(?<p>\d+))?$') { $h = $Matches.h; if ($Matches.p) { $port = [int]$Matches.p } }
    elseif ($h -match '^(?<h>[^:]+):(?<p>\d+)$') { $h = $Matches.h; $port = [int]$Matches.p }
    [pscustomobject]@{ Target = $Target; User = $user; Host = $h; Port = $port; Name = $h }
}

function New-WCSshRemoteCommand {
    <#
    .SYNOPSIS
    Builds the POSIX shell command run on a target: receive the .tar.gz on stdin, unpack it, scan.
    #>
    param([string[]]$ScanArguments, [switch]$Sudo, [string[]]$SbomFormat)
    $sbom = (@($SbomFormat) | Where-Object { $_ -in 'cyclonedx', 'spdx' }) -join ','
    if ($sbom) { $ScanArguments = @('--sbom', $sbom) + @($ScanArguments) }
    foreach ($a in @($ScanArguments)) {
        if ($a -and $a -notmatch '^[\w.,:*/@+=-]+$') { throw "Unsupported character in '$a' for an SSH scan (use letters, digits and . , : * / @ + = - _)." }
    }
    $sudoPrefix = if ($Sudo) { 'sudo -n ' } else { '' }
    $scan = (@($ScanArguments) | Where-Object { $_ }) -join ' '
    $lines = @(
        'umask 077'
        'd=$(mktemp -d 2>/dev/null || mktemp -d -t wincompliance) || exit 5'
        'trap "rm -rf \"$d\"" EXIT'
        'cd "$d" || exit 5'
        'gzip -dc | tar -xf - || { echo "WINCOMPLIANCE-ERROR:the tool could not be unpacked (gzip and tar are needed)"; exit 5; }'
        "${sudoPrefix}/bin/sh unix/remote-scan.sh $scan".TrimEnd()
    )
    # Run through sh so the login shell of the account (bash, zsh, fish ...) does not matter.
    $script = $lines -join '; '
    if ($script.Contains("'")) { throw 'Internal error: the remote command must not contain single quotes.' }
    "sh -c '$script'"
}

function ConvertFrom-WCSshOutput {
    <# Turns the exit code and output of one ssh run into a host result (Status, Message, JsonGzip / Json ...). #>
    param([string]$Target, [int]$ExitCode, [string]$StdOut, [string]$StdErr, [double]$DurationSeconds)
    $lines = @($StdOut -split "`r?`n")
    $section = $null; $gzip = [Text.StringBuilder]::new(); $json = [Text.StringBuilder]::new()
    $sboms = [System.Collections.Generic.List[object]]::new(); $sbomText = $null; $sbomExt = $null
    $scanExit = $null; $computer = $null; $remoteError = $null; $complete = $false
    foreach ($l in $lines) {
        if ($l -eq 'WINCOMPLIANCE-GZIP-BEGIN') { $section = 'gzip'; continue }
        if ($l -eq 'WINCOMPLIANCE-JSON-BEGIN') { $section = 'json'; continue }
        if ($l -match '^WINCOMPLIANCE-(GZIP|JSON)-END$') { $section = $null; $complete = $true; continue }
        # SBOM files (remote-scan.sh --sbom): WINCOMPLIANCE-SBOM-GZIP-BEGIN:cdx.json ... WINCOMPLIANCE-SBOM-END
        if ($l -match '^WINCOMPLIANCE-SBOM-(?<k>GZIP|JSON)-BEGIN:(?<e>[a-z.]+)$') { $section = 'sbom-' + $Matches.k.ToLowerInvariant(); $sbomExt = $Matches.e; $sbomText = [Text.StringBuilder]::new(); continue }
        if ($l -eq 'WINCOMPLIANCE-SBOM-END' -and $sbomText) {
            if ($section -eq 'sbom-gzip') { $sboms.Add([pscustomobject]@{ Extension = $sbomExt; Gzip = $sbomText.ToString() }) }
            else { $sboms.Add([pscustomobject]@{ Extension = $sbomExt; Json = $sbomText.ToString() }) }
            $section = $null; $sbomText = $null; continue
        }
        if ($section -eq 'sbom-gzip') { $null = $sbomText.Append($l.Trim()); continue }
        if ($section -eq 'sbom-json') { $null = $sbomText.AppendLine($l); continue }
        if ($section -eq 'gzip') { $null = $gzip.Append($l.Trim()); continue }
        if ($section -eq 'json') { $null = $json.AppendLine($l); continue }
        if ($l.StartsWith($script:WCSshExitMarker)) { $scanExit = [int]($l.Substring($script:WCSshExitMarker.Length)) }
        elseif ($l.StartsWith($script:WCSshHostMarker)) { $computer = $l.Substring($script:WCSshHostMarker.Length).Trim() }
        elseif ($l.StartsWith($script:WCSshErrorMarker)) { $remoteError = $l.Substring($script:WCSshErrorMarker.Length).Trim() }
    }
    if ($complete) {
        $r = [ordered]@{ Target = $Target; Status = 'Completed'; ExitCode = $scanExit; ComputerName = $computer; Message = ''; DurationSeconds = $DurationSeconds }
        if ($gzip.Length) { $r.JsonGzip = $gzip.ToString() } else { $r.Json = $json.ToString() }
        $r.Sbom = $sboms.ToArray()
        return [pscustomobject]$r
    }
    $err = ($StdErr -split "`r?`n" | Where-Object { $_ -and $_ -notmatch '^(Warning: Permanently added|\*\*)' }) -join ' '
    if ($ExitCode -eq 255 -and $null -eq $scanExit -and -not $remoteError) {
        return [pscustomobject]@{ Target = $Target; Status = 'Unreachable'; ExitCode = $ExitCode; Message = $(if ($err) { $err } else { 'SSH connection failed.' }); DurationSeconds = $DurationSeconds }
    }
    $msg = if ($err -match 'sudo: .*password') { "sudo needs a password on the target (passwordless sudo is required for --sudo): $err" }
    elseif ($remoteError) { "The scan failed on the target: $remoteError" }
    elseif ($err) { $err }
    else { "The remote scan ended with exit code $ExitCode and no result." }
    [pscustomobject]@{ Target = $Target; Status = 'Failed'; ExitCode = $(if ($null -ne $scanExit) { $scanExit } else { $ExitCode }); Message = $msg.Trim(); DurationSeconds = $DurationSeconds }
}

function Invoke-WCSshTransport {
    <#
    .SYNOPSIS
    Runs the scan on many targets over SSH in parallel and streams one result per target.
    .DESCRIPTION
    Kept separate so tests can replace it (Mock Invoke-WCSshTransport). Emits the same result objects as
    Invoke-WCRemoteTransport: Target, Status, ExitCode, Message, JsonGzip, Output, DurationSeconds.
    #>
    param(
        [Parameter(Mandatory)][string[]]$Target, [Parameter(Mandatory)][byte[]]$Package, [Parameter(Mandatory)][string]$RemoteCommand,
        [string]$User, [int]$Port, [string]$IdentityFile, [string[]]$SshOption = @(), [string]$SshPath = 'ssh',
        [int]$ThrottleLimit = 32, [int]$TimeoutSeconds = 2400
    )
    $ssh = (Get-Command -Name $SshPath -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1).Source
    if (-not $ssh) { throw "The OpenSSH client '$SshPath' was not found. Install OpenSSH (Windows: Settings > Optional features > OpenSSH Client)." }
    $jobs = foreach ($t in $Target) {
        $parsed = ConvertTo-WCSshTarget -Target $t -DefaultUser $User -DefaultPort $Port
        $argv = [System.Collections.Generic.List[string]]::new()
        foreach ($o in @('BatchMode=yes', 'ConnectTimeout=20', 'ServerAliveInterval=30', 'ServerAliveCountMax=4') + @($SshOption | Where-Object { $_ })) { $argv.Add('-o'); $argv.Add($o) }
        if ($IdentityFile) { $argv.Add('-i'); $argv.Add($IdentityFile) }
        if ($parsed.Port) { $argv.Add('-p'); $argv.Add([string]$parsed.Port) }
        if ($parsed.User) { $argv.Add('-l'); $argv.Add($parsed.User) }
        $argv.Add('-T'); $argv.Add($parsed.Host); $argv.Add($RemoteCommand)
        [pscustomobject]@{ Target = $t; Args = $argv.ToArray() }
    }
    # ProcessStartInfo.ArgumentList (exact arguments, no quoting) exists in .NET Core / PowerShell 7 only. Windows
    # PowerShell 5.1 builds one command line with the Windows quoting rules instead.
    $runArgs = @{ Ssh = $ssh; Package = $Package; TimeoutSeconds = $TimeoutSeconds; HasArgumentList = [bool]([Diagnostics.ProcessStartInfo].GetProperty('ArgumentList')) }
    Invoke-WCParallel -InputObject $jobs -ThrottleLimit $ThrottleLimit -Arguments $runArgs -ScriptBlock {
        param($job, $a)
        function ConvertTo-QuotedArgument([string]$Value) {
            # CommandLineToArgvW rules: quote when needed, double the backslashes before a quote.
            # Same as ConvertTo-WCQuotedArgument in deploy/Invoke-WCHostScan.ps1 (a standalone script): keep both in step.
            if ($Value -eq '') { return '""' }
            if ($Value -notmatch '[\s"]') { return $Value }
            $e = [regex]::Replace($Value, '(\\*)"', { param($m) ($m.Groups[1].Value * 2) + '\"' })
            $e = [regex]::Replace($e, '(\\+)$', { param($m) $m.Groups[1].Value * 2 })
            '"' + $e + '"'
        }
        $bytes = $a.Package
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $psi = New-Object System.Diagnostics.ProcessStartInfo $a.Ssh
        if ($a.HasArgumentList) { foreach ($x in $job.Args) { $psi.ArgumentList.Add($x) } }
        else { $psi.Arguments = (@($job.Args | ForEach-Object { ConvertTo-QuotedArgument $_ }) -join ' ') }
        $psi.RedirectStandardInput = $true; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.UseShellExecute = $false
        try {
            $p = [System.Diagnostics.Process]::Start($psi)
            $out = $p.StandardOutput.ReadToEndAsync(); $err = $p.StandardError.ReadToEndAsync()
            try { $p.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length); $p.StandardInput.Close() } catch { Write-Verbose "stdin closed early: $($_.Exception.Message)" }
            if (-not $p.WaitForExit([int]$a.TimeoutSeconds * 1000)) {
                try { $p.Kill() } catch { Write-Verbose 'kill failed' }
                [pscustomobject]@{ Target = $job.Target; Status = 'Timeout'; Message = "No answer within $($a.TimeoutSeconds) s."; DurationSeconds = [math]::Round($sw.Elapsed.TotalSeconds, 1) }
                return
            }
            $p.WaitForExit()
            [pscustomobject]@{ Target = $job.Target; ExitCode = $p.ExitCode; StdOut = $out.Result; StdErr = $err.Result; DurationSeconds = [math]::Round($sw.Elapsed.TotalSeconds, 1) }
        }
        catch { [pscustomobject]@{ Target = $job.Target; Status = 'Unreachable'; Message = $_.Exception.Message; DurationSeconds = [math]::Round($sw.Elapsed.TotalSeconds, 1) } }
    } | ForEach-Object {
        if ($_.Status) { $_ } else { ConvertFrom-WCSshOutput -Target $_.Target -ExitCode $_.ExitCode -StdOut $_.StdOut -StdErr $_.StdErr -DurationSeconds $_.DurationSeconds }
    }
}
