# Remote scans of macOS and Linux computers (or Windows with OpenSSH) over plain SSH.
#
# How it works: the controller starts one "ssh" process per target (OpenSSH client: built into Windows 10+,
# macOS and Linux) with key-based, non-interactive authentication. The tool .zip is streamed over the SSH
# connection's standard input into a private temporary folder; PowerShell 7 on the target unpacks it and runs
# deploy/Invoke-WCHostScan.ps1, which prints one result line (gzip+base64 JSON, same as the WinRM path).
# The temporary folder is removed when the connection ends. Nothing is installed or left behind.

$script:WCSshResultMarker = 'WINCOMPLIANCE-RESULT:'
$script:WCSshNoPwshMarker = 'WINCOMPLIANCE-NOPWSH'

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
    Builds the POSIX shell command run on a target: receive the zip on stdin, find pwsh, unpack, scan.
    #>
    param([string[]]$ScanArguments, [int]$TimeoutSeconds = 1800, [switch]$Sudo, [string]$PwshPath)
    foreach ($a in @($ScanArguments) + @($PwshPath)) {
        if ($a -and $a -notmatch '^[\w.,:*/@+=-]+$') { throw "Unsupported character in '$a' for an SSH scan (use letters, digits and . , : * / @ + = - _)." }
    }
    $sudoPrefix = if ($Sudo) { 'sudo -n ' } else { '' }
    $scan = (@($ScanArguments) | Where-Object { $_ }) -join ' '
    $scanPart = if ($scan) { ' -ScanArguments "' + $scan + '"' } else { '' }
    $candidates = 'pwsh /usr/local/bin/pwsh /usr/bin/pwsh /opt/microsoft/powershell/7/pwsh /usr/local/microsoft/powershell/7/pwsh /opt/homebrew/bin/pwsh /snap/bin/pwsh'
    $lines = @(
        'umask 077'
        'd=$(mktemp -d 2>/dev/null || mktemp -d -t wincompliance) || exit 5'
        'trap "rm -rf $d" EXIT'
        'cat > "$d/tool.zip" || exit 5'
        "P=`"$PwshPath`""
        "if [ -z `"`$P`" ]; then for c in $candidates; do if command -v `$c >/dev/null 2>&1; then P=`$(command -v `$c); break; fi; done; fi"
        "if [ -z `"`$P`" ]; then echo $($script:WCSshNoPwshMarker); exit 3; fi"
        '"$P" -NoProfile -NonInteractive -Command "& { Expand-Archive -LiteralPath \$args[0] -DestinationPath \$args[1] }" "$d/tool.zip" "$d/tool" || exit 5'
        "$sudoPrefix`"`$P`" -NoProfile -NonInteractive -File `"`$d/tool/deploy/Invoke-WCHostScan.ps1`" -ToolPath `"`$d/tool`" -TimeoutSeconds $TimeoutSeconds -PassThruJson$scanPart"
    )
    # Run through sh so the login shell of the account (bash, zsh, fish ...) does not matter.
    $script = $lines -join '; '
    if ($script.Contains("'")) { throw 'Internal error: the remote command must not contain single quotes.' }
    "sh -c '$script'"
}

function ConvertFrom-WCSshOutput {
    <# Turns the exit code and output of one ssh run into a host result (Status, Message, JsonGzip ...). #>
    param([string]$Target, [int]$ExitCode, [string]$StdOut, [string]$StdErr, [double]$DurationSeconds)
    $line = @($StdOut -split "`r?`n" | Where-Object { $_.StartsWith($script:WCSshResultMarker) }) | Select-Object -Last 1
    if ($line) {
        try {
            $o = $line.Substring($script:WCSshResultMarker.Length) | ConvertFrom-Json
            $r = [ordered]@{ Target = $Target }
            foreach ($p in $o.PSObject.Properties) { $r[$p.Name] = $p.Value }
            if (-not $r.DurationSeconds) { $r.DurationSeconds = $DurationSeconds }
            return [pscustomobject]$r
        }
        catch { return [pscustomobject]@{ Target = $Target; Status = 'Failed'; Message = "Unreadable result: $($_.Exception.Message)"; DurationSeconds = $DurationSeconds } }
    }
    $err = ($StdErr -split "`r?`n" | Where-Object { $_ -and $_ -notmatch '^(Warning: Permanently added|\*\*)' }) -join ' '
    if ($StdOut -match $script:WCSshNoPwshMarker) {
        return [pscustomobject]@{ Target = $Target; Status = 'NoPwsh'; ExitCode = 3; Message = 'PowerShell 7 (pwsh) was not found on the target.'; DurationSeconds = $DurationSeconds }
    }
    if ($ExitCode -eq 255) {
        return [pscustomobject]@{ Target = $Target; Status = 'Unreachable'; ExitCode = $ExitCode; Message = $(if ($err) { $err } else { 'SSH connection failed.' }); DurationSeconds = $DurationSeconds }
    }
    $msg = if ($err -match 'sudo: .*password') { "sudo needs a password on the target (passwordless sudo is required for --sudo): $err" } elseif ($err) { $err } else { "The remote scan ended with exit code $ExitCode and no result." }
    [pscustomobject]@{ Target = $Target; Status = 'Failed'; ExitCode = $ExitCode; Message = $msg.Trim(); Output = $StdOut.Trim(); DurationSeconds = $DurationSeconds }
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
    $jobs | ForEach-Object -ThrottleLimit $ThrottleLimit -Parallel {
        $job = $_
        $bytes = $using:Package
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $psi = [System.Diagnostics.ProcessStartInfo]::new($using:ssh)
        foreach ($a in $job.Args) { $psi.ArgumentList.Add($a) }
        $psi.RedirectStandardInput = $true; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.UseShellExecute = $false
        try {
            $p = [System.Diagnostics.Process]::Start($psi)
            $out = $p.StandardOutput.ReadToEndAsync(); $err = $p.StandardError.ReadToEndAsync()
            try { $p.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length); $p.StandardInput.Close() } catch { Write-Verbose "stdin closed early: $($_.Exception.Message)" }
            if (-not $p.WaitForExit([int]$using:TimeoutSeconds * 1000)) {
                try { $p.Kill($true) } catch { Write-Verbose 'kill failed' }
                [pscustomobject]@{ Target = $job.Target; Status = 'Timeout'; Message = "No answer within $($using:TimeoutSeconds) s."; DurationSeconds = [math]::Round($sw.Elapsed.TotalSeconds, 1) }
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
