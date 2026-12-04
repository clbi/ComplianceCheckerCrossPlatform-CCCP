# CCCP Server: send scan reports and SBOMs to a central server (https://github.com/clbi/CCCP-Server).
#
# A computer registers once with the server's shared enrollment token and gets its own upload key, which is kept
# in a key file (one line per server and machine) and used for every later upload. Reports are sent gzip-compressed
# over HTTPS. Works in Windows PowerShell 5.1 and PowerShell 7. macOS and Linux use unix/lib/upload.sh instead.

function Get-WCServerKeyFile {
    <#
    .SYNOPSIS
    Where machine upload keys are kept: WINCOMPLIANCE_KEY_FILE, else ProgramData (elevated, for scheduled scans
    as SYSTEM) or the user's local application data.
    #>
    if ($env:WINCOMPLIANCE_KEY_FILE) { return $env:WINCOMPLIANCE_KEY_FILE }
    $onWin = $script:WCIsWindows
    if ($onWin) {
        $elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        $base = if ($elevated) { $env:ProgramData } else { $env:LOCALAPPDATA }
        return (Join-Path (Join-Path $base 'WinCompliance') 'server-keys')
    }
    $cfg = if ($env:XDG_CONFIG_HOME) { $env:XDG_CONFIG_HOME } else { Join-Path $HOME '.config' }
    return (Join-Path (Join-Path $cfg 'wincompliance') 'server-keys')
}

function Get-WCServerEnrollmentToken {
    <#
    .SYNOPSIS
    The enrollment token: WINCOMPLIANCE_ENROLLMENT_TOKEN, or the file "enrollment-token" next to the key file
    (written by Register-WCScheduledScan.ps1 -EnrollmentToken, readable only by SYSTEM and Administrators).
    #>
    param([string]$KeyFile = (Get-WCServerKeyFile))
    if ($env:WINCOMPLIANCE_ENROLLMENT_TOKEN) { return $env:WINCOMPLIANCE_ENROLLMENT_TOKEN }
    $f = Join-Path (Split-Path -Parent $KeyFile) 'enrollment-token'
    if (Test-Path -LiteralPath $f -PathType Leaf) { return ([IO.File]::ReadAllText($f)).Trim() }
    return ''
}

function Set-WCPrivateFileAccess {
    <# Makes a file readable only by SYSTEM, Administrators and the current user (Windows) or its owner (elsewhere). #>
    param([Parameter(Mandatory)][string]$Path)
    $onWin = $script:WCIsWindows
    if (-not $onWin) { & chmod 600 $Path 2>$null; return }
    try {
        $acl = New-Object System.Security.AccessControl.FileSecurity
        $acl.SetAccessRuleProtection($true, $false)
        $owners = @('S-1-5-18', 'S-1-5-32-544', [Security.Principal.WindowsIdentity]::GetCurrent().User.Value) | Select-Object -Unique
        foreach ($sid in $owners) {
            $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier $sid), 'FullControl', 'Allow')))
        }
        Set-Acl -LiteralPath $Path -AclObject $acl
    }
    catch { Write-Warning "Could not restrict access to ${Path}: $($_.Exception.Message)" }
}

function ConvertTo-WCServerUrl {
    <# Normalises the server URL and refuses plain http except to this computer (the token would travel in clear). #>
    param([Parameter(Mandatory)][string]$Server)
    $u = $Server.Trim().TrimEnd('/')
    if ($u -notmatch '^https?://[^/\s]+') { throw "The server must be a URL like https://cccp.example.com (got '$Server')." }
    if ($u -match '^http://' -and $u -notmatch '^http://(localhost|127\.0\.0\.1|\[::1\])(:\d+)?(/|$)' -and $env:WINCOMPLIANCE_ALLOW_HTTP -ne '1') {
        throw "Refusing to send keys over plain http to $u. Use https (or set WINCOMPLIANCE_ALLOW_HTTP=1 for a test server)."
    }
    return $u
}

function Get-WCReportIdentity {
    <#
    .SYNOPSIS
    Which computer (or tenant) a scan report or SBOM file describes, and what kind of document it is.
    #>
    param([Parameter(Mandatory)][string]$Path)
    $raw = [IO.File]::ReadAllText((Resolve-Path -LiteralPath $Path).ProviderPath)
    try { $doc = $raw | ConvertFrom-Json } catch { throw "$Path is not valid JSON." }
    $id = [ordered]@{ Document = ''; MachineId = ''; ComputerName = ''; Domain = ''; Kind = 'host' }
    if ($doc.PSObject.Properties['bomFormat'] -and $doc.bomFormat -eq 'CycloneDX') {
        $id.Document = 'cyclonedx'
        $c = $doc.metadata.component
        if ($c) {
            $id.ComputerName = [string]$c.name
            foreach ($p in @($c.properties)) {
                if ($p.name -eq 'wincompliance:machineId') { $id.MachineId = [string]$p.value }
                if ($p.name -eq 'wincompliance:domain') { $id.Domain = [string]$p.value }
            }
        }
    }
    elseif ($doc.PSObject.Properties['spdxVersion']) {
        $id.Document = 'spdx'
        $h = @($doc.packages | Where-Object { $_.SPDXID -eq 'SPDXRef-Host' -or $_.primaryPackagePurpose -eq 'DEVICE' })[0]
        if ($h) { $id.ComputerName = [string]$h.name }
    }
    elseif ($doc.PSObject.Properties['Scan'] -and $doc.PSObject.Properties['Host']) {
        $id.Document = 'scan'
        $id.ComputerName = [string]$doc.Host.ComputerName
        if ($doc.Host.PSObject.Properties['MachineId']) { $id.MachineId = [string]$doc.Host.MachineId }
        $id.Domain = [string]$doc.Host.Domain
        if ($doc.Host.Family -eq 'Tenant') { $id.Kind = 'tenant' }
    }
    else { throw "$Path is not a WinCompliance scan report or an SBOM." }
    if (-not $id.ComputerName) { throw "$Path does not say which computer it describes." }
    $id.MachineId = $id.MachineId.Trim().ToLowerInvariant()
    [pscustomobject]$id
}

function Get-WCServerIdentityKey {
    <# The key-file key of a machine: its machine id, or its name when the report has none (older clients). #>
    param($Identity)
    if ($Identity.MachineId) { return $Identity.MachineId }
    $name = $Identity.ComputerName.ToLowerInvariant()
    $dom = ([string]$Identity.Domain).ToLowerInvariant()
    if ($dom -and $dom -ne 'workgroup' -and $name -notmatch '\.') { $name = "$name.$dom" }
    return "name:$name"
}

function Read-WCServerKeyFile {
    param([string]$KeyFile)
    $entries = [System.Collections.Generic.List[object]]::new()
    if (Test-Path -LiteralPath $KeyFile -PathType Leaf) {
        foreach ($line in [IO.File]::ReadAllLines($KeyFile)) {
            $f = $line -split "`t"
            if ($f.Count -ge 3 -and $f[0] -and -not $line.StartsWith('#')) {
                $entries.Add([pscustomobject]@{ Server = $f[0]; Identity = $f[1]; Key = $f[2]; AssetId = $(if ($f.Count -ge 4) { $f[3] } else { '' }) })
            }
        }
    }
    return , $entries
}

function Write-WCServerKeyFile {
    <# Writes the key file readable only by its owner (SYSTEM and Administrators in ProgramData). #>
    param([string]$KeyFile, $Entries)
    $dir = Split-Path -Parent $KeyFile
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { $null = New-Item -ItemType Directory -Path $dir -Force }
    $lines = @('# WinCompliance: CCCP Server upload keys (server, machine, key, asset). Keep this file private.')
    $lines += @($Entries | ForEach-Object { "$($_.Server)`t$($_.Identity)`t$($_.Key)`t$($_.AssetId)" })
    if (-not (Test-Path -LiteralPath $KeyFile)) {
        $null = New-Item -ItemType File -Path $KeyFile
        Set-WCPrivateFileAccess -Path $KeyFile   # before any key is written to it
    }
    [IO.File]::WriteAllLines($KeyFile, [string[]]$lines, (New-Object System.Text.UTF8Encoding $false))
}

function Invoke-WCServerRequest {
    <#
    .SYNOPSIS
    One HTTPS POST to the server. Returns StatusCode and the decoded JSON answer. Never throws for HTTP errors.
    #>
    param(
        [Parameter(Mandatory)][string]$Uri,
        [Parameter(Mandatory)][string]$Token,
        [Parameter(Mandatory)][byte[]]$Body,
        [switch]$Gzip
    )
    if ($PSVersionTable.PSEdition -ne 'Core') {
        Add-Type -AssemblyName System.Net.Http
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    }
    $client = New-Object System.Net.Http.HttpClient
    $client.Timeout = [TimeSpan]::FromMinutes(5)
    try {
        $req = New-Object System.Net.Http.HttpRequestMessage ([System.Net.Http.HttpMethod]::Post), $Uri
        $null = $req.Headers.TryAddWithoutValidation('Authorization', "Bearer $Token")
        $null = $req.Headers.TryAddWithoutValidation('User-Agent', "WinCompliance/$script:WCVersion")
        $payload = $Body
        if ($Gzip) {
            $ms = New-Object IO.MemoryStream
            $gz = New-Object IO.Compression.GZipStream $ms, ([IO.Compression.CompressionMode]::Compress)
            $gz.Write($Body, 0, $Body.Length); $gz.Close()
            $payload = $ms.ToArray()
        }
        $content = New-Object System.Net.Http.ByteArrayContent (, $payload)
        $content.Headers.ContentType = New-Object System.Net.Http.Headers.MediaTypeHeaderValue 'application/json'
        if ($Gzip) { $content.Headers.ContentEncoding.Add('gzip') }
        $req.Content = $content
        $resp = $client.SendAsync($req).GetAwaiter().GetResult()
        $text = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        $json = $null
        try { if ($text) { $json = $text | ConvertFrom-Json } } catch { $json = $null }
        [pscustomobject]@{ StatusCode = [int]$resp.StatusCode; Body = $json; Text = $text }
    }
    catch {
        $e = $_.Exception
        while ($e.InnerException) { $e = $e.InnerException }
        [pscustomobject]@{ StatusCode = 0; Body = $null; Text = "Could not reach ${Uri}: $($e.Message)" }
    }
    finally { $client.Dispose() }
}

function Register-WCServerMachine {
    <#
    .SYNOPSIS
    Registers a computer with the server's enrollment token and returns its new upload key and asset id.
    #>
    param([Parameter(Mandatory)][string]$Server, [Parameter(Mandatory)][string]$EnrollmentToken, [Parameter(Mandatory)]$Identity)
    $body = [ordered]@{ machineId = $Identity.MachineId; computerName = $Identity.ComputerName; domain = $Identity.Domain; kind = $Identity.Kind } | ConvertTo-Json -Compress
    $r = Invoke-WCServerRequest -Uri "$Server/api/v1/enroll" -Token $EnrollmentToken -Body ([Text.Encoding]::UTF8.GetBytes($body))
    if ($r.StatusCode -ne 201 -or -not $r.Body.key) {
        $msg = if ($r.Body -and $r.Body.error) { $r.Body.error } else { $r.Text }
        throw "Registering $($Identity.ComputerName) with $Server failed ($($r.StatusCode)): $msg"
    }
    [pscustomobject]@{ Key = [string]$r.Body.key; AssetId = [string]$r.Body.assetId }
}

function Send-WCServerReport {
    <#
    .SYNOPSIS
    Sends scan reports (JSON) and SBOMs (CycloneDX/SPDX JSON) to CCCP Server.

    .DESCRIPTION
    Each file is sent with the upload key of the computer it describes. A computer without a key is registered
    first with the enrollment token (parameter, WINCOMPLIANCE_ENROLLMENT_TOKEN or the enrollment-token file next
    to the key file); its key is saved in the key
    file for later uploads, so the token is only needed the first time. A revoked key is replaced the same way.
    Returns one result per file; Ok is false for files that were not stored.

    .EXAMPLE
    Send-WCServerReport -Server https://cccp.example.com -Path .\reports\srv01.json -EnrollmentToken $token
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Server,
        [Parameter(Mandatory)][string[]]$Path,
        [string]$EnrollmentToken,
        [string]$KeyFile = (Get-WCServerKeyFile)
    )
    $Server = ConvertTo-WCServerUrl $Server
    if (-not $EnrollmentToken) { $EnrollmentToken = Get-WCServerEnrollmentToken -KeyFile $KeyFile }
    $entries = Read-WCServerKeyFile $KeyFile
    foreach ($p in $Path) {
        $res = [ordered]@{ Path = $p; Ok = $false; Status = 0; Kind = ''; AssetId = ''; Duplicate = $false; Message = '' }
        try {
            $identity = Get-WCReportIdentity -Path $p
            $idKey = Get-WCServerIdentityKey $identity
            $res.Kind = $identity.Document
            $bytes = [IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $p).ProviderPath)
            for ($attempt = 1; $attempt -le 2; $attempt++) {
                $entry = @($entries | Where-Object { $_.Server -eq $Server -and $_.Identity -eq $idKey })[0]
                if (-not $entry) {
                    if (-not $EnrollmentToken) {
                        throw "No upload key for $($identity.ComputerName) on $Server yet. Give the server's enrollment token once (--enrollment-token or WINCOMPLIANCE_ENROLLMENT_TOKEN)."
                    }
                    $reg = Register-WCServerMachine -Server $Server -EnrollmentToken $EnrollmentToken -Identity $identity
                    $entry = [pscustomobject]@{ Server = $Server; Identity = $idKey; Key = $reg.Key; AssetId = $reg.AssetId }
                    $entries.Add($entry)
                    Write-WCServerKeyFile -KeyFile $KeyFile -Entries $entries
                    Write-Verbose "Registered $($identity.ComputerName) with $Server (asset $($reg.AssetId)); key saved in $KeyFile"
                }
                $r = Invoke-WCServerRequest -Uri "$Server/api/v1/reports" -Token $entry.Key -Body $bytes -Gzip
                $res.Status = $r.StatusCode
                if ($r.StatusCode -eq 401 -and $EnrollmentToken -and $attempt -eq 1) {
                    # The key was revoked on the server: forget it and register again.
                    $null = $entries.Remove($entry)
                    Write-WCServerKeyFile -KeyFile $KeyFile -Entries $entries
                    continue
                }
                break
            }
            if ($r.StatusCode -in 200, 201) {
                $res.Ok = $true
                $res.AssetId = [string]$r.Body.assetId
                $res.Duplicate = [bool]$r.Body.duplicate
                $res.Message = if ($res.Duplicate) { 'already on the server' } elseif ($r.Body.historic) { 'stored as history (older than the latest scan)' } else { 'stored' }
            }
            else {
                $res.Message = if ($r.Body -and $r.Body.error) { [string]$r.Body.error } else { $r.Text }
            }
        }
        catch { $res.Message = $_.Exception.Message }
        [pscustomobject]$res
    }
}

function Get-WCServerUploadFile {
    <# Expands folders to the report and SBOM files in them, as CCCP Server's file import would pick them. #>
    param([string[]]$Path)
    foreach ($p in $Path) {
        if (Test-Path -LiteralPath $p -PathType Container) {
            Get-ChildItem -LiteralPath $p -Recurse -File -Filter '*.json' | Where-Object {
                $n = $_.Name.ToLowerInvariant()
                -not $n.StartsWith('fleet') -and -not $n.EndsWith('.status.json') -and -not $n.EndsWith('.sarif.json') -and -not $n.EndsWith('-summary.json')
            } | Sort-Object FullName | ForEach-Object { $_.FullName }
        }
        elseif (Test-Path -LiteralPath $p -PathType Leaf) { (Resolve-Path -LiteralPath $p).ProviderPath }
        else { throw "File or folder not found: $p" }
    }
}
