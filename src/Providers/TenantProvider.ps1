# The tenant provider reads a Microsoft 365 / Entra ID / Azure tenant over REST: Microsoft Graph, Azure Resource
# Manager, the Exchange Online admin API and public DNS. It only ever sends GET requests, except for the OAuth token
# requests and the Exchange Online cmdlet endpoint, where it only allows Get-* cmdlets. Plain Invoke-WebRequest,
# no modules, so it works in Windows PowerShell 5.1 and PowerShell 7 on any OS.
#
# Sign-in (one of):
#   * certificate   app registration + certificate (thumbprint in the certificate store, or a .pfx file)  [recommended]
#   * client secret app registration + secret, read from an environment variable (never from the command line)
#   * device code   interactive sign-in of an administrator (delegated permissions)
#   * tokens        access tokens obtained elsewhere, in WINCOMPLIANCE_GRAPH_TOKEN / _ARM_TOKEN / _EXO_TOKEN
# APIs the account cannot reach (no token, no permission, no licence) make the checks that need them Skipped.

$script:WCTenantResources = [ordered]@{
    graph = 'https://graph.microsoft.com'
    arm   = 'https://management.azure.com'
    exo   = 'https://outlook.office365.com'
}

# Microsoft Graph Command Line Tools: a public client Microsoft provides for interactive sign-in to Graph.
$script:WCDefaultPublicClientId = '14d82eec-204b-4c2f-b7e8-296a70dab67e'

# Delegated Graph permissions requested with --device-code (all read-only).
$script:WCTenantDelegatedScopes = @(
    'Directory.Read.All', 'Policy.Read.All', 'RoleManagement.Read.Directory', 'AuditLog.Read.All', 'Reports.Read.All',
    'UserAuthenticationMethod.Read.All', 'SecurityEvents.Read.All', 'SharePointTenantSettings.Read.All',
    'DeviceManagementConfiguration.Read.All', 'DeviceManagementManagedDevices.Read.All', 'Application.Read.All', 'Domain.Read.All'
)

function ConvertTo-WCBase64Url {
    param([byte[]]$Bytes)
    return [Convert]::ToBase64String($Bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

function New-WCClientAssertion {
    <#
    .SYNOPSIS
    A signed JWT (RS256) that proves possession of the app registration's certificate (OAuth client assertion).
    #>
    param([Parameter(Mandatory)][string]$ClientId, [Parameter(Mandatory)][string]$Audience,
        [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate, [datetime]$Now = [datetime]::UtcNow)
    $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Certificate)
    if (-not $rsa) { throw "The certificate $($Certificate.Thumbprint) has no RSA private key that can be used." }
    $epoch = [datetime]'1970-01-01T00:00:00Z'
    $nbf = [long]($Now.ToUniversalTime() - $epoch.ToUniversalTime()).TotalSeconds
    $header = [ordered]@{ alg = 'RS256'; typ = 'JWT'; x5t = (ConvertTo-WCBase64Url $Certificate.GetCertHash()) }
    $payload = [ordered]@{ aud = $Audience; iss = $ClientId; sub = $ClientId; jti = [guid]::NewGuid().ToString(); nbf = $nbf; exp = $nbf + 600 }
    $enc = [Text.Encoding]::UTF8
    $unsigned = (ConvertTo-WCBase64Url $enc.GetBytes(($header | ConvertTo-Json -Compress))) + '.' + (ConvertTo-WCBase64Url $enc.GetBytes(($payload | ConvertTo-Json -Compress)))
    $sig = $rsa.SignData($enc.GetBytes($unsigned), [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    return "$unsigned.$(ConvertTo-WCBase64Url $sig)"
}

function Get-WCJwtClaim {
    <# The claims of a JWT access token (not validated; only used for names in messages and the Exchange routing header). #>
    param([string]$Token)
    try {
        $p = $Token.Split('.')[1].Replace('-', '+').Replace('_', '/')
        switch ($p.Length % 4) { 2 { $p += '==' } 3 { $p += '=' } }
        return ConvertFrom-WCJson ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($p)))
    }
    catch { return [ordered]@{} }
}

function Invoke-WCTenantHttp {
    <#
    .SYNOPSIS
    One HTTP request. Returns @{ Status; Content; RetryAfter }. Never throws for HTTP error statuses.
    The only place that talks to the network (mocked in the tests).
    #>
    param([string]$Method = 'GET', [Parameter(Mandatory)][string]$Uri, [hashtable]$Headers = @{}, $Body, [string]$ContentType)
    if ($script:WCIsDesktopEdition) {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    }
    $req = @{ Method = $Method; Uri = $Uri; Headers = $Headers; UseBasicParsing = $true; ErrorAction = 'Stop' }
    if ($null -ne $Body) { $req.Body = $Body }
    if ($ContentType) { $req.ContentType = $ContentType }
    try {
        $r = Invoke-WebRequest @req
        $content = $r.Content
        if ($content -is [byte[]]) { $content = [Text.Encoding]::UTF8.GetString($content) }
        return @{ Status = [int]$r.StatusCode; Content = [string]$content; RetryAfter = 0 }
    }
    catch {
        $resp = $_.Exception.Response
        if ($null -eq $resp) { throw "Request to $(([uri]$Uri).Host) failed: $($_.Exception.Message)" }
        $code = [int]$resp.StatusCode
        $text = if ($_.ErrorDetails -and $_.ErrorDetails.Message) { [string]$_.ErrorDetails.Message } else { '' }
        if (-not $text -and $resp -is [System.Net.WebResponse]) {
            try { $sr = New-Object IO.StreamReader($resp.GetResponseStream()); $text = $sr.ReadToEnd(); $sr.Close() } catch { $text = '' }
        }
        $retry = 0
        try { $ra = $resp.Headers['Retry-After']; if (-not $ra -and $resp.Headers.RetryAfter) { $ra = $resp.Headers.RetryAfter.Delta.TotalSeconds }; $retry = [int]("$ra" -replace '[^\d].*$', '') } catch { $retry = 0 }
        return @{ Status = $code; Content = $text; RetryAfter = $retry }
    }
}

function Get-WCHttpErrorText {
    <# The error message of a Graph / ARM / OAuth error response. #>
    param([string]$Content)
    try {
        $j = ConvertFrom-WCJson $Content
        foreach ($p in 'error/message', 'error_description', 'error/code', 'error', 'message') {
            $v = Get-WCTenantProperty $j $p
            if ($v -and $v -isnot [System.Collections.IDictionary]) { return ([string]$v -split "`r?`n")[0] }
        }
    }
    catch { Write-Verbose 'not JSON' }
    if ($Content.Length -gt 200) { return $Content.Substring(0, 200) }
    return $Content
}

function Invoke-WCTokenRequest {
    param([Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][hashtable]$Form)
    $body = ($Form.Keys | ForEach-Object { "$_=$([uri]::EscapeDataString([string]$Form[$_]))" }) -join '&'
    $r = Invoke-WCTenantHttp -Method POST -Uri "https://login.microsoftonline.com/$TenantId/oauth2/v2.0/token" -Body $body -ContentType 'application/x-www-form-urlencoded'
    $j = if ($r.Content) { try { ConvertFrom-WCJson $r.Content } catch { [ordered]@{} } } else { [ordered]@{} }
    return @{ Status = $r.Status; Json = $j; Error = $(if ($r.Status -ne 200) { Get-WCHttpErrorText $r.Content } else { $null }) }
}

function Get-WCTenantToken {
    <#
    .SYNOPSIS
    An access token for graph, arm or exo, acquired on first use and cached. Throws a "Skipped" exception when the
    scan account cannot get one (the checks that need that API are then skipped, not failed).
    #>
    param([Parameter(Mandatory)]$Provider, [Parameter(Mandatory)][ValidateSet('graph', 'arm', 'exo')][string]$Api)
    $t = $Provider.Tokens[$Api]
    if ($t -and $t.ExpiresAt -gt [datetime]::UtcNow.AddMinutes(2)) { return $t.Token }
    if ($Provider.TokenErrors.ContainsKey($Api)) { throw (New-WCStatusException $Provider.TokenErrors[$Api]) }
    $resource = $script:WCTenantResources[$Api]
    $label = @{ graph = 'Microsoft Graph'; arm = 'Azure Resource Manager'; exo = 'Exchange Online' }[$Api]
    $envToken = [Environment]::GetEnvironmentVariable("WINCOMPLIANCE_$($Api.ToUpperInvariant())_TOKEN")
    $a = $Provider.Auth
    $res = $null
    if ($envToken) {
        $Provider.Tokens[$Api] = @{ Token = $envToken.Trim(); ExpiresAt = [datetime]::UtcNow.AddMinutes(55) }
        return $envToken.Trim()
    }
    elseif ($a.Mode -eq 'Certificate') {
        $aud = "https://login.microsoftonline.com/$($a.TenantId)/oauth2/v2.0/token"
        $res = Invoke-WCTokenRequest -TenantId $a.TenantId -Form @{
            grant_type = 'client_credentials'; client_id = $a.ClientId; scope = "$resource/.default"
            client_assertion_type = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'
            client_assertion = (New-WCClientAssertion -ClientId $a.ClientId -Audience $aud -Certificate $a.Certificate)
        }
    }
    elseif ($a.Mode -eq 'Secret') {
        $res = Invoke-WCTokenRequest -TenantId $a.TenantId -Form @{ grant_type = 'client_credentials'; client_id = $a.ClientId; client_secret = $a.ClientSecret; scope = "$resource/.default" }
    }
    elseif ($a.Mode -eq 'DeviceCode') {
        if (-not $a.RefreshToken) { Start-WCDeviceCodeSignIn -Provider $Provider }
        $scope = if ($Api -eq 'graph') { ($script:WCTenantDelegatedScopes | ForEach-Object { "$resource/$_" }) -join ' ' } elseif ($Api -eq 'arm') { "$resource/user_impersonation" } else { "$resource/.default" }
        $res = Invoke-WCTokenRequest -TenantId $a.TenantId -Form @{ grant_type = 'refresh_token'; client_id = $a.ClientId; refresh_token = $a.RefreshToken; scope = "$scope offline_access" }
        if ($res.Status -eq 200 -and $res.Json.refresh_token) { $a.RefreshToken = [string]$res.Json.refresh_token }
    }
    else {
        $Provider.TokenErrors[$Api] = "No access token for $label (set WINCOMPLIANCE_$($Api.ToUpperInvariant())_TOKEN or sign in with --certificate, --client-secret-env or --device-code)"
        throw (New-WCStatusException $Provider.TokenErrors[$Api])
    }
    if ($res.Status -ne 200 -or -not $res.Json.access_token) {
        $Provider.TokenErrors[$Api] = "No access token for $($label): $($res.Error)"
        throw (New-WCStatusException $Provider.TokenErrors[$Api])
    }
    $Provider.Tokens[$Api] = @{ Token = [string]$res.Json.access_token; ExpiresAt = [datetime]::UtcNow.AddSeconds([int]$res.Json.expires_in) }
    return $Provider.Tokens[$Api].Token
}

function Start-WCDeviceCodeSignIn {
    <# Interactive sign-in: prints a code to enter at https://microsoft.com/devicelogin and waits for it. #>
    param([Parameter(Mandatory)]$Provider)
    $a = $Provider.Auth
    $scope = (@($script:WCTenantDelegatedScopes | ForEach-Object { "https://graph.microsoft.com/$_" }) + 'offline_access') -join ' '
    $body = "client_id=$([uri]::EscapeDataString($a.ClientId))&scope=$([uri]::EscapeDataString($scope))"
    $r = Invoke-WCTenantHttp -Method POST -Uri "https://login.microsoftonline.com/$($a.TenantId)/oauth2/v2.0/devicecode" -Body $body -ContentType 'application/x-www-form-urlencoded'
    if ($r.Status -ne 200) { throw "Device code sign-in failed: $(Get-WCHttpErrorText $r.Content)" }
    $dc = ConvertFrom-WCJson $r.Content
    Write-Host $dc.message -ForegroundColor Yellow
    $deadline = [datetime]::UtcNow.AddSeconds([int]$dc.expires_in)
    $interval = [math]::Max(1, [int]$dc.interval)
    while ([datetime]::UtcNow -lt $deadline) {
        Start-Sleep -Seconds $interval
        $t = Invoke-WCTokenRequest -TenantId $a.TenantId -Form @{ grant_type = 'urn:ietf:params:oauth:grant-type:device_code'; client_id = $a.ClientId; device_code = [string]$dc.device_code }
        if ($t.Status -eq 200) {
            $a.RefreshToken = [string]$t.Json.refresh_token
            $Provider.Tokens['graph'] = @{ Token = [string]$t.Json.access_token; ExpiresAt = [datetime]::UtcNow.AddSeconds([int]$t.Json.expires_in) }
            return
        }
        $err = [string]$t.Json.error
        if ($err -eq 'slow_down') { $interval += 5; continue }
        if ($err -ne 'authorization_pending') { throw "Device code sign-in failed: $($t.Error)" }
    }
    throw 'Device code sign-in timed out.'
}

function Invoke-WCTenantRequest {
    <#
    .SYNOPSIS
    An authenticated request with retries on throttling (429/503) and paging (@odata.nextLink / nextLink).
    Returns the parsed response; collections are returned as an array of all items.
    #>
    param([Parameter(Mandatory)]$Provider, [Parameter(Mandatory)][string]$Api, [Parameter(Mandatory)][string]$Uri,
        [string]$Method = 'GET', [string]$Body, [hashtable]$Headers = @{}, [string]$Label)
    $tokenApi = if ($Api -like 'graph*') { 'graph' } else { $Api }
    $items = $null
    $next = $Uri
    $pages = 0
    while ($next) {
        $h = @{ Authorization = "Bearer $(Get-WCTenantToken -Provider $Provider -Api $tokenApi)"; Accept = 'application/json' }
        foreach ($k in $Headers.Keys) { $h[$k] = $Headers[$k] }
        $attempt = 0
        do {
            $attempt++
            $r = Invoke-WCTenantHttp -Method $Method -Uri $next -Headers $h -Body $(if ($Method -eq 'POST') { $Body } else { $null }) -ContentType $(if ($Method -eq 'POST') { 'application/json' } else { $null })
            $again = $r.Status -in 429, 503, 504 -and $attempt -lt 4
            if ($again) { Start-Sleep -Seconds ([math]::Min(30, [math]::Max(2, $r.RetryAfter))) }
        } while ($again)
        if ($r.Status -ge 400) {
            $what = if ($Label) { $Label } else { "$Method $(([uri]$next).AbsolutePath)" }
            $msg = "$what answered HTTP $($r.Status): $(Get-WCHttpErrorText $r.Content)"
            $status = if ($r.Status -in 401, 403) { 'Skipped' } elseif ($r.Status -eq 400 -and $r.Content -match 'licen[cs]e|Premium|P1|P2|not.*subscribed|feature is not') { 'Skipped' } else { 'Error' }
            if ($r.Status -in 401, 403) { $msg += ' (the scan account lacks a permission or role for this; see docs/M365-AZURE.md)' }
            throw (New-WCStatusException $msg -Status $status -HttpStatus $r.Status)
        }
        $j = if ($r.Content) { ConvertFrom-WCJson $r.Content } else { $null }
        if (-not (Test-WCTenantCollection $j)) {
            if ($null -eq $items) { return , $j }
            break
        }
        if ($null -eq $items) { $items = [System.Collections.Generic.List[object]]::new() }
        foreach ($v in @($j['value'])) { if ($null -ne $v) { $items.Add($v) } }
        $next = [string]$(if ($j.Contains('@odata.nextLink')) { $j['@odata.nextLink'] } elseif ($j.Contains('nextLink')) { $j['nextLink'] } else { '' })
        # "$top=n" asks for the first n items only; other collections are read to the end.
        if ($Uri -match '[?&]\$top=' -or ++$pages -ge 500) { break }
    }
    return , $items.ToArray()
}

function Resolve-WCDnsRecord {
    <# TXT strings or CNAME targets of a name in public DNS; empty when the name has none. #>
    param([Parameter(Mandatory)][string]$Name, [ValidateSet('TXT', 'CNAME')][string]$Type = 'TXT')
    if (Get-Command -Name Resolve-DnsName -ErrorAction SilentlyContinue) {
        try { $recs = @(Resolve-DnsName -Name $Name -Type $Type -DnsOnly -ErrorAction Stop) } catch { return , @() }
        if ($Type -eq 'TXT') { return , @($recs | Where-Object { $_.Type -eq 'TXT' } | ForEach-Object { (@($_.Strings) -join '') }) }
        return , @($recs | Where-Object { $_.Type -eq 'CNAME' } | ForEach-Object { [string]$_.NameHost })
    }
    $dig = Get-Command -Name dig -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($dig) {
        $out = @(& $dig.Source +short $Type $Name 2>$null)
        if ($Type -eq 'TXT') {
            return , @($out | Where-Object { $_ -match '^"' } | ForEach-Object { ([regex]::Matches($_, '"((?:[^"\\]|\\.)*)"') | ForEach-Object { $_.Groups[1].Value }) -join '' })
        }
        return , @($out | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('.') })
    }
    $ns = Get-Command -Name nslookup -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($ns) {
        $out = (@(& $ns.Source "-type=$Type" $Name 2>$null) -join "`n")
        if ($Type -eq 'TXT') { return , @([regex]::Matches($out, 'text\s*=\s*((?:\s*"[^"]*")+)') | ForEach-Object { ([regex]::Matches($_.Groups[1].Value, '"([^"]*)"') | ForEach-Object { $_.Groups[1].Value }) -join '' }) }
        return , @([regex]::Matches($out, 'canonical name\s*=\s*(\S+)') | ForEach-Object { $_.Groups[1].Value.TrimEnd('.') })
    }
    throw (New-WCStatusException 'No DNS resolver is available (Resolve-DnsName, dig or nslookup)')
}

function New-WCTenantProvider {
    <#
    .SYNOPSIS
    Creates the provider for a Microsoft 365 / Entra ID / Azure tenant.
    .EXAMPLE
    $p = New-WCTenantProvider -TenantId contoso.onmicrosoft.com -ClientId <appId> -CertificateThumbprint <thumbprint>
    Invoke-WCScan -Provider $p
    #>
    [CmdletBinding(DefaultParameterSetName = 'Token')]
    param(
        [Parameter(Mandatory)][string]$TenantId,
        [string]$ClientId,
        [Parameter(ParameterSetName = 'Thumbprint', Mandatory)][string]$CertificateThumbprint,
        [Parameter(ParameterSetName = 'Pfx', Mandatory)][string]$CertificatePath,
        [Parameter(ParameterSetName = 'Pfx')][securestring]$CertificatePassword,
        [Parameter(ParameterSetName = 'Certificate', Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate,
        [Parameter(ParameterSetName = 'Secret', Mandatory)][string]$ClientSecret,
        [Parameter(ParameterSetName = 'DeviceCode', Mandatory)][switch]$DeviceCode,
        [string[]]$SubscriptionId
    )
    $auth = @{ TenantId = $TenantId; ClientId = $ClientId; Mode = 'Token' }
    switch ($PSCmdlet.ParameterSetName) {
        'Thumbprint' {
            $tp = $CertificateThumbprint -replace '[^0-9A-Fa-f]', ''
            $cert = $null
            foreach ($store in 'Cert:\CurrentUser\My', 'Cert:\LocalMachine\My') {
                if (Test-Path -LiteralPath $store) { $cert = Get-ChildItem -LiteralPath $store | Where-Object { $_.Thumbprint -eq $tp } | Select-Object -First 1 }
                if ($cert) { break }
            }
            if (-not $cert) { throw "Certificate $tp was not found in Cert:\CurrentUser\My or Cert:\LocalMachine\My (use --certificate <file.pfx> on macOS and Linux)." }
            $auth.Mode = 'Certificate'; $auth.Certificate = $cert
        }
        'Pfx' {
            $full = (Resolve-Path -LiteralPath $CertificatePath).Path
            $cert = if ($CertificatePassword) { New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($full, $CertificatePassword) } else { New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($full) }
            if (-not $cert.HasPrivateKey) { throw "$CertificatePath has no private key." }
            $auth.Mode = 'Certificate'; $auth.Certificate = $cert
        }
        'Certificate' { $auth.Mode = 'Certificate'; $auth.Certificate = $Certificate }
        'Secret' { $auth.Mode = 'Secret'; $auth.ClientSecret = $ClientSecret }
        'DeviceCode' { $auth.Mode = 'DeviceCode'; if (-not $ClientId) { $auth.ClientId = $script:WCDefaultPublicClientId } }
    }
    if ($auth.Mode -in 'Certificate', 'Secret' -and -not $ClientId) { throw 'The application (client) id of the app registration is needed (--client-id).' }

    $p = [pscustomobject]@{
        Name = 'Tenant'; Cache = @{}; Auth = $auth; Tokens = @{}; TokenErrors = @{}; SubscriptionIds = @($SubscriptionId | Where-Object { $_ })
    }
    Add-WCProviderMethods $p @{
        IsElevated       = { $true }
        GetOSInfo        = {
            Get-WCProviderCached $this 'os' {
                $os = [ordered]@{
                    Family = 'Tenant'; ComputerName = $this.Auth.TenantId; Caption = 'Microsoft 365 / Azure tenant'; Version = ''; Build = $this.Auth.TenantId; UBR = 0
                    MachineId = $(if ($this.Auth.TenantId -match '^[0-9a-fA-F-]{36}$') { ([string]$this.Auth.TenantId).ToLowerInvariant() } else { '' })
                    DisplayVersion = ''; EditionId = ''; ProductType = 0; IsServer = $false; IsDomainController = $false; PartOfDomain = $false; Domain = ''; Architecture = ''
                }
                try {
                    $org = @($this.GetTenantData('graph', '/organization?$select=id,displayName,verifiedDomains'))[0]
                    $domains = @($org.verifiedDomains)
                    $default = @($domains | Where-Object { $_.isDefault })[0]
                    $initial = @($domains | Where-Object { $_.isInitial })[0]
                    $os.ComputerName = if ($default) { [string]$default.name } else { [string]$org.id }
                    $os.Caption = "Microsoft 365 tenant $($org.displayName)"
                    $os.Build = [string]$org.id
                    $os.MachineId = ([string]$org.id).ToLowerInvariant()
                    $os.Domain = if ($initial) { [string]$initial.name } else { '' }
                    $os.EditionId = [string]$org.displayName
                }
                catch { Write-Verbose "Tenant details could not be read: $($_.Exception.Message)" }
                $os
            }
        }
        GetTenantData    = {
            param([string]$Api, [string]$Path)
            $key = "$Api|$Path"
            if ($this.Cache.ContainsKey("$key|error")) { throw $this.Cache["$key|error"] }
            if ($this.Cache.ContainsKey($key)) { return , $this.Cache[$key] }
            if (-not $script:WCTenantApis.ContainsKey($Api)) { throw "Unknown tenant API '$Api' (graph, graphBeta or arm)." }
            $uri = $script:WCTenantApis[$Api] + $(if ($Path.StartsWith('/')) { $Path } else { "/$Path" })
            try { $r = Invoke-WCTenantRequest -Provider $this -Api $Api -Uri $uri }
            catch { $this.Cache["$key|error"] = $_.Exception; throw }
            $this.Cache[$key] = $r
            return , $r
        }
        InvokeExoCommand = {
            param([string]$Cmdlet, $Parameters)
            if ($Cmdlet -notmatch '^Get-[A-Za-z]+$') { throw "Only read-only Get-* cmdlets can be run, not '$Cmdlet'." }
            $params = [ordered]@{}
            if ($Parameters) { foreach ($k in $Parameters.Keys) { $params[$k] = $Parameters[$k] } }
            $key = "exo|$Cmdlet|$(($params | ConvertTo-Json -Compress))"
            if ($this.Cache.ContainsKey($key)) { return , $this.Cache[$key] }
            $token = Get-WCTenantToken -Provider $this -Api exo
            $claims = Get-WCJwtClaim $token
            $tid = if ($claims.tid) { [string]$claims.tid } else { $this.Auth.TenantId }
            $upn = [string]$(if ($claims.upn) { $claims.upn } elseif ($claims.preferred_username) { $claims.preferred_username } else { '' })
            # The routing header the ExchangeOnlineManagement module sends: the signed-in user, or the organisation's system mailbox for an app.
            $anchor = if ($upn) { "UPN:$upn" } else { "APP:SystemMailbox{bb558c35-97f1-4cb9-8ff7-d53741dc928c}@$tid" }
            $body = @{ CmdletInput = @{ CmdletName = $Cmdlet; Parameters = $params } } | ConvertTo-Json -Depth 5 -Compress
            $r = Invoke-WCTenantRequest -Provider $this -Api exo -Method POST -Uri "https://outlook.office365.com/adminapi/beta/$tid/InvokeCommand" -Body $body -Label $Cmdlet `
                -Headers @{ 'X-AnchorMailbox' = $anchor; 'X-CmdletName' = $Cmdlet; 'X-ClientApplication' = 'WinCompliance' }
            $items = if ($r -is [System.Collections.IDictionary]) { @($r) } else { @($r) }
            $this.Cache[$key] = $items
            return , $items
        }
        ResolveDns       = {
            param([string]$Name, [string]$Type)
            $key = "dns|$Type|$Name"
            if (-not $this.Cache.ContainsKey($key)) { $this.Cache[$key] = Resolve-WCDnsRecord -Name $Name -Type $Type }
            return , $this.Cache[$key]
        }
    }
    return $p
}
