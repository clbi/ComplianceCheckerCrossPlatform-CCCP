# Microsoft 365 / Entra ID / Azure tenant scanning: the "Tenant" family, its checks and modules, the graph/exo test
# types, the mock tenant descriptions and the live tenant provider (with the HTTP layer mocked).
BeforeDiscovery {
    Import-Module (Join-Path (Split-Path -Parent $PSScriptRoot) 'WinCompliance.psd1') -Force
    $script:tenantCheckIds = @(Get-WCCheck | Where-Object { $_.os -contains 'Tenant' } | ForEach-Object id)
}

BeforeAll {
    Import-Module (Join-Path (Split-Path -Parent $PSScriptRoot) 'WinCompliance.psd1') -Force
    $script:fixtures = Join-Path $PSScriptRoot 'fixtures'
    $script:now = [datetime]'2026-12-01T12:00:00'
    $script:hardened = Invoke-WCScan -Provider (New-WCMockProvider -Path (Join-Path $fixtures 'tenant-hardened.json')) -Now $now -NoManual
    $script:weak = Invoke-WCScan -Provider (New-WCMockProvider -Path (Join-Path $fixtures 'tenant-weak.json')) -Now $now -NoManual
    function New-Tenant([hashtable]$Tenant) {
        New-WCMockProvider -Data @{ os = @{ Family = 'Tenant'; ComputerName = 'contoso.com'; Caption = 'Microsoft 365 tenant'; Build = 'tid' }; tenant = $Tenant }
    }
}

Describe 'Tenant checks and modules' {
    It 'loads tenant checks for the Tenant family and platform' {
        $tenantCheckIds.Count | Should -BeGreaterThan 50
        foreach ($c in Get-WCCheck | Where-Object { $_.os -contains 'Tenant' }) {
            @($c.os) | Should -Be @('Tenant') -Because $c.id
            @($c.platforms) | Should -Be @('Tenant') -Because $c.id
        }
        $apps = @(Get-WCApp | Where-Object { $_.os -contains 'Tenant' }).name
        foreach ($a in 'exchange-online', 'sharepoint-online', 'intune', 'azure') { $apps | Should -Contain $a }
    }
    It '<_> passes on the hardened tenant and fails on the weak tenant' -ForEach $tenantCheckIds {
        $h = $hardened.Results | Where-Object Id -EQ $_
        $w = $weak.Results | Where-Object Id -EQ $_
        $h.Status | Should -Be 'Pass' -Because $h.Message
        $w.Status | Should -Be 'Fail' -Because $w.Message
    }
    It 'reports the tenant like a host' {
        $weak.Host.Family | Should -Be 'Tenant'
        $weak.Host.Platform | Should -Be 'Tenant'
        $weak.Host.ComputerName | Should -Be 'contoso.com'
        @($weak.Apps | Where-Object Detected).Count | Should -Be 4
        @($weak.Controls | Where-Object Status -EQ 'NonCompliant').Count | Should -BeGreaterThan 10
    }
    It 'names the offending objects' {
        ($weak.Results | Where-Object Id -EQ 'WC-AZ-004').Message | Should -Match 'nsg-web \(rdp: 3389'
        ($weak.Results | Where-Object Id -EQ 'WC-ENTRA-019').Message | Should -Match 'user1@contoso.com'
        ($weak.Results | Where-Object Id -EQ 'WC-EXO-013').Message | Should -Match 'contoso.se \(no DMARC record\)'
        ($weak.Results | Where-Object Id -EQ 'WC-ENTRA-022').Message | Should -Match 'old_vendor'
    }
    It 'never runs tenant checks in a computer scan, nor computer checks in a tenant scan' {
        $pc = Invoke-WCScan -Provider (New-WCMockProvider -Path (Join-Path $fixtures 'weak.json')) -Now $now -NoManual
        @($pc.Results | Where-Object { $_.Id -in $tenantCheckIds }).Count | Should -Be 0
        @($weak.Results | Where-Object { $_.Id -notin $tenantCheckIds }).Count | Should -Be 0
    }
    It 'skips checks the scan account has no permission for' {
        $p = New-Tenant @{ graph = @{ '/policies/authorizationPolicy' = @{ _status = 403; message = 'Insufficient privileges' }; '/subscribedSkus' = @{ value = @() } }; arm = $null }
        $r = Invoke-WCScan -Provider $p -CheckId 'WC-ENTRA-001', 'WC-AZ-001', 'WC-EXO-001' -Now $now
        ($r.Results | Where-Object Id -EQ 'WC-ENTRA-001').Status | Should -Be 'Skipped'
        ($r.Results | Where-Object Id -EQ 'WC-ENTRA-001').Message | Should -Match '403'
        # No token for Azure Resource Manager: unknown whether Azure is used, so skipped rather than N/A.
        ($r.Results | Where-Object Id -EQ 'WC-AZ-001').Status | Should -Be 'Skipped'
        # No Exchange Online licence: not applicable.
        ($r.Results | Where-Object Id -EQ 'WC-EXO-001').Status | Should -Be 'NotApplicable'
        ($r.Results | Where-Object Id -EQ 'WC-EXO-001').Message | Should -Match 'not in use in this tenant'
    }
    It 'accepts security defaults instead of Conditional Access for MFA' {
        $p = New-Tenant @{ graph = @{ '/identity/conditionalAccess/policies' = @{ value = @() }; '/policies/identitySecurityDefaultsEnforcementPolicy' = @{ isEnabled = $true } } }
        $r = Invoke-WCScan -Provider $p -CheckId 'WC-ENTRA-011', 'WC-ENTRA-013' -Now $now
        @($r.Results | Where-Object Status -NE 'Pass').Count | Should -Be 0
    }
    It 'does not accept an MFA policy that a compliant device can satisfy instead' {
        $pol = @{ displayName = 'x'; state = 'enabled'; conditions = @{ users = @{ includeUsers = @('All') }; applications = @{ includeApplications = @('All') } }
            grantControls = @{ operator = 'OR'; builtInControls = @('mfa', 'compliantDevice') } }
        $p = New-Tenant @{ graph = @{ '/identity/conditionalAccess/policies' = @{ value = @($pol) }; '/policies/identitySecurityDefaultsEnforcementPolicy' = @{ isEnabled = $false } } }
        (Invoke-WCScan -Provider $p -CheckId 'WC-ENTRA-011' -Now $now).Results[0].Status | Should -Be 'Fail'
    }
    It 'treats a Global Administrator role that was never activated as empty' {
        $p = New-Tenant @{ graph = @{} }
        $r = Invoke-WCScan -Provider $p -CheckId 'WC-ENTRA-018' -Now $now
        $r.Results[0].Status | Should -Be 'Fail'
        $r.Results[0].Actual | Should -Be '0'
    }
}

Describe 'graph and exo test types' {
    BeforeAll {
        $script:p = New-Tenant @{
            graph = @{
                '/x'    = @{ value = @(@{ name = 'a'; state = 'on'; n = 1; tags = @('t1', 't2') }, @{ name = 'b'; state = 'off'; n = 2; tags = @('t3') }) }
                '/obj'  = @{ nested = @{ list = @(@{ v = 1 }, @{ v = 2 }) } }
                '/skus' = @{ value = @(@{ servicePlans = @(@{ servicePlanName = 'EXCHANGE_S_STANDARD' }) }) }
            }
            exo   = @{ 'Get-Thing' = @(@{ Identity = 'A'; Enabled = $true }, @{ Identity = 'B'; Enabled = $false }) }
        }
        $script:ctx = [pscustomobject]@{ Parameters = [ordered]@{ Max = 1 }; OS = @{ Family = 'Tenant' } }
    }
    It 'evaluates every item by default and names the failing ones' {
        $r = Invoke-WCTest -Test @{ type = 'graph'; path = '/x'; property = 'state'; expected = 'on' } -Provider $p -Context $ctx
        $r.Status | Should -Be 'Fail'
        $r.Message | Should -Match 'b \(off\)'
    }
    It 'supports where, any, first and count' {
        (Invoke-WCTest -Test @{ type = 'graph'; path = '/x'; where = @{ name = 'a' }; property = 'state'; expected = 'on' } -Provider $p -Context $ctx).Status | Should -Be 'Pass'
        (Invoke-WCTest -Test @{ type = 'graph'; path = '/x'; select = 'any'; property = 'state'; expected = 'off' } -Provider $p -Context $ctx).Status | Should -Be 'Pass'
        (Invoke-WCTest -Test @{ type = 'graph'; path = '/x'; select = 'first'; property = 'n'; expected = 1 } -Provider $p -Context $ctx).Status | Should -Be 'Pass'
        (Invoke-WCTest -Test @{ type = 'graph'; path = '/x'; select = 'count'; operator = 'le'; expected = '$param:Max' } -Provider $p -Context $ctx).Status | Should -Be 'Fail'
        (Invoke-WCTest -Test @{ type = 'graph'; path = '/x'; where = @{ state = @('on', 'off') }; select = 'count'; expected = 2 } -Provider $p -Context $ctx).Status | Should -Be 'Pass'
    }
    It 'reads nested properties and flattens lists' {
        (Invoke-WCTest -Test @{ type = 'graph'; path = '/obj'; property = 'nested/list/v'; operator = 'contains'; expected = 2 } -Provider $p -Context $ctx).Status | Should -Be 'Pass'
        (Invoke-WCTest -Test @{ type = 'graph'; path = '/obj'; property = 'nested/list/Count'; expected = 2 } -Provider $p -Context $ctx).Status | Should -Be 'Pass'
        (Invoke-WCTest -Test @{ type = 'graph'; path = '/skus'; select = 'any'; property = 'servicePlans/servicePlanName'; operator = 'match'; expected = 'EXCHANGE_S_' } -Provider $p -Context $ctx).Status | Should -Be 'Pass'
        (Invoke-WCTest -Test @{ type = 'graph'; path = '/x'; property = 'missing'; expected = 1; onMissing = 'pass' } -Provider $p -Context $ctx).Status | Should -Be 'Pass'
    }
    It 'evaluates Exchange Online cmdlet output' {
        $r = Invoke-WCTest -Test @{ type = 'exo'; cmdlet = 'Get-Thing'; property = 'Enabled'; expected = $true } -Provider $p -Context $ctx
        $r.Status | Should -Be 'Fail'
        $r.Message | Should -Match 'B \(False\)'
        (Invoke-WCTest -Test @{ type = 'exo'; cmdlet = 'Get-Thing'; where = @{ Identity = 'A' }; property = 'Enabled'; expected = $true } -Provider $p -Context $ctx).Status | Should -Be 'Pass'
    }
    It 'refuses cmdlets that are not Get-*' {
        { $p.InvokeExoCommand('Set-OrganizationConfig', @{}) } | Should -Throw '*read-only*'
    }
}

Describe 'Tenant helpers' {
    It 'reads timestamps the same from strings and DateTime values' {
        InModuleScope WinCompliance {
            $a = ConvertTo-WCUtcDate '2026-11-30T10:00:00Z'
            $a.Kind | Should -Be 'Utc'
            $a.Hour | Should -Be 10
            (ConvertTo-WCUtcDate ([datetime]::SpecifyKind([datetime]'2026-11-30T10:00:00', 'Utc'))) | Should -Be $a
            ConvertTo-WCUtcDate 'not a date' | Should -BeNullOrEmpty
        }
    }
    It 'detects network security group rules open to the Internet' {
        InModuleScope WinCompliance {
            $r = { param($src, $port, $access = 'Allow') @{ name = 'r'; properties = @{ access = $access; direction = 'Inbound'; protocol = 'Tcp'; sourceAddressPrefix = $src; destinationPortRange = $port } } }
            Test-WCNsgRuleOpen -Rule (& $r 'Internet' '3389') -Port 3389 | Should -BeTrue
            Test-WCNsgRuleOpen -Rule (& $r '*' '3000-4000') -Port 3389 | Should -BeTrue
            Test-WCNsgRuleOpen -Rule (& $r '10.0.0.0/8' '3389') -Port 3389 | Should -BeFalse
            Test-WCNsgRuleOpen -Rule (& $r 'Internet' '3389' 'Deny') -Port 3389 | Should -BeFalse
            Test-WCNsgRuleOpen -Rule (& $r 'Internet' '443') -Port 3389 | Should -BeFalse
        }
    }
}

Describe 'Live tenant provider (HTTP mocked)' {
    BeforeEach {
        $script:calls = [System.Collections.Generic.List[object]]::new()
        Mock -ModuleName WinCompliance Invoke-WCTenantHttp {
            $script:calls.Add([pscustomobject]@{ Method = $Method; Uri = $Uri; Headers = $Headers; Body = $Body })
            if ($Uri -like 'https://login.microsoftonline.com/*/token') {
                if ($Body -match 'outlook.office365.com') { return @{ Status = 400; Content = '{"error":"invalid_scope","error_description":"AADSTS70011: The provided value for scope is not valid."}' } }
                return @{ Status = 200; Content = '{"access_token":"header.eyJ0aWQiOiJ0aWQtMSJ9.sig","expires_in":3600}' }
            }
            if ($Uri -like '*/policies/authorizationPolicy') { return @{ Status = 403; Content = '{"error":{"code":"Authorization_RequestDenied","message":"Insufficient privileges to complete the operation."}}' } }
            if ($Uri -like '*/users?page=2') { return @{ Status = 200; Content = '{"value":[{"id":"3"}]}' } }
            if ($Uri -like '*/users') { return @{ Status = 200; Content = '{"@odata.context":"x","value":[{"id":"1"},{"id":"2"}],"@odata.nextLink":"https://graph.microsoft.com/v1.0/users?page=2"}' } }
            if ($Uri -like '*/organization*') { return @{ Status = 200; Content = '{"value":[{"id":"tid-1","displayName":"Contoso","verifiedDomains":[{"name":"contoso.com","isDefault":true},{"name":"contoso.onmicrosoft.com","isInitial":true}]}]}' } }
            return @{ Status = 404; Content = '{"error":{"message":"not found"}}' }
        }
    }
    It 'signs in with a client secret, follows paging and caches responses' {
        $p = New-WCTenantProvider -TenantId 'contoso.onmicrosoft.com' -ClientId 'app' -ClientSecret 's3cret'
        $users = @($p.GetTenantData('graph', '/users'))
        $users.Count | Should -Be 3
        $null = $p.GetTenantData('graph', '/users')
        @($calls | Where-Object Uri -Like '*/users*').Count | Should -Be 2
        $tokenCall = @($calls | Where-Object Uri -Like '*/token')[0]
        $tokenCall.Body | Should -Match 'grant_type=client_credentials'
        $tokenCall.Body | Should -Match 'scope=https%3A%2F%2Fgraph.microsoft.com%2F.default'
        @($calls | Where-Object Uri -Like '*/users*')[0].Headers.Authorization | Should -Match '^Bearer '
        @($calls | Where-Object { $_.Method -ne 'GET' -and $_.Uri -notlike '*/token' }).Count | Should -Be 0
    }
    It 'describes the tenant from Microsoft Graph' {
        $os = (New-WCTenantProvider -TenantId 'contoso.onmicrosoft.com' -ClientId 'app' -ClientSecret 's').GetOSInfo()
        $os.Family | Should -Be 'Tenant'
        $os.ComputerName | Should -Be 'contoso.com'
        $os.Build | Should -Be 'tid-1'
        $os.Domain | Should -Be 'contoso.onmicrosoft.com'
    }
    It 'turns 403 into a skipped check and a missing token into skipped Exchange checks' {
        $p = New-WCTenantProvider -TenantId 'contoso.onmicrosoft.com' -ClientId 'app' -ClientSecret 's'
        $r = Invoke-WCScan -Provider $p -CheckId 'WC-ENTRA-001' -Now $now
        $r.Results[0].Status | Should -Be 'Skipped'
        $r.Results[0].Message | Should -Match 'Insufficient privileges'
        { $p.InvokeExoCommand('Get-OrganizationConfig', @{}) } | Should -Throw '*No access token for Exchange Online*'
    }
    It 'uses tokens from environment variables' {
        $env:WINCOMPLIANCE_GRAPH_TOKEN = 'env-token'
        try {
            $p = New-WCTenantProvider -TenantId 'contoso.onmicrosoft.com'
            $null = $p.GetTenantData('graph', '/users')
            @($calls | Where-Object Uri -Like '*/token').Count | Should -Be 0
            @($calls)[0].Headers.Authorization | Should -Be 'Bearer env-token'
            { $p.GetTenantData('arm', '/subscriptions?api-version=2022-12-01') } | Should -Throw '*No access token for Azure Resource Manager*'
        }
        finally { Remove-Item Env:\WINCOMPLIANCE_GRAPH_TOKEN }
    }
    It 'signs a client assertion with the certificate' {
        $rsa = New-Object System.Security.Cryptography.RSACryptoServiceProvider -ArgumentList 2048
        $req = New-Object System.Security.Cryptography.X509Certificates.CertificateRequest('CN=wincompliance-test', $rsa, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $cert = $req.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddDays(1))
        $jwt = InModuleScope WinCompliance -Parameters @{ Cert = $cert } { New-WCClientAssertion -ClientId 'app' -Audience 'https://login.microsoftonline.com/t/oauth2/v2.0/token' -Certificate $Cert }
        $parts = $jwt.Split('.')
        $parts.Count | Should -Be 3
        $dec = { param($s) $s = $s.Replace('-', '+').Replace('_', '/'); switch ($s.Length % 4) { 2 { $s += '==' } 3 { $s += '=' } }; [Convert]::FromBase64String($s) }
        $claims = [Text.Encoding]::UTF8.GetString((& $dec $parts[1])) | ConvertFrom-Json
        $claims.iss | Should -Be 'app'
        $claims.aud | Should -Match 'oauth2/v2.0/token$'
        $pub = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($cert)
        $pub.VerifyData([Text.Encoding]::UTF8.GetBytes("$($parts[0]).$($parts[1])"), (& $dec $parts[2]), [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1) | Should -BeTrue
    }
}

Describe 'tenant command' {
    BeforeAll {
        $script:cli = Join-Path (Split-Path -Parent $PSScriptRoot) 'wincompliance.ps1'
        function Invoke-Cli { param([string[]]$CliArgs) $out = & (Get-Process -Id $PID).Path -NoProfile -File $cli @CliArgs 2>&1; [pscustomobject]@{ Code = $LASTEXITCODE; Out = ($out -join "`n") } }
    }
    It 'scans a tenant description and writes a report that merges into a fleet report' {
        $out = Join-Path $TestDrive 'r'
        $r = Invoke-Cli @('tenant', '--data', "$fixtures/tenant-weak.json", '--format', 'json,html', '--output', $out, '--name', 'tenant', '--no-color', '-q')
        $r.Code | Should -Be 1 -Because $r.Out
        $j = Get-Content -Raw (Join-Path $out 'tenant.json') | ConvertFrom-Json
        $j.Host.Family | Should -Be 'Tenant'
        $null = Invoke-Cli @('scan', '--data', "$fixtures/weak.json", '--format', 'json', '--output', $out, '--name', 'pc', '-q')
        $fleet = Invoke-WCFleetMerge -Path $out -OutputDirectory (Join-Path $TestDrive 'f') -Quiet
        @($fleet.Hosts).Count | Should -Be 2
        @($fleet.Hosts | Where-Object Family -EQ 'Tenant').Name | Should -Be 'contoso.com'
        @($fleet.Checks | Where-Object Id -EQ 'WC-ENTRA-011').Fail | Should -Be 1
    }
    It 'asks for the tenant and a sign-in method' {
        $r = Invoke-Cli @('tenant')
        $r.Code | Should -Be 2
        $r.Out | Should -Match '--tenant'
        $r = Invoke-Cli @('tenant', '--tenant', 'contoso.onmicrosoft.com')
        $r.Code | Should -Be 2
        $r.Out | Should -Match 'device-code'
    }
    It 'refuses remediation of a tenant' {
        (Invoke-Cli @('tenant', '--data', "$fixtures/tenant-weak.json", '--remediate')).Out | Should -Match 'read-only'
    }
}
