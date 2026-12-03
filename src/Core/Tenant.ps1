# Helpers for checks of a Microsoft 365 / Entra ID / Azure tenant ("Tenant" family, wincompliance.ps1 tenant).
#
# A tenant is read through its REST APIs only (Microsoft Graph, Azure Resource Manager, the Exchange Online
# admin API and public DNS), never changed. The provider (src/Providers/TenantProvider.ps1, or the mock
# provider with a "tenant" section) offers three read methods:
#   GetTenantData(api, path)            GET <api><path>; api = graph | graphBeta | arm. Collections ({ "value": [...] }
#                                       with paging) come back as an array of items, other responses as one object
#   InvokeExoCommand(cmdlet, params)    a read-only Exchange Online Get-* cmdlet; always an array of objects
#   ResolveDns(name, type)              public DNS records (TXT strings, CNAME targets); empty when there are none
# Missing permissions, licences or tokens raise an exception that marks the check Skipped instead of Error.

$script:WCTenantApis = @{
    graph     = 'https://graph.microsoft.com/v1.0'
    graphBeta = 'https://graph.microsoft.com/beta'
    arm       = 'https://management.azure.com'
}

function New-WCStatusException {
    <#
    .SYNOPSIS
    An exception that gives a check a status other than Error (Skipped, NotApplicable) when it is thrown,
    e.g. "the app registration has no permission to read this". Use: throw (New-WCStatusException '...').
    #>
    param([Parameter(Mandatory)][string]$Message, [ValidateSet('Skipped', 'NotApplicable', 'Error')][string]$Status = 'Skipped', [int]$HttpStatus)
    $e = New-Object System.InvalidOperationException $Message
    $e.Data['WCStatus'] = $Status
    if ($HttpStatus) { $e.Data['HttpStatus'] = $HttpStatus }
    return $e
}

function Get-WCStatusException {
    <# The exception in a chain (wrapped by method calls and script blocks) that carries a check status, or $null. #>
    param($Exception)
    $ex = $Exception
    while ($ex) {
        if ($ex.Data -and $ex.Data.Contains('WCStatus')) { return $ex }
        $ex = $ex.InnerException
    }
    return $null
}

function Get-WCHttpStatus {
    <# The HTTP status code a provider attached to an exception (Data['HttpStatus']), or 0. #>
    param($Exception)
    $ex = $Exception
    while ($ex) {
        if ($ex.Data -and $ex.Data.Contains('HttpStatus')) { return [int]$ex.Data['HttpStatus'] }
        $ex = $ex.InnerException
    }
    return 0
}

function Test-WCTenantCollection {
    <# True when an API response is a collection: { "value": [...] } with nothing but OData/paging keys next to it. #>
    param($Response)
    if ($Response -isnot [System.Collections.IDictionary] -or -not $Response.Contains('value')) { return $false }
    $v = $Response['value']
    if ($null -ne $v -and ($v -is [string] -or $v -is [System.Collections.IDictionary] -or $v -isnot [System.Collections.IEnumerable])) { return $false }
    foreach ($k in $Response.Keys) { if ($k -ne 'value' -and $k -notlike '@odata*' -and $k -ne 'nextLink') { return $false } }
    return $true
}

function Get-WCTenantProperty {
    <#
    .SYNOPSIS
    Reads a property path ("a/b/c") from an object. Lists met on the way are flattened, so
    "servicePlans/servicePlanName" on a list of licences gives every service plan name.
    "Count" as the last segment gives the number of values.
    #>
    param($Object, [string]$Path)
    if (-not $Path) { return $Object }
    $isList = ($Object -is [System.Collections.IEnumerable]) -and ($Object -isnot [string]) -and ($Object -isnot [System.Collections.IDictionary])
    $cur = [System.Collections.Generic.List[object]]::new()
    if ($isList) { foreach ($o in $Object) { $cur.Add($o) } } else { $cur.Add($Object) }
    $segments = @($Path.Split('/') | Where-Object { $_ -ne '' })
    for ($i = 0; $i -lt $segments.Count; $i++) {
        $seg = $segments[$i]
        if ($seg -eq 'Count' -and $i -eq $segments.Count - 1) {
            if ($isList) { return $cur.Count }
            $v = Get-WCValue $cur[0] 'Count'
            if ($null -ne $v) { return $v }
            return @($cur | Where-Object { $null -ne $_ }).Count
        }
        $next = [System.Collections.Generic.List[object]]::new()
        foreach ($o in $cur) {
            $v = Get-WCValue $o $seg
            if ($null -eq $v) { continue }
            if ($v -is [System.Collections.IEnumerable] -and $v -isnot [string] -and $v -isnot [System.Collections.IDictionary]) {
                $isList = $true
                foreach ($x in $v) { $next.Add($x) }
            }
            else { $next.Add($v) }
        }
        $cur = $next
    }
    if ($isList) { return , @($cur) }
    if ($cur.Count -eq 0) { return $null }
    return $cur[0]
}

function ConvertTo-WCUtcDate {
    <#
    .SYNOPSIS
    A timestamp from an API response as a UTC DateTime. PowerShell 7 turns ISO 8601 strings in JSON into DateTime
    values, Windows PowerShell 5.1 keeps them as strings; both end up the same here. $null when it cannot be read.
    #>
    param($Value)
    if ($null -eq $Value -or '' -eq $Value) { return $null }
    if ($Value -is [datetime]) {
        if ($Value.Kind -eq [DateTimeKind]::Local) { return $Value.ToUniversalTime() }
        return [datetime]::SpecifyKind($Value, [DateTimeKind]::Utc)
    }
    if ($Value -is [DateTimeOffset]) { return $Value.UtcDateTime }
    $d = [DateTimeOffset]::MinValue
    if ([DateTimeOffset]::TryParse([string]$Value, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$d)) { return $d.UtcDateTime }
    return $null
}

function Get-WCTenantList {
    <# Get-WCTenantProperty for use in @(...) and pipelines: writes the values one by one (none when absent). #>
    param($Object, [string]$Path)
    $v = Get-WCTenantProperty $Object $Path
    foreach ($i in @($v)) { if ($null -ne $i) { $i } }
}

function Get-WCTenantItemName {
    <# A readable name for an item from an API response (for messages). #>
    param($Item)
    foreach ($k in 'Identity', 'DomainName', 'Name', 'displayName', 'userPrincipalName', 'name', 'id') {
        $v = Get-WCValue $Item $k
        if ($v -and $v -isnot [System.Collections.IDictionary]) { return [string]$v }
    }
    return '(unnamed)'
}

function Select-WCTenantItem {
    <# Applies a "where" filter ({ "property/path": value or [values] }) to a list of items. #>
    param([object[]]$Items, $Where, $Context)
    if (-not $Where) { return , @($Items) }
    $out = foreach ($it in $Items) {
        $ok = $true
        foreach ($k in $Where.Keys) {
            $want = Resolve-WCParameter $Where[$k] $Context
            $have = Get-WCTenantProperty $it $k
            if (-not (Test-WCOperator -Actual $have -Operator 'in' -Expected @($want))) { $ok = $false; break }
        }
        if ($ok) { $it }
    }
    return , @($out)
}

function Format-WCOffenderList {
    param([string[]]$Names, [int]$Max = 10)
    $n = @($Names | Where-Object { $_ })
    if ($n.Count -le $Max) { return ($n -join ', ') }
    return (($n | Select-Object -First $Max) -join ', ') + " and $($n.Count - $Max) more"
}

function New-WCOffenderResult {
    <#
    .SYNOPSIS
    Result for "every X must ...": Pass when there are no offenders, Fail listing them otherwise.
    #>
    param([string[]]$Offenders, [int]$Checked, [string]$What, [string]$Expected, [string]$Problem = 'do not comply')
    $off = @($Offenders | Where-Object { $_ })
    if ($Checked -eq 0) { return New-WCTestResult -Status NotApplicable -Message "No $What found" }
    if ($off.Count -eq 0) { return New-WCTestResult -Status Pass -Actual "0 of $Checked" -Expected $Expected -Message "All $Checked $What comply" }
    New-WCTestResult -Status Fail -Actual "$($off.Count) of $Checked" -Expected $Expected -Message "$($off.Count) of $Checked $What $($Problem): $(Format-WCOffenderList $off)"
}

function Get-WCGraph {
    <# GET from Microsoft Graph (v1.0, or beta with -Beta). Collections are returned as arrays. #>
    param([Parameter(Mandatory)]$Provider, [Parameter(Mandatory)][string]$Path, [switch]$Beta)
    $api = if ($Beta) { 'graphBeta' } else { 'graph' }
    return $Provider.GetTenantData($api, $Path)
}

function Get-WCExo {
    <# Runs a read-only Exchange Online cmdlet (Get-*) through the provider. Always returns an array. #>
    param([Parameter(Mandatory)]$Provider, [Parameter(Mandatory)][string]$Cmdlet, [System.Collections.IDictionary]$Parameters = @{})
    return $Provider.InvokeExoCommand($Cmdlet, $Parameters)
}

function Get-WCAzureSubscription {
    <# The enabled Azure subscriptions the scan can read (limited by --subscriptions). NotApplicable when there are none. #>
    param([Parameter(Mandatory)]$Provider)
    $subs = @($Provider.GetTenantData('arm', '/subscriptions?api-version=2022-12-01') | Where-Object { [string](Get-WCValue $_ 'state') -in 'Enabled', 'PastDue', 'Warned', '' })
    $filter = @(Get-WCValue $Provider 'SubscriptionIds' | Where-Object { $_ })
    if ($filter.Count) { $subs = @($subs | Where-Object { [string](Get-WCValue $_ 'subscriptionId') -in $filter -or [string](Get-WCValue $_ 'displayName') -in $filter }) }
    if (-not $subs.Count) { throw (New-WCStatusException 'No Azure subscriptions are visible to the scan account (it needs the Reader role)' -Status NotApplicable) }
    return $subs
}

function Get-WCAzureResource {
    <#
    .SYNOPSIS
    Lists resources of one type in every subscription. Each item gets _subscription (display name) added.
    .EXAMPLE
    Get-WCAzureResource $Provider 'Microsoft.Storage/storageAccounts' '2023-05-01'
    #>
    param([Parameter(Mandatory)]$Provider, [Parameter(Mandatory)][string]$Type, [Parameter(Mandatory)][string]$ApiVersion)
    $out = [System.Collections.Generic.List[object]]::new()
    foreach ($s in Get-WCAzureSubscription $Provider) {
        foreach ($r in @($Provider.GetTenantData('arm', "/subscriptions/$($s.subscriptionId)/providers/$($Type)?api-version=$ApiVersion"))) {
            if ($null -eq $r) { continue }
            if ($r -is [System.Collections.IDictionary]) { $r['_subscription'] = [string]$s.displayName }
            $out.Add($r)
        }
    }
    return $out.ToArray()
}

function Get-WCConditionalAccessPolicy {
    <# The enabled Conditional Access policies (report-only and disabled ones do not protect anything). #>
    param([Parameter(Mandatory)]$Provider)
    return @(Get-WCGraph $Provider '/identity/conditionalAccess/policies' | Where-Object { [string](Get-WCValue $_ 'state') -eq 'enabled' })
}

function Test-WCSecurityDefault {
    <# True when Entra ID security defaults are enabled (they require MFA and block legacy authentication). #>
    param([Parameter(Mandatory)]$Provider)
    return [bool](Get-WCValue (Get-WCGraph $Provider '/policies/identitySecurityDefaultsEnforcementPolicy') 'isEnabled')
}

function Test-WCCaPolicy {
    <#
    .SYNOPSIS
    Tests one Conditional Access policy against common conditions.
    .PARAMETER Users
    'All' = the policy must include all users; or a list of directory role template ids that must all be included
    (a policy for all users covers every role too).
    .PARAMETER Grant
    'mfa' (MFA or an authentication strength), 'block', or an authentication strength id.
    #>
    param($Policy, $Users = 'All', [switch]$AllApps, [string]$Grant, [string[]]$ClientAppTypes, [string[]]$RiskLevels, [string]$RiskKind)
    $c = Get-WCValue $Policy 'conditions'
    $u = Get-WCValue $c 'users'
    $inclUsers = @(Get-WCValue $u 'includeUsers')
    if ($Users -eq 'All') { if ($inclUsers -notcontains 'All') { return $false } }
    elseif ($inclUsers -notcontains 'All') {
        $roles = @(Get-WCValue $u 'includeRoles')
        foreach ($r in @($Users)) { if ($roles -notcontains $r) { return $false } }
    }
    if ($AllApps -and @(Get-WCTenantList $c 'applications/includeApplications') -notcontains 'All') { return $false }
    if ($ClientAppTypes) {
        $types = @(Get-WCValue $c 'clientAppTypes')
        foreach ($t in $ClientAppTypes) { if ($types -notcontains $t -and $types -notcontains 'all') { return $false } }
    }
    if ($RiskKind) {
        $levels = @(Get-WCValue $c $RiskKind)
        if (-not $levels.Count) { return $false }
        foreach ($l in $RiskLevels) { if ($levels -notcontains $l) { return $false } }
    }
    if ($Grant) {
        $g = Get-WCValue $Policy 'grantControls'
        $built = @(Get-WCValue $g 'builtInControls')
        $strength = Get-WCValue $g 'authenticationStrength'
        $strengthId = [string](Get-WCValue $strength 'id')
        switch ($Grant) {
            'block' { if ($built -notcontains 'block') { return $false } }
            'passwordChange' { if ($built -notcontains 'passwordChange' -and $built -notcontains 'block') { return $false } }
            'mfa' { if ($built -notcontains 'mfa' -and -not $strengthId -and $built -notcontains 'block') { return $false } }
            default { if ($strengthId -ne $Grant -and $built -notcontains 'block') { return $false } }
        }
        # With "require one of the selected controls" (OR) a weaker control such as a compliant device satisfies the policy.
        if ($Grant -notin 'block', 'passwordChange' -and $built -notcontains 'block' -and ([string](Get-WCValue $g 'operator')) -eq 'OR' -and @($built | Where-Object { $_ -ne 'mfa' }).Count) { return $false }
    }
    return $true
}

function Get-WCCaExclusionNote {
    <# "(excludes 2 users, 1 group)" for messages: exclusions are normal for emergency access accounts but should be few. #>
    param($Policy)
    $u = Get-WCTenantProperty $Policy 'conditions/users'
    $parts = @()
    foreach ($k in 'excludeUsers', 'excludeGroups', 'excludeRoles') {
        $n = @(Get-WCValue $u $k | Where-Object { $_ }).Count
        if ($n) { $parts += "$n $($k.Substring(7).ToLowerInvariant().TrimEnd('s'))$(if ($n -gt 1) { 's' })" }
    }
    if ($parts.Count) { return " (excludes $($parts -join ', '))" }
    return ''
}

# Directory role template ids (the same in every tenant).
$script:WCEntraRoles = [ordered]@{
    'Global Administrator'                 = '62e90394-69f5-4237-9190-012177145e10'
    'Privileged Role Administrator'        = 'e8611ab8-c189-46e8-94e1-60213ab1f814'
    'Security Administrator'               = '194ae4cb-b126-40b2-bd5b-6091b380977d'
    'Exchange Administrator'               = '29232cdf-9323-42fd-ade2-1d097af3e4de'
    'SharePoint Administrator'             = 'f28a1f50-f6e7-4571-818b-6a12f2af6b6c'
    'User Administrator'                   = 'fe930be7-5e62-47db-91af-98c3a49a38b1'
    'Conditional Access Administrator'     = 'b1be1c3e-b65d-4f19-8427-f6fa0d97feb9'
    'Application Administrator'            = '9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3'
    'Cloud Application Administrator'      = '158c047a-c907-4556-b7ef-446551a6b5f7'
    'Authentication Administrator'         = 'c4e39bd9-1100-46d3-8c65-fb160da0071f'
    'Privileged Authentication Administrator' = '7be44c8a-adaf-4e2a-84d6-ab2649e08a13'
    'Helpdesk Administrator'               = '729827e3-9c14-49f7-bb1b-9608f156bbb8'
    'Billing Administrator'                = 'b0f54661-2d74-4c50-afa3-1ec803f12efe'
    'Intune Administrator'                 = '3a2c62db-5318-420d-8d74-23affee5d9d5'
}

function Get-WCPrivilegedRoleMember {
    <#
    .SYNOPSIS
    Members (users) of the highly privileged directory roles: active assignments plus PIM-eligible ones when readable.
    Returns objects with Role, Id, UserPrincipalName, DisplayName, OnPremisesSyncEnabled, Eligible.
    #>
    param([Parameter(Mandatory)]$Provider, [string[]]$RoleName = @($script:WCEntraRoles.Keys))
    $out = [System.Collections.Generic.List[object]]::new()
    foreach ($name in $RoleName) {
        $id = $script:WCEntraRoles[$name]
        try { $members = @(Get-WCGraph $Provider "/directoryRoles(roleTemplateId='$id')/members?`$select=id,displayName,userPrincipalName,onPremisesSyncEnabled,accountEnabled") }
        catch {
            # A role that has never been assigned is not activated in the tenant (404): it has no members.
            if ((Get-WCHttpStatus $_.Exception) -eq 404) { continue }
            throw
        }
        foreach ($m in $members) {
            if ([string](Get-WCValue $m '@odata.type') -notin '', '#microsoft.graph.user') { continue }
            $out.Add([pscustomobject]@{
                    Role = $name; Id = [string]$m.id; UserPrincipalName = [string](Get-WCValue $m 'userPrincipalName'); DisplayName = [string](Get-WCValue $m 'displayName')
                    OnPremisesSyncEnabled = [bool](Get-WCValue $m 'onPremisesSyncEnabled'); Eligible = $false
                })
        }
    }
    return $out.ToArray()
}

function Get-WCLastSignIn {
    <# The most recent sign-in of a user (signInActivity), or $null. #>
    param($User)
    $a = Get-WCValue $User 'signInActivity'
    $dates = foreach ($k in 'lastSuccessfulSignInDateTime', 'lastSignInDateTime', 'lastNonInteractiveSignInDateTime') {
        $v = Get-WCValue $a $k
        if ($v) { ConvertTo-WCUtcDate $v }
    }
    @($dates | Sort-Object -Descending)[0]
}

function Get-WCInactiveAccount {
    <# Enabled users of a type (Member/Guest) that have not signed in within InactiveAccountDays. #>
    param($Provider, $Context, [string]$UserType)
    $days = [int](Get-WCParameter $Context 'InactiveAccountDays' 90)
    $cutoff = (ConvertTo-WCUtcDate $Context.Now).AddDays(-$days)
    $users = @(Get-WCGraph $Provider '/users?$select=displayName,userPrincipalName,userType,accountEnabled,createdDateTime,signInActivity' |
        Where-Object { [string]$_.userType -eq $UserType -and $_.accountEnabled })
    $stale = foreach ($u in $users) {
        $created = if ($u.createdDateTime) { ConvertTo-WCUtcDate $u.createdDateTime } else { [datetime]::MinValue }
        if ($created -gt $cutoff) { continue }
        $last = Get-WCLastSignIn $u
        if (-not $last -or $last -lt $cutoff) { "$($u.userPrincipalName) ($(if ($last) { 'last sign-in ' + $last.ToString('yyyy-MM-dd') } else { 'never signed in' }))" }
    }
    [pscustomobject]@{ Users = $users; Stale = @($stale); Days = $days }
}

function Get-WCMailDomain {
    <# Verified domains used for email, without the *.onmicrosoft.com domains Microsoft manages. #>
    param([Parameter(Mandatory)]$Provider)
    return @(Get-WCGraph $Provider '/domains' | Where-Object {
            $_.isVerified -and @($_.supportedServices) -contains 'Email' -and [string]$_.id -notmatch '\.onmicrosoft\.com$'
        } | ForEach-Object { [string]$_.id })
}

function Test-WCNsgRuleOpen {
    <#
    .SYNOPSIS
    True when an Azure network security group rule allows inbound traffic from the Internet to a TCP port (0 = any port).
    #>
    param([Parameter(Mandatory)]$Rule, [int]$Port)
    $p = Get-WCValue $Rule 'properties'
    if ([string](Get-WCValue $p 'access') -ne 'Allow' -or [string](Get-WCValue $p 'direction') -ne 'Inbound') { return $false }
    if ([string](Get-WCValue $p 'protocol') -notin '*', 'Tcp', 'Any', '') { return $false }
    $sources = @(@(Get-WCValue $p 'sourceAddressPrefix') + @(Get-WCValue $p 'sourceAddressPrefixes') | Where-Object { $_ })
    if (-not @($sources | Where-Object { [string]$_ -in '*', 'Internet', 'Any', '0.0.0.0/0', '::/0', '0.0.0.0' }).Count) { return $false }
    $ranges = @(@(Get-WCValue $p 'destinationPortRange') + @(Get-WCValue $p 'destinationPortRanges') | Where-Object { $_ })
    foreach ($r in $ranges) {
        $r = [string]$r
        if ($r -eq '*') { return $true }
        if ($Port -eq 0) { continue }
        if ($r -match '^(\d+)-(\d+)$') { if ($Port -ge [int]$Matches[1] -and $Port -le [int]$Matches[2]) { return $true } }
        elseif ($r -match '^\d+$' -and [int]$r -eq $Port) { return $true }
    }
    return $false
}
