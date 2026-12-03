# Azure subscriptions, read with Azure Resource Manager (the scan account needs the Reader role).
# Mapped to the CIS Microsoft Azure Foundations Benchmark where there is a matching recommendation.

$common = @{ Platforms = @('Tenant'); OS = @('Tenant') }
$check = { param($h) $r = $common.Clone(); foreach ($k in $h.Keys) { $r[$k] = $h[$k] }; $r }

@(
    & $check @{
        Id          = 'WC-AZ-001'
        Title       = 'Storage accounts do not allow anonymous blob access'
        Severity    = 'High'
        Category    = 'Azure - storage'
        Description = 'Lists storage accounts where allowBlobPublicAccess is not false.'
        Rationale   = 'Anonymous blob access lets anyone on the Internet read containers that are (accidentally) set to public; it is a common source of data leaks.'
        Remediation = 'Storage account > Settings > Configuration: Allow Blob anonymous access = Disabled. Enforce with the built-in Azure Policy "Storage account public access should be disallowed".'
        References  = @{ Iso27002 = @('8.3', '5.15'); CisControls = @('3.3'); Nist = @('AC-3'); Other = @('CIS Microsoft Azure Foundations 3.7') }
        Test        = {
            param($Provider, $Context, $Check)
            $sa = @(Get-WCAzureResource $Provider 'Microsoft.Storage/storageAccounts' '2023-05-01')
            $bad = @($sa | Where-Object { (Get-WCTenantProperty $_ 'properties/allowBlobPublicAccess') -ne $false } | ForEach-Object { "$($_.name) ($($_._subscription))" })
            New-WCOffenderResult -Offenders $bad -Checked $sa.Count -What 'storage accounts' -Expected 'allowBlobPublicAccess = false' -Problem 'allow anonymous blob access'
        }
    }
    & $check @{
        Id          = 'WC-AZ-002'
        Title       = 'Storage accounts require secure transfer and TLS 1.2'
        Severity    = 'Medium'
        Category    = 'Azure - storage'
        Description = 'Lists storage accounts without supportsHttpsTrafficOnly or with a minimumTlsVersion below TLS1_2.'
        Rationale   = 'Unencrypted HTTP and old TLS versions expose data and shared keys in transit.'
        Remediation = 'Storage account > Configuration: Secure transfer required = Enabled, Minimum TLS version = Version 1.2.'
        References  = @{ Iso27002 = @('8.24', '8.20'); CisControls = @('3.10'); Nist = @('SC-8'); Other = @('CIS Microsoft Azure Foundations 3.1, 3.15') }
        Test        = {
            param($Provider, $Context, $Check)
            $sa = @(Get-WCAzureResource $Provider 'Microsoft.Storage/storageAccounts' '2023-05-01')
            $bad = foreach ($s in $sa) {
                $why = @()
                if ((Get-WCTenantProperty $s 'properties/supportsHttpsTrafficOnly') -eq $false) { $why += 'HTTP allowed' }
                $tls = [string](Get-WCTenantProperty $s 'properties/minimumTlsVersion')
                if ($tls -notin 'TLS1_2', 'TLS1_3') { $why += "minimum TLS $(if ($tls) { $tls } else { '1.0 (default)' })" }
                if ($why.Count) { "$($s.name) ($($why -join ', '))" }
            }
            New-WCOffenderResult -Offenders @($bad) -Checked $sa.Count -What 'storage accounts' -Expected 'HTTPS only, TLS 1.2+' -Problem 'allow insecure transport'
        }
    }
    & $check @{
        Id          = 'WC-AZ-003'
        Title       = 'Storage accounts do not allow shared key access'
        Severity    = 'Low'
        Level       = 'high'
        Category    = 'Azure - storage'
        Description = 'Lists storage accounts where allowSharedKeyAccess is not false.'
        Rationale   = 'Account keys give full access, never expire and cannot be tied to a person; Entra ID authorisation can be audited and limited.'
        Remediation = 'Move applications to Entra ID (managed identities) and set Allow storage account key access = Disabled.'
        References  = @{ Iso27002 = @('5.17', '8.5'); Nist = @('IA-2'); Other = @('CIS Microsoft Azure Foundations 3.3') }
        Test        = {
            param($Provider, $Context, $Check)
            $sa = @(Get-WCAzureResource $Provider 'Microsoft.Storage/storageAccounts' '2023-05-01')
            $bad = @($sa | Where-Object { (Get-WCTenantProperty $_ 'properties/allowSharedKeyAccess') -ne $false } | ForEach-Object { "$($_.name) ($($_._subscription))" })
            New-WCOffenderResult -Offenders $bad -Checked $sa.Count -What 'storage accounts' -Expected 'allowSharedKeyAccess = false' -Problem 'allow shared key access'
        }
    }
    & $check @{
        Id          = 'WC-AZ-004'
        Title       = 'Network security groups do not allow RDP or SSH from the Internet'
        Severity    = 'Critical'
        Category    = 'Azure - network'
        Description = 'Lists inbound Allow rules in network security groups that open TCP 3389 or 22 to any source (*, Internet, 0.0.0.0/0).'
        Rationale   = 'RDP and SSH exposed to the Internet are scanned and brute-forced within minutes and are a leading cause of ransomware.'
        Remediation = 'Remove the rules and use Azure Bastion, a VPN or just-in-time VM access (Defender for Servers) instead.'
        References  = @{ Iso27002 = @('8.20', '8.22'); CisControls = @('4.4', '12.2'); Nist = @('SC-7', 'AC-17'); Other = @('CIS Microsoft Azure Foundations 7.1, 7.2') }
        Test        = {
            param($Provider, $Context, $Check)
            $nsgs = @(Get-WCAzureResource $Provider 'Microsoft.Network/networkSecurityGroups' '2023-09-01')
            $bad = foreach ($n in $nsgs) {
                $rules = foreach ($rule in @(Get-WCTenantList $n 'properties/securityRules')) {
                    $open = @(22, 3389 | Where-Object { Test-WCNsgRuleOpen -Rule $rule -Port $_ })
                    if ($open.Count) { "$($rule.name): $($open -join ', ')" }
                }
                if (@($rules).Count) { "$($n.name) ($(@($rules) -join '; '))" }
            }
            New-WCOffenderResult -Offenders @($bad) -Checked $nsgs.Count -What 'network security groups' -Expected 'no RDP/SSH from the Internet' -Problem 'have rules that open RDP or SSH to the Internet'
        }
    }
    & $check @{
        Id          = 'WC-AZ-005'
        Title       = 'Network security groups do not open every port to the Internet'
        Severity    = 'High'
        Category    = 'Azure - network'
        Description = 'Lists inbound Allow rules that open all ports (*) or database and file sharing ports (445, 1433, 3306, 5432, 1521, 27017, 6379, 9200) to any source.'
        Rationale   = 'Databases, SMB and "allow any" rules exposed to the Internet give attackers direct access to data and services.'
        Remediation = 'Restrict the source to known addresses or use private endpoints, and remove rules that allow any port from Any/Internet.'
        References  = @{ Iso27002 = @('8.20', '8.22'); CisControls = @('4.4', '12.2'); Nist = @('SC-7'); Other = @('CIS Microsoft Azure Foundations 7.4') }
        Test        = {
            param($Provider, $Context, $Check)
            $nsgs = @(Get-WCAzureResource $Provider 'Microsoft.Network/networkSecurityGroups' '2023-09-01')
            $bad = foreach ($n in $nsgs) {
                $rules = foreach ($rule in @(Get-WCTenantList $n 'properties/securityRules')) {
                    $p = Get-WCValue $rule 'properties'
                    $ranges = @(@(Get-WCValue $p 'destinationPortRange') + @(Get-WCValue $p 'destinationPortRanges') | Where-Object { $_ })
                    if (($ranges -contains '*') -and (Test-WCNsgRuleOpen -Rule $rule -Port 0)) { "$($rule.name): all ports"; continue }
                    $open = @(445, 1433, 3306, 5432, 1521, 27017, 6379, 9200 | Where-Object { Test-WCNsgRuleOpen -Rule $rule -Port $_ })
                    if ($open.Count) { "$($rule.name): $($open -join ', ')" }
                }
                if (@($rules).Count) { "$($n.name) ($(@($rules) -join '; '))" }
            }
            New-WCOffenderResult -Offenders @($bad) -Checked $nsgs.Count -What 'network security groups' -Expected 'no broad Internet exposure' -Problem 'expose all ports or data services to the Internet'
        }
    }
    & $check @{
        Id          = 'WC-AZ-006'
        Title       = 'Microsoft Defender for Cloud plans are enabled'
        Severity    = 'Medium'
        Category    = 'Azure - Defender for Cloud'
        Description = 'Checks that the Defender for Cloud plans named in the profile parameter AzureDefenderPlans use the Standard tier in every subscription.'
        Rationale   = 'Defender for Cloud plans add threat detection, vulnerability assessment and alerts for servers, storage, databases, Key Vault and Resource Manager.'
        Remediation = 'Microsoft Defender for Cloud > Environment settings > <subscription> > Defender plans: turn on the plans for the resource types you use.'
        References  = @{ Iso27002 = @('8.7', '8.16', '8.8'); CisControls = @('10.1', '13.1'); Nist = @('SI-4'); Other = @('CIS Microsoft Azure Foundations 2.1') }
        Test        = {
            param($Provider, $Context, $Check)
            $want = @(Get-WCParameter $Context 'AzureDefenderPlans' @('VirtualMachines', 'StorageAccounts', 'SqlServers', 'KeyVaults', 'Arm'))
            $bad = [System.Collections.Generic.List[string]]::new()
            $subs = @(Get-WCAzureSubscription $Provider)
            foreach ($s in $subs) {
                $plans = @($Provider.GetTenantData('arm', "/subscriptions/$($s.subscriptionId)/providers/Microsoft.Security/pricings?api-version=2024-01-01"))
                $free = @($want | Where-Object { $w = $_; -not @($plans | Where-Object { $_.name -eq $w -and [string](Get-WCTenantProperty $_ 'properties/pricingTier') -eq 'Standard' }).Count })
                if ($free.Count) { $bad.Add("$($s.displayName) ($($free -join ', '))") }
            }
            New-WCOffenderResult -Offenders $bad -Checked $subs.Count -What 'subscriptions' -Expected "Standard: $($want -join ', ')" -Problem 'lack Defender plans'
        }
    }
    & $check @{
        Id          = 'WC-AZ-007'
        Title       = 'Defender for Cloud sends security alerts to a contact'
        Severity    = 'Low'
        Category    = 'Azure - Defender for Cloud'
        Description = 'Checks that every subscription has a Defender for Cloud security contact with an email address and notifications enabled.'
        Rationale   = 'High-severity alerts must reach someone who acts on them.'
        Remediation = 'Microsoft Defender for Cloud > Environment settings > <subscription> > Email notifications: add the security team address and notify about high-severity alerts.'
        References  = @{ Iso27002 = @('5.24', '6.8'); CisControls = @('17.2'); Nist = @('IR-6'); Other = @('CIS Microsoft Azure Foundations 2.1.19') }
        Test        = {
            param($Provider, $Context, $Check)
            $subs = @(Get-WCAzureSubscription $Provider)
            $bad = foreach ($s in $subs) {
                $contacts = @($Provider.GetTenantData('arm', "/subscriptions/$($s.subscriptionId)/providers/Microsoft.Security/securityContacts?api-version=2023-12-01-preview"))
                $ok = @($contacts | Where-Object { (Get-WCTenantProperty $_ 'properties/emails') -and (Get-WCTenantProperty $_ 'properties/isEnabled') -ne $false })
                if (-not $ok.Count) { [string]$s.displayName }
            }
            New-WCOffenderResult -Offenders @($bad) -Checked $subs.Count -What 'subscriptions' -Expected 'security contact email' -Problem 'have no security contact'
        }
    }
    & $check @{
        Id          = 'WC-AZ-008'
        Title       = 'Key vaults have purge protection'
        Severity    = 'Medium'
        Category    = 'Azure - Key Vault'
        Description = 'Lists key vaults where soft delete or purge protection is not enabled.'
        Rationale   = 'Without purge protection a deleted vault (or an attacker with access) can destroy keys and secrets for good, including encryption keys for data and backups.'
        Remediation = 'Key vault > Properties: enable purge protection (cannot be turned off again).'
        References  = @{ Iso27002 = @('8.13', '8.24'); CisControls = @('11.1'); Nist = @('SC-12', 'CP-9'); Other = @('CIS Microsoft Azure Foundations 8.5') }
        Test        = {
            param($Provider, $Context, $Check)
            $kv = @(Get-WCAzureResource $Provider 'Microsoft.KeyVault/vaults' '2023-07-01')
            $bad = @($kv | Where-Object { (Get-WCTenantProperty $_ 'properties/enablePurgeProtection') -ne $true -or (Get-WCTenantProperty $_ 'properties/enableSoftDelete') -eq $false } | ForEach-Object { "$($_.name) ($($_._subscription))" })
            New-WCOffenderResult -Offenders $bad -Checked $kv.Count -What 'key vaults' -Expected 'soft delete and purge protection' -Problem 'lack purge protection'
        }
    }
    & $check @{
        Id          = 'WC-AZ-009'
        Title       = 'Azure SQL servers are not open to the whole Internet'
        Severity    = 'High'
        Category    = 'Azure - databases'
        Description = 'Lists Azure SQL logical servers with a firewall rule that allows 0.0.0.0-255.255.255.255.'
        Rationale   = 'An open firewall exposes the database login to password guessing from anywhere.'
        Remediation = 'Remove the rule and allow only the required addresses, or use private endpoints and disable public network access.'
        References  = @{ Iso27002 = @('8.20', '8.22'); CisControls = @('4.4'); Nist = @('SC-7'); Other = @('CIS Microsoft Azure Foundations 4.1.2') }
        Test        = {
            param($Provider, $Context, $Check)
            $servers = @(Get-WCAzureResource $Provider 'Microsoft.Sql/servers' '2021-11-01')
            $bad = foreach ($srv in $servers) {
                if ([string](Get-WCTenantProperty $srv 'properties/publicNetworkAccess') -eq 'Disabled') { continue }
                $rules = @($Provider.GetTenantData('arm', "$($srv.id)/firewallRules?api-version=2021-11-01"))
                $open = @($rules | Where-Object { [string](Get-WCTenantProperty $_ 'properties/startIpAddress') -eq '0.0.0.0' -and [string](Get-WCTenantProperty $_ 'properties/endIpAddress') -eq '255.255.255.255' })
                if ($open.Count) { "$($srv.name) ($($open[0].name))" }
            }
            New-WCOffenderResult -Offenders @($bad) -Checked $servers.Count -What 'SQL servers' -Expected 'no 0.0.0.0-255.255.255.255 rule' -Problem 'allow the whole Internet'
        }
    }
    & $check @{
        Id          = 'WC-AZ-010'
        Title       = 'App Service apps only accept HTTPS'
        Severity    = 'Medium'
        Category    = 'Azure - App Service'
        Description = 'Lists App Service apps and function apps where httpsOnly is not true.'
        Rationale   = 'Plain HTTP exposes sessions and credentials and allows content injection.'
        Remediation = 'App Service > Configuration > General settings: HTTPS Only = On (and minimum TLS 1.2).'
        References  = @{ Iso27002 = @('8.24', '8.26'); CisControls = @('3.10'); Nist = @('SC-8'); Other = @('CIS Microsoft Azure Foundations 9.2') }
        Test        = {
            param($Provider, $Context, $Check)
            $sites = @(Get-WCAzureResource $Provider 'Microsoft.Web/sites' '2023-12-01')
            $bad = @($sites | Where-Object { (Get-WCTenantProperty $_ 'properties/httpsOnly') -ne $true } | ForEach-Object { "$($_.name) ($($_._subscription))" })
            New-WCOffenderResult -Offenders $bad -Checked $sites.Count -What 'App Service apps' -Expected 'httpsOnly = true' -Problem 'accept plain HTTP'
        }
    }
    & $check @{
        Id          = 'WC-AZ-011'
        Title       = 'Subscriptions have at most a few owners'
        Severity    = 'Medium'
        Category    = 'Azure - access'
        Description = 'Counts the principals with the Owner role on each subscription (directly or inherited) and compares with the profile parameter MaxSubscriptionOwners.'
        Rationale   = 'Owners control everything in the subscription, including access for others; few owners make privileged access manageable.'
        Remediation = 'Remove unnecessary Owner assignments, use Contributor or narrower roles, and make Owner eligible through PIM.'
        References  = @{ Iso27002 = @('8.2', '5.15'); CisControls = @('5.4'); Nist = @('AC-6(5)') }
        Test        = {
            param($Provider, $Context, $Check)
            $max = [int](Get-WCParameter $Context 'MaxSubscriptionOwners' 3)
            $subs = @(Get-WCAzureSubscription $Provider)
            $bad = foreach ($s in $subs) {
                $ra = @($Provider.GetTenantData('arm', "/subscriptions/$($s.subscriptionId)/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&`$filter=atScope()"))
                $owners = @($ra | Where-Object { [string](Get-WCTenantProperty $_ 'properties/roleDefinitionId') -match '/8e3af657-a8ff-443c-a75c-2fe8c4bcb635$' } | ForEach-Object { [string](Get-WCTenantProperty $_ 'properties/principalId') } | Select-Object -Unique)
                if ($owners.Count -gt $max) { "$($s.displayName) ($($owners.Count) owners)" }
            }
            New-WCOffenderResult -Offenders @($bad) -Checked $subs.Count -What 'subscriptions' -Expected "<= $max owners" -Problem 'have too many owners'
        }
    }
    & $check @{
        Id          = 'WC-AZ-012'
        Title       = 'The activity log of every subscription is exported'
        Severity    = 'Medium'
        Category    = 'Azure - logging'
        Description = 'Checks that every subscription has a diagnostic setting that exports the activity log (to Log Analytics, storage or Event Hubs).'
        Rationale   = 'The activity log is kept for 90 days only; exporting it keeps a record of who changed what for investigations and SIEM detection.'
        Remediation = 'Monitor > Activity log > Export Activity Logs: add a diagnostic setting with all categories to a Log Analytics workspace (or Microsoft Sentinel).'
        References  = @{ Iso27002 = @('8.15', '8.16'); CisControls = @('8.2', '8.9'); Nist = @('AU-6', 'AU-11'); Other = @('CIS Microsoft Azure Foundations 6.1.1') }
        Test        = {
            param($Provider, $Context, $Check)
            $subs = @(Get-WCAzureSubscription $Provider)
            $bad = foreach ($s in $subs) {
                $ds = @($Provider.GetTenantData('arm', "/subscriptions/$($s.subscriptionId)/providers/Microsoft.Insights/diagnosticSettings?api-version=2021-05-01-preview"))
                if (-not $ds.Count) { [string]$s.displayName }
            }
            New-WCOffenderResult -Offenders @($bad) -Checked $subs.Count -What 'subscriptions' -Expected 'activity log diagnostic setting' -Problem 'do not export the activity log'
        }
    }
)
