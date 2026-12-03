@{
    Id          = 'WC-ADDS-022'
    Title       = 'The krbtgt password has been changed within the last 180 days'
    Severity    = 'Medium'
    Category    = 'Active Directory Domain Services'
    Description = 'Reads pwdLastSet of the krbtgt account (the key that signs every Kerberos ticket in the domain).'
    Rationale   = 'An attacker who once obtained the krbtgt hash can forge tickets (golden tickets) until the password has been changed twice.'
    Remediation = 'Reset the krbtgt password twice, with replication in between (Microsoft New-KrbtgtKeys.ps1), at least every 180 days and after any suspected domain compromise.'
    References  = @{ Iso27002 = @('5.17', '8.5'); CisControls = @('5.2'); Nist = @('IA-5(1)', 'SC-12') }
    Platforms   = @('DomainController')
    Test        = {
        param($Provider, $Context, $Check)
        $maxDays = 180
        $u = @($Provider.SearchDirectory('domain', '(&(objectClass=user)(sAMAccountName=krbtgt))', 'subtree', [string[]]@('pwdLastSet', 'sAMAccountName')) | Where-Object { $_ }) | Select-Object -First 1
        if (-not $u) { return New-WCTestResult -Status Error -Message 'The krbtgt account was not found' }
        $raw = Get-WCValue $u 'pwdLastSet'
        if ($null -eq $raw) { return New-WCTestResult -Status Error -Message 'pwdLastSet of krbtgt could not be read' }
        $when = if ($raw -is [datetime]) { $raw } elseif ([string]$raw -match '^\d{12,}$') { [datetime]::FromFileTimeUtc([int64]$raw) } else { [datetime]::Parse([string]$raw, [Globalization.CultureInfo]::InvariantCulture) }
        $age = [int][math]::Floor(($Context.Now - $when).TotalDays)
        New-WCTestResult -Status $(if ($age -le $maxDays) { 'Pass' } else { 'Fail' }) -Actual "$age days" -Expected "<= $maxDays days" `
            -Message "krbtgt password last set $($when.ToString('yyyy-MM-dd')) ($age days ago)"
    }
}
