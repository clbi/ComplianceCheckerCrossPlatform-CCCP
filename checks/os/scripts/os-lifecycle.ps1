# Script check: the Windows release is still in support (data/os-lifecycle.json).
@{
    Id          = 'WC-UPD-001'
    Title       = 'Windows release is still supported by Microsoft'
    Severity    = 'Critical'
    Category    = 'System configuration and updates'
    Description = 'Compares the OS build and edition with the Windows lifecycle table in data/os-lifecycle.json.'
    Rationale   = 'Unsupported Windows releases receive no security updates, so new vulnerabilities stay open forever.'
    Remediation = 'Upgrade to a supported Windows release (feature update or in-place upgrade), or enrol in Extended Security Updates and exclude this check in your profile.'
    References  = @{ Iso27002 = @('8.8', '8.19'); CisControls = @('2.2', '7.3'); Nist = @('SA-22', 'SI-2') }
    Test        = {
        param($Provider, $Context, $Check)
        $os = $Context.OS
        $table = @((Get-WCDataFile 'os-lifecycle.json').releases)
        $isServer = [bool]$os.IsServer
        $edition = [string]$os.EditionId
        $isLtsc = $edition -match 'EnterpriseS|IoTEnterpriseS' -or [string]$os.Caption -match 'LTSC|LTSB'
        $candidates = @($table | Where-Object { [int]$_.build -eq [int]$os.Build -and (($_.platform -eq 'Server') -eq $isServer) })
        if (-not $isServer) {
            $pref = @($candidates | Where-Object { [bool]$_.ltsc -eq $isLtsc })
            if ($pref.Count) { $candidates = $pref }
        }
        $rel = $candidates | Select-Object -First 1
        if (-not $rel) {
            return New-WCTestResult -Status Fail -Actual "Build $($os.Build) ($($os.Caption))" -Expected 'a supported release' `
                -Message "Build $($os.Build) is not in the lifecycle table: it is either too old or newer than the table (update data/os-lifecycle.json)"
        }
        $endKey = if ($isServer) { 'server' } elseif ($edition -match 'Enterprise|Education|IoT') { 'enterprise' } else { 'consumer' }
        $end = [datetime]::Parse([string]$rel.end[$endKey], [Globalization.CultureInfo]::InvariantCulture)
        $days = [int]($end - $Context.Now).TotalDays
        if ($days -lt 0) {
            return New-WCTestResult -Status Fail -Actual "$($rel.product) ($endKey)" -Expected 'supported' -Message "$($rel.product) ($endKey editions) reached end of servicing on $($end.ToString('yyyy-MM-dd'))"
        }
        New-WCTestResult -Status Pass -Actual "$($rel.product) ($endKey)" -Expected 'supported' -Message "$($rel.product) is supported until $($end.ToString('yyyy-MM-dd')) ($days days left)"
    }
}
