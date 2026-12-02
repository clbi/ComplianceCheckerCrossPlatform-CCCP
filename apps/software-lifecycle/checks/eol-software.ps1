# Script check: installed software that is end-of-life or below a minimum secure version.
# Rules live in data/software-lifecycle.json so they can be updated without code changes.
@{
    Id          = 'WC-EOL-001'
    Title       = 'No end-of-life or known-vulnerable software is installed'
    Severity    = 'High'
    Category    = 'Software lifecycle'
    OS          = @('Windows', 'macOS', 'Linux')
    Description = 'Matches installed programs (Windows), applications (macOS) and packages (Linux) against the rules in data/software-lifecycle.json (end-of-life products and minimum secure versions).'
    Rationale   = 'Unsupported software receives no security fixes; outdated versions of common tools have publicly known, often exploited vulnerabilities.'
    Remediation = 'Uninstall end-of-life products or upgrade to a supported version. Keep data/software-lifecycle.json current and add products used in your organisation.'
    References  = @{ Iso27002 = @('8.8', '8.19', '5.9'); CisControls = @('2.2', '7.4'); Nist = @('SA-22', 'SI-2', 'CM-8') }
    Test        = {
        param($Provider, $Context, $Check)
        $rules = @((Get-WCDataFile 'software-lifecycle.json').rules)
        $software = @($Provider.GetInstalledSoftware() | Where-Object { $_ })
        $findings = foreach ($sw in $software) {
            foreach ($r in $rules) {
                $ruleOs = if ($r.os) { @($r.os) } else { @('Windows', 'macOS') }
                if ($Context.OSFamily -and $Context.OSFamily -notin $ruleOs) { continue }
                if ([string]$sw.Name -notmatch [string]$r.namePattern) { continue }
                if ($r.publisherPattern -and [string]$sw.Publisher -notmatch [string]$r.publisherPattern) { continue }
                if ($r.minVersion) {
                    if (-not $sw.Version -or -not (Test-WCOperator -Actual $sw.Version -Operator 'versionLt' -Expected $r.minVersion)) { continue }
                    "$($sw.Name) $($sw.Version) (< $($r.minVersion): $($r.reason))"
                }
                elseif ($r.eol) { "$($sw.Name) $($sw.Version) (end of life: $($r.reason))".Replace('  ', ' ') }
            }
        }
        $findings = @($findings | Select-Object -Unique)
        if ($findings.Count -eq 0) {
            return New-WCTestResult -Status Pass -Actual '(none)' -Expected 'no EOL/vulnerable software' -Message "$($software.Count) installed products checked against $($rules.Count) rules"
        }
        New-WCTestResult -Status Fail -Actual $findings -Expected 'no EOL/vulnerable software' -Message ($findings -join '; ') -Evidence $findings
    }
}
