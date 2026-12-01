# Script check: the built-in Administrator account (RID 500) is disabled.
@{
    Id          = 'WC-ACC-030'
    Title       = 'Built-in Administrator account is disabled'
    Severity    = 'Medium'
    Category    = 'Accounts and password policy'
    Description = 'Checks the local account with RID 500.'
    Rationale   = 'The built-in Administrator is a well-known target that is exempt from lockout; use named administrative accounts (and LAPS) instead.'
    Remediation = 'Disable the account (Computer Configuration > Windows Settings > Security Settings > Local Policies > Security Options > Accounts: Administrator account status = Disabled) and manage the password with LAPS. Renaming it adds little protection.'
    References  = @{ Iso27002 = @('8.2', '5.16'); CisControls = @('4.7', '5.4'); Nist = @('AC-2', 'AC-6') }
    Platforms   = @('Client', 'Server')
    Test        = {
        param($Provider, $Context, $Check)
        $admin = @($Provider.GetLocalUsers()) | Where-Object { [string]$_.Sid -match '-500$' } | Select-Object -First 1
        if (-not $admin) { return New-WCTestResult -Status Error -Message 'Could not find the built-in Administrator account' }
        if (-not $admin.Enabled) { return New-WCTestResult -Status Pass -Actual 'Disabled' -Expected 'Disabled' -Message "Built-in Administrator ('$($admin.Name)') is disabled" }
        New-WCTestResult -Status Fail -Actual 'Enabled' -Expected 'Disabled' -Message "Built-in Administrator ('$($admin.Name)') is enabled"
    }
}
