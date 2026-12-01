@{
    Id          = 'WC-AST-001'
    Title       = 'Installed software inventory'
    Severity    = 'Info'
    Category    = 'Asset management'
    Description = 'Collects the list of installed software (Programs and Features) as evidence for the asset inventory.'
    Rationale   = 'An accurate software inventory is the basis for vulnerability and licence management.'
    Remediation = 'Compare the inventory with the approved software list and the central asset inventory (CMDB).'
    References  = @{ Iso27002 = @('5.9', '8.19'); CisControls = @('2.1'); Nist = @('CM-8') }
    Test        = {
        param($Provider, $Context, $Check)
        $sw = @($Provider.GetInstalledSoftware() | Where-Object { $_ } | Sort-Object { $_.Name } -Unique)
        $list = @($sw | ForEach-Object { "$($_.Name) $($_.Version)".Trim() })
        New-WCTestResult -Status Pass -Actual "$($sw.Count) products" -Expected 'inventory collected' -Message "$($sw.Count) installed products: $(($list | Select-Object -First 300) -join '; ')" -Evidence $list
    }
}
