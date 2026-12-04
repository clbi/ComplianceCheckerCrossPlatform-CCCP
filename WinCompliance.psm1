# WinCompliance - modular, read-only security compliance auditing for Windows, macOS, Linux and common applications.
# Loads every .ps1 below src/ (core, test types, providers, reporters, fleet/remote scanning).

if ($PSVersionTable.PSEdition -ne 'Core') {
    # Windows PowerShell 5.1 serialises some arrays as {"value":[...],"Count":n} because of its ETS type data for
    # System.Array (removed in PowerShell 7). Removing it makes ConvertTo-Json give the same JSON in 5.1 and 7.
    Remove-TypeData -TypeName System.Array -ErrorAction SilentlyContinue
}

$srcRoot = Join-Path $PSScriptRoot 'src'
foreach ($folder in 'Core', 'TestTypes', 'Providers', 'Reporters', 'Fleet') {
    $dir = Join-Path $srcRoot $folder
    foreach ($file in Get-ChildItem -LiteralPath $dir -Filter '*.ps1' -File | Sort-Object Name) {
        . $file.FullName
    }
}

Export-ModuleMember -Function @(
    'Invoke-WCScan', 'Get-WCCheck', 'Get-WCApp', 'Get-WCProfile', 'Get-WCControl',
    'Export-WCReport', 'Write-WCConsoleReport', 'New-WCSbom', 'Export-WCSbom', 'Get-WCSoftwareInventory', 'Invoke-WCRemediation', 'Get-WCExitCode',
    'New-WCWindowsProvider', 'New-WCLocalProvider', 'New-WCMockProvider', 'New-WCTenantProvider', 'New-WCTestResult', 'Invoke-WCTest',
    'Test-WCOperator', 'Get-WCParameter', 'Invoke-WCCheck',
    'Get-WCTargetList', 'Get-WCADComputer', 'Export-WCTargetFile', 'New-WCToolPackage', 'Invoke-WCRemoteScan', 'Install-WCRemotePwsh',
    'Invoke-WCFleetMerge', 'Import-WCFleetResult', 'ConvertTo-WCFleetSummary', 'Export-WCFleetReport', 'Get-WCFleetExitCode', 'New-WCFleetHost',
    'Send-WCServerReport', 'Get-WCReportIdentity', 'Get-WCServerUploadFile'
)
