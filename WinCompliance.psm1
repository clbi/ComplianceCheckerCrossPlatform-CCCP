# WinCompliance - modular, read-only security compliance auditing for Windows, macOS, Linux and common applications.
# Loads every .ps1 below src/ (core, test types, providers, reporters, fleet/remote scanning).

$srcRoot = Join-Path $PSScriptRoot 'src'
foreach ($folder in 'Core', 'TestTypes', 'Providers', 'Reporters', 'Fleet') {
    $dir = Join-Path $srcRoot $folder
    foreach ($file in Get-ChildItem -LiteralPath $dir -Filter '*.ps1' -File | Sort-Object Name) {
        . $file.FullName
    }
}

Export-ModuleMember -Function @(
    'Invoke-WCScan', 'Get-WCCheck', 'Get-WCApp', 'Get-WCProfile', 'Get-WCControl',
    'Export-WCReport', 'Write-WCConsoleReport', 'Invoke-WCRemediation', 'Get-WCExitCode',
    'New-WCWindowsProvider', 'New-WCLinuxProvider', 'New-WCMacProvider', 'New-WCLocalProvider', 'New-WCMockProvider', 'New-WCTestResult', 'Invoke-WCTest',
    'Test-WCOperator', 'Get-WCParameter', 'Invoke-WCCheck',
    'Get-WCTargetList', 'New-WCToolPackage', 'Invoke-WCRemoteScan', 'Install-WCRemotePwsh',
    'Invoke-WCFleetMerge', 'Import-WCFleetResult', 'ConvertTo-WCFleetSummary', 'Export-WCFleetReport', 'Get-WCFleetExitCode', 'New-WCFleetHost'
)
