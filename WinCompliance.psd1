@{
    RootModule           = 'WinCompliance.psm1'
    ModuleVersion        = '1.0.0'
    GUID                 = '6f0c7a3e-4b8e-4d6a-9a43-2f1d5b7c9e10'
    Author               = 'WinCompliance contributors'
    Description          = 'Modular, read-only security compliance auditing of Windows 10/11, Windows Server 2019+, macOS, Linux, common applications and Microsoft 365 / Entra ID / Azure tenants, mapped to ISO/IEC 27002:2022.'
    PowerShellVersion    = '5.1'
    CompatiblePSEditions = @('Desktop', 'Core')
    FunctionsToExport    = @(
        'Invoke-WCScan', 'Get-WCCheck', 'Get-WCApp', 'Get-WCProfile', 'Get-WCControl',
        'Export-WCReport', 'Write-WCConsoleReport', 'New-WCSbom', 'Export-WCSbom', 'Get-WCSoftwareInventory', 'Invoke-WCRemediation', 'Get-WCExitCode',
        'New-WCWindowsProvider', 'New-WCLocalProvider', 'New-WCMockProvider', 'New-WCTenantProvider', 'New-WCTestResult', 'Invoke-WCTest',
        'Test-WCOperator', 'Get-WCParameter', 'Invoke-WCCheck',
        'Get-WCTargetList', 'Get-WCADComputer', 'Export-WCTargetFile', 'New-WCToolPackage', 'Invoke-WCRemoteScan', 'Install-WCRemotePwsh',
        'Invoke-WCFleetMerge', 'Import-WCFleetResult', 'ConvertTo-WCFleetSummary', 'Export-WCFleetReport', 'Get-WCFleetExitCode', 'New-WCFleetHost',
        'Send-WCServerReport', 'Get-WCReportIdentity', 'Get-WCServerUploadFile'
    )
    CmdletsToExport      = @()
    VariablesToExport    = @()
    AliasesToExport      = @()
    PrivateData          = @{
        PSData = @{
            Tags       = @('Security', 'Compliance', 'Hardening', 'ISO27002', 'CIS', 'Windows', 'macOS', 'Linux', 'Audit', 'Microsoft365', 'EntraID', 'Azure')
            ProjectUri = 'https://github.com/clbi/ComplianceCheckerCrossPlatform-CCCP'
        }
    }
}
