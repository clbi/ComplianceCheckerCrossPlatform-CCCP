<#
.SYNOPSIS
Installs (or updates) WinCompliance on Windows with one line:

    irm https://raw.githubusercontent.com/clbi/ComplianceCheckerCrossPlatform-CCCP/main/install.ps1 | iex

.DESCRIPTION
Downloads the latest release of WinCompliance from GitHub (or the main branch while there is no release),
unpacks it to a folder, adds a "wincompliance" command (wincompliance.cmd, which runs the built-in Windows
PowerShell 5.1 with -ExecutionPolicy Bypass) and puts the folder on PATH. Nothing else is changed: no
services, scheduled tasks or registry settings, and nothing is scanned until you run "wincompliance scan".

Folder: %ProgramFiles%\WinCompliance when run as administrator (PATH for all users), otherwise
%LOCALAPPDATA%\Programs\WinCompliance (PATH for the current user). Running the line again updates the
installation; a "reports" folder inside it is kept.

Settings, as parameters (when the script is saved and run as a file) or environment variables (with irm | iex):
  -InstallDir   / WINCOMPLIANCE_DIR      Install folder
  -Ref          / WINCOMPLIANCE_REF      Branch, tag or commit to install (default: latest release, else main)
  -Source       / WINCOMPLIANCE_SOURCE   .zip file or URL to install from instead of GitHub (offline / own mirror)
  -NoPath       / WINCOMPLIANCE_NO_PATH=1  Do not change PATH
  -Uninstall    / WINCOMPLIANCE_UNINSTALL=1  Remove the folder and the PATH entry again

Works in Windows PowerShell 5.1 and PowerShell 7.
.EXAMPLE
irm https://raw.githubusercontent.com/clbi/ComplianceCheckerCrossPlatform-CCCP/main/install.ps1 | iex
.EXAMPLE
$env:WINCOMPLIANCE_DIR = 'D:\Tools\WinCompliance'; irm https://raw.githubusercontent.com/clbi/ComplianceCheckerCrossPlatform-CCCP/main/install.ps1 | iex
.EXAMPLE
.\install.ps1 -Source \\srv\share\ComplianceCheckerCrossPlatform-CCCP-main.zip -InstallDir C:\Tools\WinCompliance
#>
param(
    [string]$InstallDir = $env:WINCOMPLIANCE_DIR,
    [string]$Ref = $env:WINCOMPLIANCE_REF,
    [string]$Source = $env:WINCOMPLIANCE_SOURCE,
    [switch]$NoPath = ($env:WINCOMPLIANCE_NO_PATH -in '1', 'true', 'yes'),
    [switch]$Uninstall = ($env:WINCOMPLIANCE_UNINSTALL -in '1', 'true', 'yes')
)

& {
    param($InstallDir, $Ref, $Source, $NoPath, $Uninstall)
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'   # Invoke-WebRequest is many times slower in 5.1 with the progress bar
    $repo = 'clbi/ComplianceCheckerCrossPlatform-CCCP'

    function Write-Step([string]$Text) { Write-Host "WinCompliance: $Text" }

    # $IsWindows only exists in PowerShell 7; Windows PowerShell 5.1 (Desktop) always runs on Windows.
    $onWindows = $PSVersionTable.PSEdition -ne 'Core' -or [Environment]::OSVersion.Platform -eq 'Win32NT'
    if (-not $onWindows) {
        throw 'This installer is for Windows. On macOS and Linux run: curl -fsSL https://raw.githubusercontent.com/clbi/ComplianceCheckerCrossPlatform-CCCP/main/install.sh | sh'
    }
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $InstallDir) {
        $InstallDir = if ($isAdmin) { Join-Path $env:ProgramFiles 'WinCompliance' } else { Join-Path $env:LOCALAPPDATA 'Programs\WinCompliance' }
    }
    $InstallDir = [IO.Path]::GetFullPath($InstallDir)
    $pathScope = if ($isAdmin -and $InstallDir.StartsWith($env:ProgramFiles, [StringComparison]::OrdinalIgnoreCase)) { 'Machine' } else { 'User' }

    function Set-WCPath([string]$Dir, [string]$Scope, [bool]$Add) {
        $current = [Environment]::GetEnvironmentVariable('Path', $Scope)
        $parts = @($current -split ';' | Where-Object { $_ -and $_.TrimEnd('\') -ne $Dir.TrimEnd('\') })
        if ($Add) { $parts += $Dir }
        $new = $parts -join ';'
        if ($new -ne $current) {
            [Environment]::SetEnvironmentVariable('Path', $new, $Scope)
            return $true
        }
        return $false
    }

    function Test-WCInstallFolder([string]$Dir) {
        # Only folders that hold a WinCompliance copy (or nothing) are ever replaced or removed.
        if (-not (Test-Path -LiteralPath $Dir)) { return $true }
        if (Test-Path -LiteralPath (Join-Path $Dir 'wincompliance.ps1')) { return $true }
        return -not @(Get-ChildItem -LiteralPath $Dir -Force).Count
    }

    if ($Uninstall) {
        if (-not (Test-WCInstallFolder $InstallDir)) { throw "$InstallDir does not look like a WinCompliance installation; nothing removed." }
        foreach ($scope in 'User', 'Machine') {
            if ($scope -eq 'Machine' -and -not $isAdmin) { continue }
            if (Set-WCPath -Dir $InstallDir -Scope $scope -Add $false) { Write-Step "removed $InstallDir from the $($scope.ToLower()) PATH" }
        }
        if (Test-Path -LiteralPath $InstallDir) { Remove-Item -LiteralPath $InstallDir -Recurse -Force; Write-Step "removed $InstallDir" }
        else { Write-Step "$InstallDir is not there" }
        return
    }

    if (-not (Test-WCInstallFolder $InstallDir)) {
        throw "$InstallDir already exists and is not a WinCompliance installation. Choose another folder with WINCOMPLIANCE_DIR / -InstallDir."
    }

    # GitHub only accepts TLS 1.2+; Windows PowerShell 5.1 on older .NET settings may not offer it by default.
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { $null = $_ }

    $work = Join-Path ([IO.Path]::GetTempPath()) ('wincompliance-install-' + [guid]::NewGuid().ToString('n'))
    $null = New-Item -ItemType Directory -Path $work
    try {
        $zip = Join-Path $work 'wincompliance.zip'
        if ($Source -and (Test-Path -LiteralPath $Source)) {
            Write-Step "installing from $Source"
            Copy-Item -LiteralPath $Source -Destination $zip
            $label = Split-Path -Leaf $Source
        }
        else {
            if (-not $Source) {
                if (-not $Ref) {
                    try {
                        $rel = Invoke-RestMethod -UseBasicParsing -Uri "https://api.github.com/repos/$repo/releases/latest" -Headers @{ 'User-Agent' = 'wincompliance-installer' }
                        $Ref = $rel.tag_name
                    }
                    catch { $Ref = $null }
                    if (-not $Ref) { $Ref = 'main' }
                }
                $Source = "https://github.com/$repo/archive/$Ref.zip"
            }
            $label = if ($Ref) { $Ref } else { $Source }
            Write-Step "downloading $Source"
            Invoke-WebRequest -UseBasicParsing -Uri $Source -OutFile $zip -Headers @{ 'User-Agent' = 'wincompliance-installer' }
        }

        $unpacked = Join-Path $work 'x'
        Expand-Archive -LiteralPath $zip -DestinationPath $unpacked
        # GitHub archives have one top folder (ComplianceCheckerCrossPlatform-CCCP-main); a "package" zip has the files at the top.
        $top = if (Test-Path -LiteralPath (Join-Path $unpacked 'wincompliance.ps1')) { Get-Item -LiteralPath $unpacked }
        else { Get-ChildItem -LiteralPath $unpacked -Directory | Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName 'wincompliance.ps1') } | Select-Object -First 1 }
        if (-not $top) { throw "The download does not contain WinCompliance (wincompliance.ps1 not found): $Source" }

        if (Test-Path -LiteralPath $InstallDir) {
            Write-Step "updating $InstallDir"
            Get-ChildItem -LiteralPath $InstallDir -Force | Where-Object { $_.Name -ne 'reports' } | Remove-Item -Recurse -Force
        }
        else {
            Write-Step "installing to $InstallDir"
            $null = New-Item -ItemType Directory -Path $InstallDir -Force
        }
        Get-ChildItem -LiteralPath $top.FullName -Force | Where-Object { $_.Name -notin '.git', '.github' } |
            Move-Item -Destination $InstallDir -Force
        Get-ChildItem -LiteralPath $InstallDir -Recurse -File | Where-Object { $_.Extension -in '.ps1', '.psm1', '.psd1' } | Unblock-File -ErrorAction SilentlyContinue

        $cmd = "@echo off`r`nrem Runs WinCompliance in the built-in Windows PowerShell 5.1. Installed by install.ps1.`r`n" +
        "powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File `"%~dp0wincompliance.ps1`" %*`r`nexit /b %ERRORLEVEL%`r`n"
        [IO.File]::WriteAllText((Join-Path $InstallDir 'wincompliance.cmd'), $cmd, [Text.Encoding]::ASCII)
        $info = [ordered]@{ ref = $label; source = $Source; installed = (Get-Date).ToUniversalTime().ToString('o') } | ConvertTo-Json
        [IO.File]::WriteAllText((Join-Path $InstallDir '.install.json'), $info, [Text.UTF8Encoding]::new($false))
    }
    finally { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }

    $command = Join-Path $InstallDir 'wincompliance.cmd'
    if (-not $NoPath) {
        if (Set-WCPath -Dir $InstallDir -Scope $pathScope -Add $true) { Write-Step "added $InstallDir to the $($pathScope.ToLower()) PATH (new terminals)" }
        if (@($env:Path -split ';' | Where-Object { $_.TrimEnd('\') -eq $InstallDir.TrimEnd('\') }).Count -eq 0) { $env:Path = "$env:Path;$InstallDir" }
        $command = 'wincompliance'
    }
    $version = (Import-PowerShellDataFile (Join-Path $InstallDir 'WinCompliance.psd1')).ModuleVersion
    Write-Step "version $version ($label) is installed."
    Write-Host ''
    Write-Host '  Next steps (in an elevated terminal for full coverage):'
    Write-Host "    $command scan                                   # scan this computer, HTML report in .\reports"
    Write-Host "    $command targets --kind servers -o servers.txt  # list servers from Active Directory"
    Write-Host "    $command remote --computers servers.txt         # scan them over WinRM"
    Write-Host "    $command help"
    Write-Host ''
} $InstallDir $Ref $Source ([bool]$NoPath) ([bool]$Uninstall)
