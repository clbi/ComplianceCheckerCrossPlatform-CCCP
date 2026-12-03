BeforeAll {
    $script:cli = Join-Path (Split-Path -Parent $PSScriptRoot) 'wincompliance.ps1'
    $script:fx = Join-Path $PSScriptRoot 'fixtures'
    function Invoke-Cli { param([string[]]$CliArgs) $out = & (Get-Process -Id $PID).Path -NoProfile -File $cli @CliArgs 2>&1; [pscustomobject]@{ Code = $LASTEXITCODE; Out = ($out -join "`n") } }
}

Describe 'wincompliance.ps1' {
    It 'prints help' {
        $r = Invoke-Cli @('help')
        $r.Code | Should -Be 0
        $r.Out | Should -Match 'USAGE'
    }
    It 'lists checks filtered by app' {
        $r = Invoke-Cli @('list', '--app', 'chrome')
        $r.Code | Should -Be 0
        $r.Out | Should -Match 'WC-CHR-001'
        $r.Out | Should -Not -Match 'WC-ACC-001'
    }
    It 'lists checks for one operating system' {
        $r = Invoke-Cli @('list', '--os', 'linux')
        $r.Code | Should -Be 0
        $r.Out | Should -Match 'WC-LNX-SSH-001'
        $r.Out | Should -Not -Match 'WC-MAC-CRY-001'
        $r.Out | Should -Not -Match 'WC-ACC-001 '
    }
    It 'scans a captured Linux machine description' {
        $r = Invoke-Cli @('scan', '--data', "$fx/linux-weak.json", '--profile', 'baseline', '--format', 'console', '--no-color')
        $r.Code | Should -Be 1 -Because $r.Out
        $r.Out | Should -Match 'WC-LNX-'
    }
    It 'rejects an unknown remote transport' {
        $r = Invoke-Cli @('remote', '--transport', 'telnet', '--computers', 'x')
        $r.Code | Should -Be 2
        $r.Out | Should -Match 'transport'
    }
    It 'lists controls, profiles and apps' {
        (Invoke-Cli @('controls')).Out | Should -Match '8\.24'
        (Invoke-Cli @('profiles')).Out | Should -Match 'iso27002'
        # On macOS and Linux "apps" lists the applications for that system (from the sh engine).
        (Invoke-Cli @('apps')).Out | Should -Match $(if ($PSVersionTable.PSEdition -eq 'Desktop' -or $IsWindows) { 'adobe-reader' } else { 'chrome' })
    }
    It 'exits 1 for a non-compliant machine and writes reports' {
        $o = Join-Path $TestDrive 'r1'
        $r = Invoke-Cli @('scan', '--data', "$fx/weak.json", '--format', 'console,json,html', '--output', $o, '--name', 'x', '--no-color')
        $r.Code | Should -Be 1
        Test-Path "$o/x.html" | Should -BeTrue
        Test-Path "$o/x.json" | Should -BeTrue
        $r.Out | Should -Match 'Summary'
    }
    It 'exits 0 when --fail-on is Critical and only lower failures exist' {
        $r = Invoke-Cli @('scan', '--data', "$fx/weak.json", '--format', 'console', '-q', '--check', 'WC-ACC-002')
        $r.Code | Should -Be 1
        $r = Invoke-Cli @('scan', '--data', "$fx/weak.json", '--format', 'console', '-q', '--check', 'WC-ACC-002', '--fail-on', 'High')
        $r.Code | Should -Be 0
    }
    It 'exits 2 on usage errors' {
        (Invoke-Cli @('scan', '--profile', 'nope', '--data', "$fx/weak.json")).Code | Should -Be 2
        (Invoke-Cli @('frobnicate')).Code | Should -Be 2
    }
    It 'shows a remediation dry run without changing anything' {
        $r = Invoke-Cli @('scan', '--data', "$fx/weak.json", '--format', 'console', '-q', '--remediate')
        $r.Out | Should -Match 'Dry run'
    }
}
