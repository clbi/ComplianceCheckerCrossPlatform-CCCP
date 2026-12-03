BeforeAll {
    Import-Module (Join-Path (Split-Path -Parent $PSScriptRoot) 'WinCompliance.psd1') -Force
    $script:result = Invoke-WCScan -Provider (New-WCMockProvider -Path (Join-Path $PSScriptRoot 'fixtures/weak.json')) -Now ([datetime]'2026-12-01')
    $script:out = Join-Path $TestDrive 'reports'
    $script:files = @(Export-WCReport -ScanResult $result -Format json, csv, html, sarif -OutputDirectory $out -BaseName 'r')
}

Describe 'Report formats' {
    It 'writes one file per format' {
        $files.Count | Should -Be 4
        foreach ($e in 'json', 'csv', 'html', 'sarif') { Test-Path (Join-Path $out "r.$e") | Should -BeTrue }
    }
    It 'JSON round-trips the results' {
        $j = Get-Content (Join-Path $out 'r.json') -Raw | ConvertFrom-Json
        @($j.Results).Count | Should -Be @($result.Results).Count
        $j.Summary.ByStatus.Fail | Should -Be $result.Summary.ByStatus.Fail
    }
    It 'CSV has one row per result' {
        $c = Import-Csv (Join-Path $out 'r.csv')
        @($c).Count | Should -Be @($result.Results).Count
        $c[0].PSObject.Properties.Name | Should -Contain 'Iso27002'
    }
    It 'SARIF is version 2.1.0 with failed checks as results' {
        $s = Get-Content (Join-Path $out 'r.sarif') -Raw | ConvertFrom-Json
        $s.version | Should -Be '2.1.0'
        $s.runs[0].tool.driver.name | Should -Be 'WinCompliance'
        @($s.runs[0].results).Count | Should -Be $result.Summary.ByStatus.Fail
        @($s.runs[0].results)[0].level | Should -BeIn 'error', 'warning', 'note'
        foreach ($r in $s.runs[0].results) { $s.runs[0].tool.driver.rules.id | Should -Contain $r.ruleId }
    }
    It 'HTML is a single self-contained file with embedded data' {
        $h = Get-Content (Join-Path $out 'r.html') -Raw
        $h | Should -Match 'const DATA = \{'
        $h | Should -Not -Match '__WC_DATA__'
        $h | Should -Not -Match '<script[^>]+src='
        $h | Should -Not -Match '<link[^>]+href=.http'
        ([regex]::Matches($h, '</script>')).Count | Should -Be 1
    }
    It 'HTML escapes closing script tags inside data' {
        $evil = $result | ConvertTo-Json -Depth 12 | ConvertFrom-Json
        $evil.Results[0].Message = '</script><script>alert(1)</script>'
        Export-WCReport -ScanResult $evil -Format html -OutputDirectory $out -BaseName 'evil' | Out-Null
        $h = Get-Content (Join-Path $out 'evil.html') -Raw
        ([regex]::Matches($h, '</script>')).Count | Should -Be 1
    }
    It 'rejects unknown formats' {
        { Export-WCReport -ScanResult $result -Format pdf -OutputDirectory $out } | Should -Throw '*Unknown report format*'
    }
    It 'writes a console report without errors' {
        { Write-WCConsoleReport -ScanResult $result -NoColor 6>$null } | Should -Not -Throw
    }
}
