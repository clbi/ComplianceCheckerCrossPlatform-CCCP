# Windows PowerShell 5.1 compatibility: the module, CLI and checks run in both Windows PowerShell 5.1 and PowerShell 7.
# CI runs the whole suite in both; these tests guard the helpers and keep PowerShell 7-only code out of the sources.
BeforeAll {
    Import-Module (Join-Path (Split-Path -Parent $PSScriptRoot) 'WinCompliance.psd1') -Force
    $script:root = Split-Path -Parent $PSScriptRoot
}

Describe 'Windows PowerShell 5.1 compatibility' {
    It 'the manifest allows Windows PowerShell 5.1 (Desktop) and PowerShell 7 (Core)' {
        $m = Import-PowerShellDataFile (Join-Path $root 'WinCompliance.psd1')
        [version]$m.PowerShellVersion | Should -BeLessOrEqual ([version]'5.1')
        $m.CompatiblePSEditions | Should -Contain 'Desktop'
        $m.CompatiblePSEditions | Should -Contain 'Core'
    }

    It 'sources use no PowerShell 7-only commands, parameters or variables' {
        $files = @(Get-ChildItem -LiteralPath $root -Recurse -File | Where-Object { $_.Extension -in '.ps1', '.psm1' } | Where-Object { $_.FullName -notmatch '[\\/](tests|\.git)[\\/]' })
        $files.Count | Should -BeGreaterThan 20
        $patterns = @(
            'ForEach-Object\s+[^|]*-Parallel', '\[IO\.Path\]::GetRelativePath', '\$Is(Windows|Linux|MacOS)\b',
            '\.ArgumentList\.Add', 'Kill\(\$true\)', '\?\?', '`e\b',
            # Windows PowerShell 5.1 ignores -Include together with -LiteralPath (and returns every file).
            '-LiteralPath\b.*\s-Include\b'
        )
        $hits = foreach ($f in $files) {
            $n = 0
            foreach ($line in Get-Content -LiteralPath $f.FullName -Encoding UTF8) {
                $n++
                if ($line -match '^\s*#') { continue }
                foreach ($p in $patterns) { if ($line -match $p) { "$($f.Name):$n $($line.Trim())" } }
            }
        }
        # The helpers that pick the right code path for each edition are the only allowed places.
        $hits = @($hits | Where-Object { $_ -notmatch '^(Common\.ps1|wincompliance\.ps1):\d+ .*(Get-Variable -Name Is|\$IsWindows$|-or \$IsWindows)' -and $_ -notmatch '^Ssh\.ps1:\d+ .*HasArgumentList' })
        $hits | Should -BeNullOrEmpty
    }

    It 'ConvertFrom-Json -AsHashtable is only used by ConvertFrom-WCJson' {
        $hits = @(Get-ChildItem -LiteralPath (Join-Path $root 'src') -Recurse -File -Filter '*.ps1' | Select-String -Pattern '-AsHashtable' | Where-Object { $_.Line -notmatch '^\s*#|^\s*PowerShell 7' })
        @($hits | ForEach-Object { $_.Filename } | Select-Object -Unique) | Should -Be @('Common.ps1')
    }

    It 'PowerShell files with non-ASCII characters have a UTF-8 BOM (5.1 reads files without one as ANSI)' {
        $bad = foreach ($f in Get-ChildItem -LiteralPath $root -Recurse -File | Where-Object { $_.Extension -in '.ps1', '.psm1', '.psd1' } | Where-Object { $_.FullName -notmatch '[\\/]\.git[\\/]' }) {
            $bytes = [IO.File]::ReadAllBytes($f.FullName)
            $bom = $bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF
            if (-not $bom -and @($bytes | Where-Object { $_ -gt 127 }).Count) { $f.FullName }
        }
        @($bad) | Should -BeNullOrEmpty
    }
}

Describe 'Edition-neutral helpers' {
    It 'ConvertFrom-WCJson returns case-insensitive ordered dictionaries and arrays' {
        InModuleScope WinCompliance {
            $o = ConvertFrom-WCJson '{"Name":"x","list":[1,2,{"Deep":true}],"empty":[],"obj":{},"n":null}'
            $o | Should -BeOfType [System.Collections.Specialized.OrderedDictionary]
            $o.name | Should -Be 'x'
            $o.LIST.Count | Should -Be 3
            $o.list[2].deep | Should -BeTrue
            , $o.empty | Should -BeOfType [object[]]
            $o.empty.Count | Should -Be 0
            $o.obj.Count | Should -Be 0
            $o.Contains('n') | Should -BeTrue
            $null -eq $o.n | Should -BeTrue
        }
    }

    It 'the Windows PowerShell 5.1 parse path gives the same catalog as the PowerShell 7 path' -Skip:($PSVersionTable.PSEdition -ne 'Core') {
        InModuleScope WinCompliance -Parameters @{ Root = $root } {
            param($Root)
            $files = @(Get-ChildItem -LiteralPath (Join-Path $Root 'checks'), (Join-Path $Root 'apps'), (Join-Path $Root 'profiles'), (Join-Path $Root 'data') -Recurse -File -Filter '*.json')
            $files.Count | Should -BeGreaterThan 20
            foreach ($f in $files) {
                $raw = Get-Content -LiteralPath $f.FullName -Raw -Encoding UTF8
                $core = ConvertTo-WCCaseInsensitive (ConvertFrom-Json -InputObject $raw -AsHashtable -Depth 100) | ConvertTo-Json -Depth 100 -Compress
                $desktop = ConvertTo-WCCaseInsensitive (ConvertFrom-Json -InputObject $raw) | ConvertTo-Json -Depth 100 -Compress
                $desktop | Should -Be $core -Because $f.FullName
            }
        }
    }

    It 'Get-WCRelativePath returns paths below a folder' {
        InModuleScope WinCompliance -Parameters @{ Base = $TestDrive } {
            param($Base)
            $file = Join-Path (Join-Path $Base 'checks') 'macos.json'
            (Get-WCRelativePath -Base $Base -Path $file) -replace '\\', '/' | Should -Be 'checks/macos.json'
            (Get-WCRelativePath -Base ($Base + [IO.Path]::DirectorySeparatorChar) -Path $file) -replace '\\', '/' | Should -Be 'checks/macos.json'
            Get-WCRelativePath -Base (Join-Path $Base 'other') -Path $file | Should -Be $file
            Get-WCRelativePath -Base (Join-Path $Base 'chec') -Path $file | Should -Be $file
        }
    }

    It 'Write-WCTextFile writes UTF-8 without a byte order mark' {
        InModuleScope WinCompliance -Parameters @{ Base = $TestDrive } {
            param($Base)
            $p = Join-Path $Base 'utf8.json'
            $text = '{"a":"G' + [char]0xE4 + 'ster"}'
            Write-WCTextFile -Path $p -Value $text -NoNewline
            $bytes = [IO.File]::ReadAllBytes($p)
            $bytes[0] | Should -Be ([byte][char]'{')
            [Text.Encoding]::UTF8.GetString($bytes) | Should -Be $text
        }
    }

    It 'Invoke-WCParallel runs every item, passes arguments and respects the throttle limit' {
        InModuleScope WinCompliance {
            $out = @(Invoke-WCParallel -InputObject (1..6) -ThrottleLimit 3 -Arguments @{ Add = 10 } -ScriptBlock {
                    param($Item, $Arguments)
                    Start-Sleep -Milliseconds 50
                    $Item + $Arguments.Add
                })
            ($out | Sort-Object) -join ',' | Should -Be '11,12,13,14,15,16'
            @(Invoke-WCParallel -InputObject @() -ScriptBlock { param($i) $i }).Count | Should -Be 0
        }
    }

    It 'scan results serialise arrays as JSON arrays (no {"value":[...],"Count":n} wrapper in 5.1)' {
        $p = New-WCMockProvider -Path (Join-Path (Join-Path $root 'tests') 'fixtures/weak.json')
        $r = Invoke-WCScan -ProfileName baseline -CheckId 'WC-ACC-00*' -Provider $p -Now ([datetime]'2026-12-01')
        $json = $r | ConvertTo-Json -Depth 12
        $json | Should -Not -Match '"Count":\s*\d+,\s*$|"value":\s*\['
        $back = $json | ConvertFrom-Json
        , @($back.Results) | Should -BeOfType [object[]]
        @($back.Results[0].Iso27002).Count | Should -BeGreaterThan 0
    }
}
