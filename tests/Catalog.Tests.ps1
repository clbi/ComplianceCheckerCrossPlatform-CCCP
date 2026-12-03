# Validates the check catalogue itself: every check is well-formed and mapped to ISO/IEC 27002.
BeforeDiscovery {
    Import-Module (Join-Path (Split-Path -Parent $PSScriptRoot) 'WinCompliance.psd1') -Force
    $script:checkCases = @(Get-WCCheck | ForEach-Object { @{ Check = $_; Id = $_.id } })
}

BeforeAll {
    Import-Module (Join-Path (Split-Path -Parent $PSScriptRoot) 'WinCompliance.psd1') -Force
    $script:checks = @(Get-WCCheck)
    $script:controls = @(Get-WCControl)
    $script:controlIds = @($controls.id)
}

Describe 'ISO/IEC 27002:2022 control catalogue' {
    It 'contains all 93 controls' { $controls.Count | Should -Be 93 }
    It 'has 37 organizational, 8 people, 14 physical and 34 technological controls' {
        @($controls | Where-Object theme -EQ 'Organizational').Count | Should -Be 37
        @($controls | Where-Object theme -EQ 'People').Count | Should -Be 8
        @($controls | Where-Object theme -EQ 'Physical').Count | Should -Be 14
        @($controls | Where-Object theme -EQ 'Technological').Count | Should -Be 34
    }
    It 'gives every control an assessment type and guidance' {
        foreach ($c in $controls) {
            $c.assessment | Should -BeIn @('technical', 'partial', 'organisational')
            $c.guidance | Should -Not -BeNullOrEmpty
        }
    }
    It 'has at least one automated check for every technical or partial control' {
        $mapped = @($checks | ForEach-Object { $_.references.iso27002 }) | Select-Object -Unique
        $missing = @($controls | Where-Object { $_.assessment -ne 'organisational' -and $_.id -notin $mapped } | ForEach-Object id)
        $missing | Should -BeNullOrEmpty
    }
}

Describe 'Check catalogue' {
    It 'loads more than 200 checks' { $checks.Count | Should -BeGreaterThan 200 }
    It 'has unique ids per operating system' {
        @($checks | ForEach-Object { $c = $_; @($c.os) | ForEach-Object { "$($c.id)/$_" } } | Group-Object | Where-Object Count -GT 1).Name | Should -BeNullOrEmpty
    }

    It '<Id> is well-formed' -ForEach $checkCases {
        $Check.id | Should -Match '^WC-[A-Z]+(-[A-Za-z]+)?-\d{3}$'
        $Check.title | Should -Not -BeNullOrEmpty
        $Check.severity | Should -BeIn @('Info', 'Low', 'Medium', 'High', 'Critical')
        $Check.level | Should -BeIn @('baseline', 'high')
        $Check.category | Should -Not -BeNullOrEmpty
        $Check.description | Should -Not -BeNullOrEmpty
        $Check.rationale | Should -Not -BeNullOrEmpty
        $Check.remediation.text | Should -Not -BeNullOrEmpty
        @($Check.references.iso27002).Count | Should -BeGreaterThan 0
        foreach ($i in $Check.references.iso27002) { $i | Should -BeIn $controlIds }
        foreach ($p in @($Check.platforms)) { $p | Should -BeIn @('Client', 'Server', 'DomainController', 'Tenant') }
        if (-not $Check.script) { $Check.test.type | Should -Not -BeNullOrEmpty }
    }
}

Describe 'Profiles and applications' {
    It 'ships baseline, high and iso27002 profiles' {
        (Get-WCProfile).name | Should -Contain 'baseline'
        (Get-WCProfile).name | Should -Contain 'high'
        (Get-WCProfile).name | Should -Contain 'iso27002'
    }
    It 'defines every $param: reference in every profile' {
        $refs = (Get-ChildItem (Join-Path $PSScriptRoot '..') -Recurse -Include '*.json' -File | Where-Object FullName -NotMatch 'tests' | Get-Content -Raw |
            Select-String -Pattern '\$param:(\w+)' -AllMatches).Matches | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique
        foreach ($p in Get-WCProfile) {
            foreach ($r in $refs) { $p.parameters.Contains($r) | Should -BeTrue -Because "profile $($p.name) must define $r" }
        }
    }
    It 'gives every application module a detection rule' {
        foreach ($a in Get-WCApp) { $a.detection | Should -Not -BeNullOrEmpty -Because $a.name }
    }
    It 'ships the expected application modules' {
        $names = (Get-WCApp).name
        foreach ($n in 'edge', 'chrome', 'firefox', 'office', 'adobe-reader', 'software-lifecycle') { $names | Should -Contain $n }
    }
}

Describe 'Plugin loading' {
    It 'loads extra content roots (checks, apps, profiles)' {
        $root = Join-Path $TestDrive 'plugin'
        New-Item -ItemType Directory -Path "$root/checks", "$root/apps/demo/checks", "$root/profiles" -Force | Out-Null
        @{ id = 'WC-CUST-001'; title = 'Custom'; severity = 'Low'; description = 'd'; rationale = 'r'; remediation = 'x'
            references = @{ iso27002 = @('8.9') }; test = @{ type = 'registry'; path = 'HKLM:\SOFTWARE\Demo'; name = 'X'; expected = 1 } } |
            ConvertTo-Json -Depth 5 | Set-Content "$root/checks/custom.json"
        @{ name = 'demo'; displayName = 'Demo App'; detection = @{ type = 'registryKey'; path = 'HKLM:\SOFTWARE\Demo' } } | ConvertTo-Json -Depth 5 | Set-Content "$root/apps/demo/app.json"
        @{ defaults = @{ category = 'Demo' }; checks = @(@{ id = 'WC-DEMO-001'; title = 'Demo setting'; description = 'd'; rationale = 'r'; remediation = 'x'
                    references = @{ iso27002 = @('8.9') }; test = @{ type = 'registry'; path = 'HKLM:\SOFTWARE\Demo'; name = 'Y'; expected = 1 } }) } |
            ConvertTo-Json -Depth 6 | Set-Content "$root/apps/demo/checks/demo.json"
        @{ name = 'custom'; levels = @('baseline'); parameters = @{} } | ConvertTo-Json | Set-Content "$root/profiles/custom.json"

        $c = @(Get-WCCheck -ContentPath $root)
        $c.id | Should -Contain 'WC-CUST-001'
        ($c | Where-Object id -EQ 'WC-DEMO-001').app | Should -Be 'demo'
        (Get-WCProfile -ContentPath $root).name | Should -Contain 'custom'

        $p = New-WCMockProvider -Data @{ registry = @{ 'HKLM:\SOFTWARE\Demo' = @{ X = 1; Y = 0 } } }
        $r = Invoke-WCScan -ProfileName custom -ContentPath $root -CheckId 'WC-CUST-*', 'WC-DEMO-*' -Provider $p
        ($r.Results | Where-Object Id -EQ 'WC-CUST-001').Status | Should -Be 'Pass'
        ($r.Results | Where-Object Id -EQ 'WC-DEMO-001').Status | Should -Be 'Fail'
    }
    It 'rejects duplicate ids' {
        $root = Join-Path $TestDrive 'dup'
        New-Item -ItemType Directory -Path "$root/checks" -Force | Out-Null
        @{ id = 'WC-ACC-001'; title = 'dup'; references = @{ iso27002 = @('8.5') }; test = @{ type = 'registry'; path = 'HKLM:\X'; name = 'Y'; expected = 1 } } | ConvertTo-Json -Depth 4 | Set-Content "$root/checks/dup.json"
        { Get-WCCheck -ContentPath $root } | Should -Throw '*Duplicate check id*'
    }
    It 'rejects checks without an ISO 27002 mapping' {
        $root = Join-Path $TestDrive 'noiso'
        New-Item -ItemType Directory -Path "$root/checks" -Force | Out-Null
        @{ id = 'WC-X-001'; title = 'x'; test = @{ type = 'registry'; path = 'HKLM:\X'; name = 'Y'; expected = 1 } } | ConvertTo-Json -Depth 4 | Set-Content "$root/checks/x.json"
        { Get-WCCheck -ContentPath $root } | Should -Throw '*ISO/IEC 27002*'
    }
    It 'expands matrix checks' {
        @(Get-WCCheck | Where-Object id -Like 'WC-OFF-*-001').Count | Should -Be 3
        (Get-WCCheck | Where-Object id -EQ 'WC-OFF-Excel-001').test.path | Should -Match '\\excel\\Security$'
    }
}
