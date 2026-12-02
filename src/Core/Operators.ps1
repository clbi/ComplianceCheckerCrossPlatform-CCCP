# Comparison operators used by data-driven checks.

function ConvertTo-WCNumber {
    param($Value)
    if ($null -eq $Value -or $Value -is [bool]) { return $null }
    if ($Value -is [byte] -or $Value -is [int16] -or $Value -is [uint16] -or $Value -is [int] -or $Value -is [uint32] -or
        $Value -is [long] -or $Value -is [uint64] -or $Value -is [single] -or $Value -is [double] -or $Value -is [decimal]) {
        return [double]$Value
    }
    if ($Value -is [string]) {
        $s = $Value.Trim()
        $d = 0.0
        if ($s -match '^0x[0-9a-f]+$') { return [double][Convert]::ToInt64($s.Substring(2), 16) }
        if ([double]::TryParse($s, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$d)) { return $d }
    }
    return $null
}

function ConvertTo-WCBool {
    param($Value)
    if ($Value -is [bool]) { return $Value }
    if ($Value -is [string]) {
        if ($Value -match '^\s*(true|yes|on|enabled)\s*$') { return $true }
        if ($Value -match '^\s*(false|no|off|disabled)\s*$') { return $false }
    }
    $n = ConvertTo-WCNumber $Value
    if ($null -ne $n) { return ($n -ne 0) }
    return $null
}

function ConvertTo-WCVersion {
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [version]) { return $Value }
    $s = ([string]$Value).Trim() -replace '[^0-9\.].*$', ''
    $parts = @($s.Split('.', [StringSplitOptions]::RemoveEmptyEntries) | Select-Object -First 4)
    if ($parts.Count -eq 0) { return $null }
    while ($parts.Count -lt 2) { $parts += '0' }
    try { return [version]($parts -join '.') } catch { return $null }
}

function ConvertTo-WCFileMode {
    <# "0644" / "644" / "-rw-r--r--" / 420 -> integer permission bits, $null when not a mode. #>
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [int] -or $Value -is [long]) { return [int]$Value }
    $s = ([string]$Value).Trim()
    if ($s -match '^[0-7]{3,4}$') { return [Convert]::ToInt32($s, 8) }
    if ($s -match '^[-dlcbps]?([-r][-w][-xsS][-r][-w][-xsS][-r][-w][-xtT])$') {
        $m = $Matches[1]; $v = 0
        $bits = 256, 128, 64, 32, 16, 8, 4, 2, 1
        for ($i = 0; $i -lt 9; $i++) { if ([string]$m[$i] -cnotin '-', 'S', 'T') { $v = $v -bor $bits[$i] } }
        if ($m[2] -in 's', 'S') { $v = $v -bor 2048 }
        if ($m[5] -in 's', 'S') { $v = $v -bor 1024 }
        if ($m[8] -in 't', 'T') { $v = $v -bor 512 }
        return $v
    }
    return $null
}

function Compare-WCScalar {
    <#
    .SYNOPSIS
    Compares two scalars. Numbers numerically, booleans as booleans, everything else as
    case-insensitive strings. Returns <0, 0, >0.
    #>
    param($Left, $Right)
    if ($Left -is [bool] -or $Right -is [bool]) {
        $bl = ConvertTo-WCBool $Left; $br = ConvertTo-WCBool $Right
        if ($null -ne $bl -and $null -ne $br) { return ([int]$bl) - ([int]$br) }
    }
    $nl = ConvertTo-WCNumber $Left; $nr = ConvertTo-WCNumber $Right
    if ($null -ne $nl -and $null -ne $nr) { return $nl.CompareTo($nr) }
    return [string]::Compare([string]$Left, [string]$Right, [StringComparison]::OrdinalIgnoreCase)
}

function Test-WCOperator {
    <#
    .SYNOPSIS
    Evaluates "<Actual> <Operator> <Expected>".
    .DESCRIPTION
    Supported operators: eq, ne, gt, ge, lt, le, in, notIn, between, contains, notContains,
    subsetOf, match, notMatch, empty, notEmpty, exists, notExists, versionLt, versionLe,
    versionGt, versionGe, modeMax (file mode no looser than Expected).
    #>
    param($Actual, [Parameter(Mandatory)][string]$Operator, $Expected)
    switch ($Operator.ToLowerInvariant()) {
        'eq' { return (Compare-WCScalar $Actual $Expected) -eq 0 }
        'ne' { return (Compare-WCScalar $Actual $Expected) -ne 0 }
        'gt' { return (Compare-WCScalar $Actual $Expected) -gt 0 }
        'ge' { return (Compare-WCScalar $Actual $Expected) -ge 0 }
        'lt' { return (Compare-WCScalar $Actual $Expected) -lt 0 }
        'le' { return (Compare-WCScalar $Actual $Expected) -le 0 }
        'in' {
            foreach ($e in @($Expected)) { if ((Compare-WCScalar $Actual $e) -eq 0) { return $true } }
            return $false
        }
        'notin' { return -not (Test-WCOperator -Actual $Actual -Operator 'in' -Expected $Expected) }
        'between' {
            $e = @($Expected)
            if ($e.Count -ne 2) { throw "Operator 'between' needs [min, max]." }
            return ((Compare-WCScalar $Actual $e[0]) -ge 0) -and ((Compare-WCScalar $Actual $e[1]) -le 0)
        }
        'contains' {
            $act = @($Actual)
            foreach ($e in @($Expected)) {
                $found = $false
                foreach ($a in $act) { if ((Compare-WCScalar $a $e) -eq 0) { $found = $true; break } }
                if (-not $found) { return $false }
            }
            return $true
        }
        'notcontains' {
            $act = @($Actual)
            foreach ($e in @($Expected)) {
                foreach ($a in $act) { if ((Compare-WCScalar $a $e) -eq 0) { return $false } }
            }
            return $true
        }
        'subsetof' {
            foreach ($a in @($Actual)) {
                if (-not (Test-WCOperator -Actual $a -Operator 'in' -Expected $Expected)) { return $false }
            }
            return $true
        }
        'match' { return ([string]$Actual) -match [string]$Expected }
        'notmatch' { return ([string]$Actual) -notmatch [string]$Expected }
        'empty' {
            if ($null -eq $Actual) { return $true }
            $arr = @($Actual)
            if ($arr.Count -eq 0) { return $true }
            if ($arr.Count -eq 1 -and $arr[0] -is [string] -and [string]::IsNullOrWhiteSpace($arr[0])) { return $true }
            return $false
        }
        'notempty' { return -not (Test-WCOperator -Actual $Actual -Operator 'empty' -Expected $null) }
        'exists' { return $null -ne $Actual }
        'notexists' { return $null -eq $Actual }
        { $_ -in 'versionlt', 'versionle', 'versiongt', 'versionge', 'versioneq' } {
            $va = ConvertTo-WCVersion $Actual; $ve = ConvertTo-WCVersion $Expected
            if ($null -eq $va -or $null -eq $ve) { return $false }
            $c = $va.CompareTo($ve)
            switch ($_) {
                'versionlt' { return $c -lt 0 }
                'versionle' { return $c -le 0 }
                'versiongt' { return $c -gt 0 }
                'versionge' { return $c -ge 0 }
                'versioneq' { return $c -eq 0 }
            }
        }
        'modemax' {
            # Unix permissions: Actual (octal, e.g. "0644") grants nothing beyond Expected (e.g. "0640").
            $a = ConvertTo-WCFileMode $Actual; $e = ConvertTo-WCFileMode $Expected
            if ($null -eq $a -or $null -eq $e) { return $false }
            return (($a -band (-bnot $e)) -band 0xFFF) -eq 0
        }
        default { throw "Unknown operator '$Operator'." }
    }
}

function Resolve-WCComparison {
    <#
    .SYNOPSIS
    Shared logic for "read a value, compare it, handle missing values".
    .PARAMETER Test
    Test definition. Uses 'operator' (default eq), 'expected' and 'onMissing'
    (fail | pass | notApplicable | error, default fail).
    #>
    param($Actual, [System.Collections.IDictionary]$Test, $Context, [string]$Subject)
    $operator = if ($Test.operator) { [string]$Test.operator } else { 'eq' }
    $expected = Resolve-WCParameter $Test.expected $Context
    $expectedText = Format-WCExpected -Operator $operator -Expected $expected
    $isMissing = ($null -eq $Actual) -or ($Actual -is [string] -and $Actual -eq '' -and $Test.emptyIsMissing)
    if ($isMissing -and $operator -notin 'exists', 'notExists', 'empty', 'notEmpty') {
        $onMissing = if ($Test.onMissing) { ([string]$Test.onMissing).ToLowerInvariant() } else { 'fail' }
        $status = switch ($onMissing) { 'pass' { 'Pass' } 'notapplicable' { 'NotApplicable' } 'error' { 'Error' } default { 'Fail' } }
        $msg = if ($Test.missingMessage) { [string]$Test.missingMessage } else { "$Subject is not configured" }
        if ($status -eq 'Pass') { $msg += ' (the default is compliant)' }
        return New-WCTestResult -Status $status -Actual $null -Expected $expectedText -Message $msg
    }
    $ok = Test-WCOperator -Actual $Actual -Operator $operator -Expected $expected
    $status = if ($ok) { 'Pass' } else { 'Fail' }
    return New-WCTestResult -Status $status -Actual $Actual -Expected $expectedText -Message "$Subject = $(Format-WCValue $Actual)"
}
