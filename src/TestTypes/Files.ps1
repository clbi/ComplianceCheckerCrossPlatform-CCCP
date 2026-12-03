# Test types that read configuration files: configValue, fileLine, xmlValue, jsonValue
#
# They read through $Provider.ResolvePath (wildcards) and $Provider.GetFileContent only, so they work the same
# against the live system and against machine descriptions (--data / the Pester tests). macOS and Linux have
# their own implementation of configValue, fileLine and jsonValue in unix/lib/types.awk with the same fields.

function Resolve-WCFilePath {
    <#
    .SYNOPSIS
    Expands "path" and "paths" (wildcards allowed in any segment, environment variables like %ProgramFiles%).
    #>
    param($Test, $Provider)
    $seen = @{}
    foreach ($p in @(@($Test.path) + @($Test.paths) | Where-Object { $_ })) {
        $p = [string]$p
        $list = if ($p -match '[*?]') { @($Provider.ResolvePath($p)) } else { @($p) }
        foreach ($x in $list) { if ($x -and -not $seen.ContainsKey($x)) { $seen[$x] = $true; $x } }
    }
}

function Get-WCFileSubject {
    param($Test, [string[]]$Files)
    $s = (@($Files) | Select-Object -First 3) -join ', '
    if (-not $s) { $s = (@($Test.path) + @($Test.paths) | Where-Object { $_ }) -join ', ' }
    return $s
}

function Get-WCConfigValue {
    <#
    .SYNOPSIS
    Reads "key value" / "key = value" settings from config file lines (last match wins, like most daemons).
    With -Section only lines inside that INI section ([name]) count.
    #>
    param([string[]]$Lines, [Parameter(Mandatory)][string]$Key, [string]$Separator, [string]$Section)
    $value = $null
    $sep = if ($Separator) { '\s*' + [regex]::Escape($Separator) + '\s*' } else { '(\s*=\s*|\s+)' }
    $rx = '^\s*' + [regex]::Escape($Key) + $sep + '(?<v>.*?)\s*$'
    $inSection = -not $Section
    foreach ($l in $Lines) {
        if ($l -match '^\s*[#;]') { continue }
        if ($Section -and $l -match '^\s*\[(?<s>[^\]]+)\]') { $inSection = ($Matches.s.Trim() -eq $Section); continue }
        if (-not $inSection) { continue }
        if ($l -match $rx) { $value = $Matches.v -replace '\s+#.*$', '' }
    }
    if ($null -ne $value -and $value.Length -ge 2 -and $value[0] -eq '"' -and $value[$value.Length - 1] -eq '"') { $value = $value.Substring(1, $value.Length - 2) }
    return $value
}

function Get-WCMissingStatus {
    param($Test, [string]$Default)
    $m = if ($Test.onMissing) { ([string]$Test.onMissing).ToLowerInvariant() } else { $Default }
    switch ($m) { 'pass' { 'Pass' } 'notapplicable' { 'NotApplicable' } 'error' { 'Error' } default { 'Fail' } }
}

function Invoke-WCTestType_configValue {
    <#
    A setting in one or more configuration files ("key value" or "key = value"; the last occurrence wins).
    { "type": "configValue", "path": "%ProgramData%\\ssh\\sshd_config", "key": "PasswordAuthentication", "expected": "no" }
    "paths": [...] reads several files in order (later files override); wildcards are allowed.
    "separator": "=" forces a separator; "section": "mysqld" only reads that INI section.
    A missing file counts as "not configured" (onMissing, default fail).
    #>
    param([System.Collections.IDictionary]$Test, $Provider, $Context)
    $value = $null; $from = $null
    foreach ($p in @(Resolve-WCFilePath $Test $Provider)) {
        $lines = $Provider.GetFileContent($p)
        if ($null -eq $lines) { continue }
        $v = Get-WCConfigValue -Lines $lines -Key ([string]$Test.key) -Separator ([string]$Test.separator) -Section ([string]$Test.section)
        if ($null -ne $v) { $value = $v; $from = $p }
    }
    $r = Resolve-WCComparison -Actual $value -Test $Test -Context $Context -Subject "$(if ($Test.section) { "[$($Test.section)] " })$($Test.key)"
    if ($from) { $r.Message = "$($r.Message) ($from)" }
    $r
}

function Invoke-WCTestType_fileLine {
    <#
    Whether a (non-comment) line matching a regex exists in a file.
    { "type": "fileLine", "path": "...\\nginx.conf", "pattern": "^\\s*server_tokens\\s+off", "expected": true }
    expected false = no such line may exist. onMissing (file absent): default fail when expected=true, pass otherwise.
    #>
    param([System.Collections.IDictionary]$Test, $Provider, $Context)
    $want = if ($Test.Contains('expected')) { [bool](ConvertTo-WCBool $Test.expected) } else { $true }
    $files = @(Resolve-WCFilePath $Test $Provider)
    $hits = [System.Collections.Generic.List[string]]::new()
    $found = 0
    foreach ($p in $files) {
        $lines = $Provider.GetFileContent($p)
        if ($null -eq $lines) { continue }
        $found++
        foreach ($l in $lines) {
            if ($l -match '^\s*#' -and -not $Test.includeComments) { continue }
            if ($l -match [string]$Test.pattern) { $hits.Add("$(Split-Path -Leaf $p): $($l.Trim())") }
        }
    }
    $subject = Get-WCFileSubject $Test $files
    $exp = if ($want) { "a line matching /$($Test.pattern)/" } else { "no line matching /$($Test.pattern)/" }
    if ($found -eq 0) {
        return New-WCTestResult -Status (Get-WCMissingStatus $Test $(if ($want) { 'fail' } else { 'pass' })) -Actual '(file not found)' -Expected $exp -Message "$subject not found"
    }
    $has = $hits.Count -gt 0
    New-WCTestResult -Status $(if ($has -eq $want) { 'Pass' } else { 'Fail' }) -Actual $(if ($has) { @($hits | Select-Object -First 5) } else { '(no matching line)' }) `
        -Expected $exp -Message $(if ($has) { "$($hits.Count) matching line(s) in $subject" } else { "No line matching /$($Test.pattern)/ in $subject" })
}

function Invoke-WCTestType_xmlValue {
    <#
    A value in an XML configuration file (IIS applicationHost.config, web.config, Tomcat server.xml ...), selected
    with XPath 1.0.
    { "type": "xmlValue", "path": "%windir%\\System32\\inetsrv\\config\\applicationHost.config",
      "xpath": "/configuration/system.webServer/directoryBrowse/@enabled", "operator": "ne", "expected": true, "onMissing": "pass" }
    "property": "Count" compares the number of matching nodes instead of the first node's value. A missing file
    follows onMissing (default fail); an attribute or element that is not there is "not configured".
    #>
    param([System.Collections.IDictionary]$Test, $Provider, $Context)
    $files = @(Resolve-WCFilePath $Test $Provider)
    $countMode = ([string]$Test.property) -eq 'Count'
    $subject = "$(Get-WCFileSubject $Test $files) $($Test.xpath)"
    $value = $null; $count = 0; $found = 0
    foreach ($p in $files) {
        $lines = $Provider.GetFileContent($p)
        if ($null -eq $lines) { continue }
        $found++
        $doc = New-Object System.Xml.XmlDocument
        $doc.XmlResolver = $null
        try { $doc.LoadXml(($lines -join "`n")) }
        catch { return New-WCTestResult -Status Error -Message "Invalid XML in $($p): $($_.Exception.Message)" }
        $nodes = $doc.SelectNodes([string]$Test.xpath)
        $count += $nodes.Count
        if ($nodes.Count -gt 0) {
            $n = $nodes[0]
            $value = if ($n -is [System.Xml.XmlAttribute]) { $n.Value } else { $n.InnerText }
        }
    }
    if ($found -eq 0) {
        $t = [ordered]@{} + $Test
        if (-not $t.missingMessage) { $t.missingMessage = "$(Get-WCFileSubject $Test $files) not found" }
        return Resolve-WCComparison -Actual $null -Test $t -Context $Context -Subject $subject
    }
    if ($countMode) { return Resolve-WCComparison -Actual $count -Test $Test -Context $Context -Subject "Nodes matching $subject" }
    Resolve-WCComparison -Actual $value -Test $Test -Context $Context -Subject $subject
}

function Invoke-WCTestType_jsonValue {
    <#
    A value in a JSON configuration file (Docker daemon.json, Grafana provisioning ...).
    { "type": "jsonValue", "path": "/etc/docker/daemon.json", "name": "icc", "expected": false }
    "name" walks nested objects with "/" ("log-opts/max-size"). With several files the last one that sets the
    value wins. A missing file or value is "not configured" (onMissing).
    #>
    param([System.Collections.IDictionary]$Test, $Provider, $Context)
    $value = $null; $from = $null
    foreach ($p in @(Resolve-WCFilePath $Test $Provider)) {
        $lines = $Provider.GetFileContent($p)
        if ($null -eq $lines) { continue }
        try { $doc = ConvertFrom-WCJson -Json ($lines -join "`n") }
        catch { return New-WCTestResult -Status Error -Message "Invalid JSON in $($p): $($_.Exception.Message)" }
        $cur = $doc
        foreach ($seg in ([string]$Test.name).Split('/')) { if ($null -eq $cur) { break }; $cur = Get-WCValue $cur $seg }
        if ($null -ne $cur) { $value = $cur; $from = $p }
    }
    $r = Resolve-WCComparison -Actual $value -Test $Test -Context $Context -Subject "$($Test.name)"
    if ($from) { $r.Message = "$($r.Message) ($from)" }
    $r
}
