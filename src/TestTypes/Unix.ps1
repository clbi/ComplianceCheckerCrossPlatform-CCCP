# Test types for macOS and Linux:
#   sysctl, configValue, fileLine, filePermission, kernelModule, mount, sshd, preference, browserPolicy,
#   command, package
# They read through the provider (New-WCLinuxProvider / New-WCMacProvider / New-WCMockProvider) only.

function Resolve-WCUnixPath {
    <#
    .SYNOPSIS
    Expands "path", "paths" and a wildcard in the last path segment (e.g. /etc/ssh/sshd_config.d/*.conf).
    #>
    param($Test, $Provider)
    $list = @(@($Test.path) + @($Test.paths) | Where-Object { $_ })
    foreach ($p in $list) {
        $p = [string]$p
        $leaf = Split-Path -Leaf $p
        if ($leaf -match '[*?\[]') {
            $dir = (Split-Path -Parent $p) -replace '\\', '/'
            foreach ($n in @($Provider.GetDirectoryEntries($dir))) { if ($n -like $leaf) { "$dir/$n" } }
        }
        else { $p }
    }
}

function Invoke-WCTestType_sysctl {
    <#
    Kernel parameter (Linux: /proc/sys, macOS: sysctl -n).
    { "type": "sysctl", "name": "kernel.randomize_va_space", "expected": 2 }
    #>
    param([System.Collections.IDictionary]$Test, $Provider, $Context)
    $v = $Provider.GetSysctl([string]$Test.name)
    Resolve-WCComparison -Actual $v -Test $Test -Context $Context -Subject "sysctl $($Test.name)"
}

function Invoke-WCTestType_configValue {
    <#
    A setting in one or more configuration files ("key value" or "key = value"; the last occurrence wins).
    { "type": "configValue", "path": "/etc/login.defs", "key": "PASS_MAX_DAYS", "operator": "le", "expected": 365 }
    "paths": [...] reads several files in order (later files override), wildcards allowed in the file name.
    "separator": "=" forces a separator; "onMissing" as usual (file missing counts as "not configured").
    #>
    param([System.Collections.IDictionary]$Test, $Provider, $Context)
    $value = $null; $from = $null
    foreach ($p in @(Resolve-WCUnixPath $Test $Provider)) {
        $lines = $Provider.GetFileContent($p)
        if ($null -eq $lines) { continue }
        $v = Get-WCConfigValue -Lines $lines -Key ([string]$Test.key) -Separator ([string]$Test.separator)
        if ($null -ne $v) { $value = $v; $from = $p }
    }
    $r = Resolve-WCComparison -Actual $value -Test $Test -Context $Context -Subject "$($Test.key)"
    if ($from) { $r.Message = "$($r.Message) ($from)" }
    $r
}

function Invoke-WCTestType_fileLine {
    <#
    Whether a (non-comment) line matching a regex exists in a file.
    { "type": "fileLine", "path": "/etc/pam.d/common-password", "pattern": "pam_pwquality\\.so", "expected": true }
    expected false = no such line may exist. onMissing (file absent): default fail when expected=true, pass otherwise.
    #>
    param([System.Collections.IDictionary]$Test, $Provider, $Context)
    $want = if ($Test.Contains('expected')) { [bool](ConvertTo-WCBool $Test.expected) } else { $true }
    $files = @(Resolve-WCUnixPath $Test $Provider)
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
    $subject = ($files | Select-Object -First 3) -join ', '
    if (-not $subject) { $subject = (@($Test.path) + @($Test.paths) | Where-Object { $_ }) -join ', ' }
    if ($found -eq 0) {
        $onMissing = if ($Test.onMissing) { ([string]$Test.onMissing).ToLowerInvariant() } elseif ($want) { 'fail' } else { 'pass' }
        $status = switch ($onMissing) { 'pass' { 'Pass' } 'notapplicable' { 'NotApplicable' } 'error' { 'Error' } default { 'Fail' } }
        return New-WCTestResult -Status $status -Actual '(file not found)' -Expected $(if ($want) { "a line matching /$($Test.pattern)/" } else { "no line matching /$($Test.pattern)/" }) -Message "$subject not found"
    }
    $has = $hits.Count -gt 0
    New-WCTestResult -Status $(if ($has -eq $want) { 'Pass' } else { 'Fail' }) -Actual $(if ($has) { @($hits | Select-Object -First 5) } else { '(no matching line)' }) `
        -Expected $(if ($want) { "a line matching /$($Test.pattern)/" } else { "no line matching /$($Test.pattern)/" }) `
        -Message $(if ($has) { "$($hits.Count) matching line(s) in $subject" } else { "No line matching /$($Test.pattern)/ in $subject" })
}

function Invoke-WCTestType_filePermission {
    <#
    Owner, group and permission bits of a file or directory.
    { "type": "filePermission", "path": "/etc/shadow", "maxMode": "0640", "owner": "root", "group": ["root","shadow"] }
    A missing file is NotApplicable unless "onMissing" says otherwise. Wildcards in the file name check every match.
    #>
    param([System.Collections.IDictionary]$Test, $Provider, $Context)
    $paths = @(Resolve-WCUnixPath $Test $Provider)
    $results = foreach ($p in $paths) {
        $i = $Provider.GetFileInfo($p)
        if (-not $i -or (Get-WCValue $i 'Exists') -eq $false) { continue }
        $problems = @()
        $mode = Get-WCValue $i 'Mode'; $owner = Get-WCValue $i 'Owner'; $group = Get-WCValue $i 'Group'
        if ($Test.maxMode -and -not (Test-WCOperator -Actual $mode -Operator 'modeMax' -Expected $Test.maxMode)) { $problems += "mode $mode (max $($Test.maxMode))" }
        if ($Test.owner -and -not (Test-WCOperator -Actual $owner -Operator 'in' -Expected @($Test.owner))) { $problems += "owner $owner" }
        if ($Test.group -and -not (Test-WCOperator -Actual $group -Operator 'in' -Expected @($Test.group))) { $problems += "group $group" }
        [pscustomobject]@{ Path = $p; Ok = ($problems.Count -eq 0); Text = "$p $mode $owner`:$group"; Problems = $problems }
    }
    $results = @($results)
    $expected = (@($(if ($Test.maxMode) { "mode <= $($Test.maxMode)" }), $(if ($Test.owner) { "owner $(@($Test.owner) -join '|')" }), $(if ($Test.group) { "group $(@($Test.group) -join '|')" })) | Where-Object { $_ }) -join ', '
    if ($results.Count -eq 0) {
        $onMissing = if ($Test.onMissing) { ([string]$Test.onMissing).ToLowerInvariant() } else { 'notapplicable' }
        $status = switch ($onMissing) { 'pass' { 'Pass' } 'fail' { 'Fail' } 'error' { 'Error' } default { 'NotApplicable' } }
        return New-WCTestResult -Status $status -Actual '(not found)' -Expected $expected -Message "$((@($Test.path) + @($Test.paths) | Where-Object { $_ }) -join ', ') does not exist"
    }
    $bad = @($results | Where-Object { -not $_.Ok })
    New-WCTestResult -Status $(if ($bad.Count) { 'Fail' } else { 'Pass' }) -Actual @($results.Text) -Expected $expected `
        -Message $(if ($bad.Count) { ($bad | ForEach-Object { "$($_.Path): $($_.Problems -join ', ')" }) -join '; ' } else { "$($results.Count) path(s) compliant" })
}

function Invoke-WCTestType_kernelModule {
    <#
    Linux kernel module that must not be loadable ("install <name> /bin/false" in modprobe.d) and is not loaded.
    { "type": "kernelModule", "name": "cramfs" }
    #>
    param([System.Collections.IDictionary]$Test, $Provider, $Context)
    $m = $Provider.GetKernelModule([string]$Test.name)
    $loaded = [bool](Get-WCValue $m 'Loaded'); $available = [bool](Get-WCValue $m 'Available')
    $disabled = [bool](Get-WCValue $m 'InstallDisabled'); $builtin = [bool](Get-WCValue $m 'BuiltIn')
    $state = if ($loaded) { 'loaded' } elseif ($builtin) { 'built into the kernel' } elseif (-not $available) { 'not available on this system' } elseif ($disabled) { 'disabled' } else { 'loadable' }
    $ok = -not $loaded -and -not $builtin -and ((-not $available) -or $disabled)
    New-WCTestResult -Status $(if ($ok) { 'Pass' } else { 'Fail' }) -Actual $state -Expected 'not loaded and not loadable' -Message "Kernel module $($Test.name) is $state"
}

function Invoke-WCTestType_mount {
    <#
    Mount options of a file system. { "type": "mount", "target": "/tmp", "options": ["nodev","nosuid"] }
    "separate": true only checks that the path is its own mount. When the path is not a separate mount the
    result follows onMissing (default NotApplicable).
    #>
    param([System.Collections.IDictionary]$Test, $Provider, $Context)
    $target = ([string]$Test.target).TrimEnd('/')
    if (-not $target) { $target = '/' }
    $m = @($Provider.GetMounts()) | Where-Object { $_.Target -eq $target } | Select-Object -Last 1
    $want = @($Test.options | Where-Object { $_ })
    if (-not $m) {
        $onMissing = if ($Test.onMissing) { ([string]$Test.onMissing).ToLowerInvariant() } elseif ($Test.separate) { 'fail' } else { 'notapplicable' }
        $status = switch ($onMissing) { 'pass' { 'Pass' } 'fail' { 'Fail' } 'error' { 'Error' } default { 'NotApplicable' } }
        return New-WCTestResult -Status $status -Actual '(not a separate file system)' -Expected $(if ($want) { $want -join ',' } else { 'separate file system' }) -Message "$target is not a separate mount"
    }
    $missing = @($want | Where-Object { $_ -notin @($m.Options) })
    New-WCTestResult -Status $(if ($missing.Count) { 'Fail' } else { 'Pass' }) -Actual ("$($m.FsType) " + (@($m.Options) -join ',')) -Expected $(if ($want) { $want -join ',' } else { 'separate file system' }) `
        -Message $(if ($missing.Count) { "$target is mounted without $($missing -join ', ')" } else { "$target is a separate $($m.FsType) mount$(if ($want) { " with $($want -join ',')" })" })
}

function Invoke-WCTestType_sshd {
    <#
    Effective OpenSSH server setting from "sshd -T" (lower-case keys).
    { "type": "sshd", "key": "permitrootlogin", "operator": "in", "expected": ["no","prohibit-password"] }
    NotApplicable when the OpenSSH server is not installed.
    #>
    param([System.Collections.IDictionary]$Test, $Provider, $Context)
    $cfg = $Provider.GetSshdConfig()
    if ($null -eq $cfg) { return New-WCTestResult -Status NotApplicable -Message 'The OpenSSH server is not installed' }
    $key = ([string]$Test.key).ToLowerInvariant()
    Resolve-WCComparison -Actual (Get-WCValue $cfg $key) -Test $Test -Context $Context -Subject "sshd $key"
}

function Invoke-WCTestType_preference {
    <#
    macOS preference (managed profile value first, then /Library/Preferences/<domain>.plist).
    { "type": "preference", "domain": "com.apple.screensaver", "key": "askForPassword", "expected": true }
    #>
    param([System.Collections.IDictionary]$Test, $Provider, $Context)
    $v = $Provider.GetPreference([string]$Test.domain, [string]$Test.key)
    Resolve-WCComparison -Actual $v -Test $Test -Context $Context -Subject "$($Test.domain) $($Test.key)"
}

function Invoke-WCTestType_browserPolicy {
    <#
    Enterprise browser policy on macOS (configuration profile) and Linux (managed policy JSON files).
    { "type": "browserPolicy", "product": "chrome", "name": "SafeBrowsingProtectionLevel", "operator": "in", "expected": [1,2] }
    product: chrome, chromium, edge, firefox. "name" can be a path into nested policies: "EnableTrackingProtection/Value".
    #>
    param([System.Collections.IDictionary]$Test, $Provider, $Context)
    $doc = $Provider.GetManagedPolicies([string]$Test.product)
    $v = if ($doc) { Get-WCPolicyPath $doc ([string]$Test.name) } else { $null }
    $t = [ordered]@{} + $Test
    if (-not $t.missingMessage) { $t.missingMessage = "Policy $($Test.name) is not set$(if (-not $doc) { " (no managed $($Test.product) policies found)" })" }
    Resolve-WCComparison -Actual $v -Test $t -Context $Context -Subject "Policy $($Test.name)"
}

function Invoke-WCTestType_command {
    <#
    Runs a read-only command and compares its exit code or output.
    { "type": "command", "command": "fdesetup", "arguments": ["status"], "property": "Output", "operator": "match", "expected": "FileVault is On" }
    property: Output (default, lines joined with newlines) | ExitCode. A command that is not installed follows onMissing (default fail).
    #>
    param([System.Collections.IDictionary]$Test, $Provider, $Context)
    $cmdArgs = [string[]]@($Test.arguments | Where-Object { $null -ne $_ })
    $r = $Provider.RunCommand([string]$Test.command, $cmdArgs)
    $subject = "'$($Test.command) $($cmdArgs -join ' ')'".Replace(" '", "'")
    if ($null -eq $r) {
        $t = [ordered]@{} + $Test
        if (-not $t.missingMessage) { $t.missingMessage = "$($Test.command) is not available" }
        return Resolve-WCComparison -Actual $null -Test $t -Context $Context -Subject $subject
    }
    $prop = if ($Test.property) { [string]$Test.property } else { 'Output' }
    $value = if ($prop -eq 'ExitCode') { $r.ExitCode } else { (@($r.Output) -join "`n").Trim() }
    $res = Resolve-WCComparison -Actual $value -Test $Test -Context $Context -Subject $subject
    if ($prop -ne 'ExitCode' -and $res.Message.Length -gt 300) { $res.Message = $res.Message.Substring(0, 300) + '...' }
    $res
}

function Invoke-WCTestType_package {
    <#
    Whether a package / application is installed (dpkg, rpm, pacman, apk; /Applications on macOS).
    { "type": "package", "name": "^(telnetd|telnet-server)$", "installed": false }
    #>
    param([System.Collections.IDictionary]$Test, $Provider, $Context)
    $want = if ($Test.Contains('installed')) { [bool]$Test.installed } else { $true }
    $hits = @($Provider.GetInstalledSoftware() | Where-Object { $_ -and ([string](Get-WCValue $_ 'Name')) -match [string]$Test.name })
    $desc = @($hits | ForEach-Object { "$(Get-WCValue $_ 'Name') $(Get-WCValue $_ 'Version')".Trim() })
    $has = $hits.Count -gt 0
    New-WCTestResult -Status $(if ($has -eq $want) { 'Pass' } else { 'Fail' }) -Actual $(if ($has) { $desc } else { '(not installed)' }) `
        -Expected $(if ($want) { "installed: /$($Test.name)/" } else { "not installed: /$($Test.name)/" }) `
        -Message $(if ($has) { "Installed: $($desc -join ', ')" } else { "No package matching /$($Test.name)/ is installed" }) -Evidence $hits
}
