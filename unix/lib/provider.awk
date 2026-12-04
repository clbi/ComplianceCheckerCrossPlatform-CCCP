# provider.awk - the ONLY place that reads the computer being scanned (read-only).
#
# Every function has a live implementation (macOS / Linux, using commands that ship with the system:
# stat, ls, uname, systemctl, launchctl, sysctl, dpkg-query/rpm, sshd -T, plutil ...) and a mock
# implementation that answers from a machine description (tests/fixtures/*.json, --data <file>).
#
#   p_os(name)                 OS information (Family, ComputerName, Caption, Version, Build, Distribution ...)
#   p_elevated()               1 when running as root
#   p_lines(path, arr)         lines of a file, -1 when it does not exist (ERR set on permission problems)
#   p_stat(path)               1 when the path exists; sets ST_TYPE (File|Directory) ST_MODE ST_OWNER ST_GROUP ST_MTIME
#   p_dir(path, arr)           sorted names in a directory
#   p_cmd(cmd, args, n)        runs a command: 0 when it is not installed, else 1 with CMD_EXIT, CMD_OUT, CMD_ERR
#   p_sysctl(name)             kernel parameter (tagged value)
#   p_service(name)            1 when the service exists; sets SV[Name|Status|StartType|Enabled|Active|InUse]
#   p_software()               installed packages / applications in SW_NAME[i] SW_VER[i] SW_PUB[i], returns the count;
#                              also SW_ARCH[i] SW_SRC[i] (dpkg|rpm|pacman|apk|macos-app) SW_EPOCH[i] SW_LOC[i] (for the SBOM)
#   p_sshd()                   1 when the OpenSSH server is installed; settings in SSHD[lower-case key]
#   p_mounts()                 mounts in MT_TARGET[i] MT_TYPE[i] MT_OPTS[i] (comma separated), returns the count
#   p_kmod(name)               Linux kernel module: KM_LOADED KM_AVAILABLE KM_BUILTIN KM_DISABLED
#   p_pref(domain, key)        macOS preference (managed profile first), tagged value
#   p_policy(product)          JSON path of the merged managed browser policies, "" when there are none
#
# Failures that should turn the check into "Error" set the global ERR.

function prov_init() {
    if (PROV_READY) return
    PROV_READY = 1
    MOCK = (DATA != "")
    if (MOCK) {
        if (!json_load_file(DATA, "M")) { print "wincompliance: cannot read --data file: " JSON_ERROR > "/dev/stderr"; exit 2 }
    }
    RUN = SH " " sh_quote(LIB "/run.sh") " " sh_quote(TMP "/stderr")
}

# ---------------------------------------------------------------------------------------------
# Commands

# Runs a command (no shell interpretation of the arguments). args[1..n] are plain strings.
function p_cmd(cmd, args, n,    key, i, line, out, err, rc, sep, st, l) {
    key = cmd
    for (i = 1; i <= n; i++) key = key " " args[i]
    if (key in CMDC_AV) { CMD_EXIT = CMDC_EXIT[key]; CMD_OUT = CMDC_OUT[key]; CMD_ERR = CMDC_ERR[key]; return CMDC_AV[key] }
    if (MOCK) return mock_cmd(key)
    line = RUN " " sh_quote(cmd)
    for (i = 1; i <= n; i++) line = line " " sh_quote(args[i])
    out = ""; sep = ""; st = -1
    while ((rc = (line | getline l)) > 0) {
        if (l ~ /^__WC_EXIT__[0-9]+$/) { st = substr(l, 12) + 0; continue }
        if (l == "__WC_MISSING__") { st = -2; continue }
        if (l == "") continue
        out = out sep l; sep = "\n"
    }
    close(line)
    err = ""
    if (st != -2) {
        sep = ""
        while ((getline l < (TMP "/stderr")) > 0) { if (l != "") { err = err sep l; sep = " " } }
        close(TMP "/stderr")
    }
    CMDC_AV[key] = (st == -2) ? 0 : 1
    CMDC_EXIT[key] = (st < 0) ? 1 : st
    CMDC_OUT[key] = out
    CMDC_ERR[key] = err
    CMD_EXIT = CMDC_EXIT[key]; CMD_OUT = out; CMD_ERR = err
    return CMDC_AV[key]
}

# Convenience wrappers: p_run1("uname", "-r") etc.
function p_run0(cmd,    a) { return p_cmd(cmd, a, 0) }
function p_run1(cmd, x,    a) { a[1] = x; return p_cmd(cmd, a, 1) }
function p_run2(cmd, x, y,    a) { a[1] = x; a[2] = y; return p_cmd(cmd, a, 2) }
function p_run3(cmd, x, y, z,    a) { a[1] = x; a[2] = y; a[3] = z; return p_cmd(cmd, a, 3) }
function p_run4(cmd, x, y, z, w,    a) { a[1] = x; a[2] = y; a[3] = z; a[4] = w; return p_cmd(cmd, a, 4) }

# First line of a command's output ("" when it failed).
function p_first(cmd, x,    a, n) {
    n = 0
    if (x != "") { a[1] = x; n = 1 }
    if (!p_cmd(cmd, a, n) || CMD_EXIT != 0) return ""
    return trim(first_line(CMD_OUT))
}

function first_line(s,    i) { i = index(s, "\n"); return (i > 0) ? substr(s, 1, i - 1) : s }

function mock_cmd(key,    p, v, out, n, i, arr, sep) {
    p = jchild("M" SUBSEP "commands", key)
    if (p == "") { CMDC_AV[key] = 0; CMD_EXIT = 1; CMD_OUT = ""; CMD_ERR = ""; return 0 }
    CMD_EXIT = 0; CMD_ERR = ""
    if (J[p] == "{") {
        CMD_EXIT = jstr(p, "exitCode") + 0
        CMD_ERR = jstr(p, "error")
        p = jchild(p, "output")
    }
    out = ""; sep = ""
    if (p != "" && J[p] == "[") {
        for (i = 1; i <= JN[p]; i++) { v = jstr(p SUBSEP i); if (v != "") { out = out sep v; sep = "\n" } }
    }
    else if (p != "") {
        n = split(str_replace(jstr(p), "\r", ""), arr, "\n")
        for (i = 1; i <= n; i++) if (arr[i] != "") { out = out sep arr[i]; sep = "\n" }
    }
    CMD_OUT = out
    CMDC_AV[key] = 1; CMDC_EXIT[key] = CMD_EXIT; CMDC_OUT[key] = CMD_OUT; CMDC_ERR[key] = CMD_ERR
    return 1
}

# ---------------------------------------------------------------------------------------------
# Files

function p_stat(path,    a, f, n, t, m) {
    if (path in STC) { stat_load(path); return STC[path] }
    if (MOCK) { STC[path] = mock_stat(path); stat_save(path); return STC[path] }
    STC[path] = 0; ST_TYPE = ""; ST_MODE = ""; ST_OWNER = ""; ST_GROUP = ""; ST_MTIME = 0
    if (FAMILY == "macOS") { a[1] = "-L"; a[2] = "-f"; a[3] = "%HT|%p|%Su|%Sg|%m"; a[4] = path }
    else { a[1] = "-L"; a[2] = "-c"; a[3] = "%F|%a|%U|%G|%Y"; a[4] = "--"; a[5] = path }
    if (p_cmd("stat", a, (FAMILY == "macOS") ? 4 : 5) && CMD_EXIT == 0 && CMD_OUT != "") {
        n = split(first_line(CMD_OUT), f, "|")
        if (n >= 5) {
            t = tolower(f[1])
            ST_TYPE = (t ~ /directory/) ? "Directory" : ((t ~ /link/) ? "Link" : "File")
            m = f[2]
            if (length(m) > 4) m = substr(m, length(m) - 3)
            while (length(m) < 4) m = "0" m
            ST_MODE = m; ST_OWNER = f[3]; ST_GROUP = f[4]; ST_MTIME = f[5] + 0
            STC[path] = 1
        }
    }
    stat_save(path)
    return STC[path]
}

function stat_save(path) { STC_T[path] = ST_TYPE; STC_M[path] = ST_MODE; STC_O[path] = ST_OWNER; STC_G[path] = ST_GROUP; STC_W[path] = ST_MTIME }
function stat_load(path) { ST_TYPE = STC_T[path]; ST_MODE = STC_M[path]; ST_OWNER = STC_O[path]; ST_GROUP = STC_G[path]; ST_MTIME = STC_W[path] }

function mock_stat(path,    p, w) {
    ST_TYPE = ""; ST_MODE = ""; ST_OWNER = ""; ST_GROUP = ""; ST_MTIME = 0
    p = jchild("M" SUBSEP "files", path)
    if (p != "") {
        ST_TYPE = jhas(p, "Type") ? jstr(p, "Type") : "File"
        ST_MODE = jstr(p, "Mode"); ST_OWNER = jstr(p, "Owner"); ST_GROUP = jstr(p, "Group")
        w = jstr(p, "LastWriteTime")
        ST_MTIME = (w != "") ? parse_date(w) : 0
        return 1
    }
    if (jchild("M" SUBSEP "fileContent", path) != "") { ST_TYPE = "File"; ST_MODE = "0644"; ST_OWNER = "root"; ST_GROUP = "root"; return 1 }
    if (jchild("M" SUBSEP "directories", path) != "") { ST_TYPE = "Directory"; ST_MODE = "0755"; ST_OWNER = "root"; ST_GROUP = "root"; return 1 }
    return 0
}

# Lines of a file into arr[1..n]; returns n, or -1 when the file does not exist.
function p_lines(path, arr,    n, i, rc, l, p, v, tmp) {
    if (path in FCN) { n = FCN[path]; for (i = 1; i <= n; i++) arr[i] = FC[path, i]; return n }
    if (MOCK) {
        p = jchild("M" SUBSEP "fileContent", path)
        if (p == "") n = -1
        else if (J[p] == "[") { n = JN[p]; for (i = 1; i <= n; i++) arr[i] = jstr(p SUBSEP i) }
        else {
            v = str_replace(jstr(p), "\r", "")
            n = split(v, arr, "\n")
        }
    }
    else {
        n = 0
        while ((rc = (getline l < path)) > 0) arr[++n] = l
        close(path)
        if (rc < 0) {
            n = -1
            if (p_stat(path) && ST_TYPE != "Directory") { ERR = "Permission denied reading " path " (run as root)" }
        }
    }
    FCN[path] = n
    for (i = 1; i <= n; i++) FC[path, i] = arr[i]
    return n
}

# Whole file as one string ("" when missing).
function p_text(path,    arr, n) { n = p_lines(path, arr); return (n < 0) ? "" : join_arr(arr, n, "\n") }

function p_dir(path,    arr) { return p_dir_into(path, arr) }

function p_dir_into(path, arr,    n, i, p, k, seen, a, sect, s, pre, rest, m, lines) {
    sub(/\/+$/, "", path)
    if (path == "") path = "/"
    if (path in DIRN) { n = DIRN[path]; for (i = 1; i <= n; i++) arr[i] = DIR[path, i]; return n }
    n = 0
    if (MOCK) {
        p = jchild("M" SUBSEP "directories", path)
        if (p != "" && J[p] == "[") for (i = 1; i <= JN[p]; i++) { k = jstr(p SUBSEP i); if (k != "" && !(k in seen)) { seen[k] = 1; arr[++n] = k } }
        pre = path "/"
        for (s = 1; s <= 2; s++) {
            sect = "M" SUBSEP (s == 1 ? "files" : "fileContent")
            if (!(sect in J)) continue
            for (i = 1; i <= JN[sect]; i++) {
                k = JK[sect, i]
                if (substr(k, 1, length(pre)) == pre) {
                    rest = substr(k, length(pre) + 1)
                    if (index(rest, "/") > 0) rest = substr(rest, 1, index(rest, "/") - 1)
                    if (rest != "" && !(rest in seen)) { seen[rest] = 1; arr[++n] = rest }
                }
            }
        }
    }
    else if (p_stat(path) && ST_TYPE == "Directory") {
        a[1] = "-A1"; a[2] = path
        if (p_cmd("ls", a, 2) && CMD_EXIT == 0 && CMD_OUT != "") {
            m = split(CMD_OUT, lines, "\n")
            for (i = 1; i <= m; i++) if (lines[i] != "") arr[++n] = lines[i]
        }
    }
    sort_arr(arr, n)
    DIRN[path] = n
    for (i = 1; i <= n; i++) DIR[path, i] = arr[i]
    return n
}

# ---------------------------------------------------------------------------------------------
# Operating system

function p_elevated(    p) {
    if (MOCK) { p = jchild("M", "isElevated"); return (p == "") ? 1 : jtrue(p) }
    return p_first("id", "-u") == "0"
}

# OS information as a tagged value (z when unknown).
function p_os(name,    p) {
    if (!OS_READY) os_load()
    if (tolower(name) in OS) return OS[tolower(name)]
    return "z"
}

function os_set(k, v) { OS[tolower(k)] = v }

function os_load(    p, i, k, n, lines, kv, major, names, dom, sw, a, target, graphical, rel) {
    OS_READY = 1
    if (MOCK) {
        os_set("Family", "sLinux"); os_set("ComputerName", "sMOCKHOST"); os_set("Caption", "sLinux")
        os_set("ProductType", "n1"); os_set("PartOfDomain", "b0")
        p = jchild("M", "os")
        if (p != "") for (i = 1; i <= JN[p]; i++) { k = JK[p, i]; os_set(k, jtyped(p SUBSEP k)) }
        if (!("isserver" in OS)) os_set("IsServer", tv_b(tv_num(OS["producttype"]) != 1))
        if (!("isdomaincontroller" in OS)) os_set("IsDomainController", tv_b(tv_num(OS["producttype"]) == 2))
        if (!("machineid" in OS)) os_set("MachineId", machine_id())
        return
    }
    os_set("ComputerName", "s" host_name())
    os_set("MachineId", machine_id())
    os_set("Kernel", "s" p_first("uname", "-r")); os_set("Architecture", "s" p_first("uname", "-m"))
    os_set("IsDomainController", "b0")
    if (FAMILY == "macOS") {
        p_run0("sw_vers")
        n = split(CMD_OUT, lines, "\n")
        for (i = 1; i <= n; i++) if (index(lines[i], ":") > 1) sw[trim(substr(lines[i], 1, index(lines[i], ":") - 1))] = trim(substr(lines[i], index(lines[i], ":") + 1))
        split("11 Big Sur|12 Monterey|13 Ventura|14 Sonoma|15 Sequoia|26 Tahoe|27 ", a, "|")
        for (i in a) names[substr(a[i], 1, index(a[i], " ") - 1)] = substr(a[i], index(a[i], " ") + 1)
        major = sw["ProductVersion"]; sub(/\..*$/, "", major)
        os_set("Family", "smacOS"); os_set("Caption", "smacOS " sw["ProductVersion"]); os_set("Version", "s" sw["ProductVersion"])
        os_set("Build", "s" sw["BuildVersion"]); os_set("DisplayVersion", (major in names) ? "s" names[major] : "z")
        os_set("EditionId", "s" p_first("sysctl", "-n hw.model" == "" ? "" : ""));
        if (p_run2("sysctl", "-n", "hw.model") && CMD_EXIT == 0) os_set("EditionId", "s" trim(first_line(CMD_OUT)))
        os_set("Distribution", "smacos"); os_set("IsServer", "b0"); os_set("ProductType", "n1")
        dom = ""
        if (p_run1("dsconfigad", "-show") && CMD_OUT != "") {
            n = split(CMD_OUT, lines, "\n")
            for (i = 1; i <= n; i++) if (lines[i] ~ /^[ \t]*Active Directory Domain[ \t]*=/) { dom = trim(substr(lines[i], index(lines[i], "=") + 1)) }
        }
        os_set("PartOfDomain", tv_b(dom != "")); os_set("Domain", (dom != "") ? "s" dom : "z")
        return
    }
    n = p_lines("/etc/os-release", lines)
    for (i = 1; i <= n; i++) {
        if (lines[i] ~ /^[ \t]*#/ || index(lines[i], "=") < 2) continue
        k = trim(substr(lines[i], 1, index(lines[i], "=") - 1)); v = trim(substr(lines[i], index(lines[i], "=") + 1))
        if (v ~ /^".*"$/ || v ~ /^'.*'$/) v = substr(v, 2, length(v) - 2)
        rel[k] = v
    }
    target = p_first("systemctl", "get-default")
    graphical = (target ~ /graphical/)
    dom = ""
    if (p_stat("/etc/sssd/sssd.conf")) {
        n = p_lines("/etc/sssd/sssd.conf", lines)
        if (n < 0) { ERR = ""; dom = "sssd" }
        else { dom = config_value(lines, n, "domains", ""); if (dom == "") dom = "" }
    }
    os_set("Family", "sLinux"); os_set("Caption", "s" (("PRETTY_NAME" in rel) && rel["PRETTY_NAME"] != "" ? rel["PRETTY_NAME"] : "Linux"))
    os_set("Version", ("VERSION_ID" in rel) ? "s" rel["VERSION_ID"] : "z"); os_set("Build", OS["kernel"])
    os_set("DisplayVersion", ("VERSION_CODENAME" in rel) ? "s" rel["VERSION_CODENAME"] : "z")
    os_set("EditionId", ("ID" in rel) ? "s" rel["ID"] : "z"); os_set("Distribution", ("ID" in rel) ? "s" rel["ID"] : "z")
    os_set("DistributionLike", ("ID_LIKE" in rel) ? "s" rel["ID_LIKE"] : "z")
    os_set("IsServer", tv_b(!graphical)); os_set("ProductType", graphical ? "n1" : "n3")
    os_set("PartOfDomain", tv_b(dom != "")); os_set("Domain", (dom != "") ? "s" dom : "z")
}

# Stable id of this computer, sent to CCCP Server so a renamed or re-imaged computer keeps (or gets) the right
# identity: IOPlatformUUID on macOS, /etc/machine-id on Linux. "z" when it cannot be read.
function machine_id(    n, lines, i, v) {
    if (FAMILY == "macOS") {
        if (p_run3("ioreg", "-rd1", "-c", "IOPlatformExpertDevice") && CMD_EXIT == 0) {
            n = split(CMD_OUT, lines, "\n")
            for (i = 1; i <= n; i++) if (lines[i] ~ /"IOPlatformUUID"/) { v = lines[i]; sub(/^.*=[ \t]*"/, "", v); sub(/".*$/, "", v); return machine_id_norm(v) }
        }
        return "z"
    }
    n = p_lines("/etc/machine-id", lines)
    if (n < 1) { ERR = ""; n = p_lines("/var/lib/dbus/machine-id", lines) }
    ERR = ""
    return (n >= 1) ? machine_id_norm(lines[1]) : "z"
}

function machine_id_norm(v) {
    v = tolower(trim(v))
    if (length(v) < 16 || v !~ /^[0-9a-f-]+$/ || v ~ /^[0-]+$/ || v ~ /^[f-]+$/) return "z"
    return "s" v
}

function host_name(    h) {
    if (HOSTNAME != "") return HOSTNAME
    h = p_first("uname", "-n")
    sub(/\..*$/, "", h)
    return h
}

# ---------------------------------------------------------------------------------------------
# Kernel parameters, services, packages

function p_sysctl(name,    p, path, arr, n, v) {
    if (MOCK) { p = jchild("M" SUBSEP "sysctl", name); return (p == "" || J[p] == "z") ? "z" : "s" tv_text(jtyped(p)) }
    if (FAMILY == "macOS") {
        if (!p_run2("sysctl", "-n", name) || CMD_EXIT != 0 || CMD_OUT == "") return "z"
        return "s" trim(first_line(CMD_OUT))
    }
    path = "/proc/sys/" str_replace(name, ".", "/")
    n = p_lines(path, arr)
    if (n < 0) { ERR = ""; return "z" }
    v = trim(join_arr(arr, n, " "))
    gsub(/[ \t\n]+/, " ", v)
    return "s" v
}

function p_service(name,    p, st, lines, n, i, kv, k, load, ufs, act, a, running, loaded, plist, dis) {
    delete SV
    if (MOCK) {
        p = jchild("M" SUBSEP "services", name)
        if (p == "" || J[p] != "{") return 0
        SV["name"] = "s" name
        for (i = 1; i <= JN[p]; i++) { k = JK[p, i]; SV[tolower(k)] = jtyped(p SUBSEP k) }
        if (!("enabled" in SV)) SV["enabled"] = tv_b(tolower(tv_text(SV["starttype"])) ~ /^(enabled|automatic|static|indirect)$/)
        if (!("active" in SV)) SV["active"] = tv_b(tolower(tv_text(SV["status"])) == "running")
        if (!("inuse" in SV)) SV["inuse"] = tv_b((tv_bool(SV["enabled"]) && tolower(tv_text(SV["starttype"])) != "static") || tv_bool(SV["active"]))
        return 1
    }
    if (FAMILY == "macOS") return mac_service(name)
    a[1] = "show"; a[2] = name; a[3] = "--property=LoadState,UnitFileState,ActiveState,SubState"; a[4] = "--no-pager"
    if (!p_cmd("systemctl", a, 4) || CMD_EXIT != 0) return 0
    n = split(CMD_OUT, lines, "\n")
    for (i = 1; i <= n; i++) if (index(lines[i], "=") > 1) kv[substr(lines[i], 1, index(lines[i], "=") - 1)] = substr(lines[i], index(lines[i], "=") + 1)
    load = kv["LoadState"]; ufs = kv["UnitFileState"]; act = kv["ActiveState"]
    if (load == "" || load == "not-found" || load == "error") return 0
    if (ufs ~ /^masked/) st = "Masked"
    else if (ufs ~ /^(enabled|generated|alias|linked)/) st = "Enabled"
    else if (ufs ~ /^static/) st = "Static"
    else if (ufs ~ /^indirect/) st = "Indirect"
    else if (ufs ~ /^disabled/) st = "Disabled"
    else st = (load == "masked") ? "Masked" : "Unknown"
    running = (act == "active" || act == "activating" || act == "reloading")
    SV["name"] = "s" name; SV["status"] = running ? "sRunning" : "sStopped"; SV["starttype"] = "s" st
    SV["enabled"] = tv_b(st == "Enabled" || st == "Static" || st == "Indirect"); SV["active"] = tv_b(running)
    SV["inuse"] = tv_b((tv_bool(SV["enabled"]) && st != "Static") || running); SV["unitfilestate"] = "s" ufs
    return 1
}

function mac_service(name,    n, lines, i, l, lab, v, loaded, running, plist, isdis, known, enabled) {
    if (!MAC_DIS_READY) {
        MAC_DIS_READY = 1
        if (p_run2("launchctl", "print-disabled", "system")) {
            n = split(CMD_OUT, lines, "\n")
            for (i = 1; i <= n; i++) {
                l = lines[i]
                if (match(l, /"[^"]+"[ \t]*=>[ \t]*[A-Za-z]+/)) {
                    lab = substr(l, RSTART + 1); lab = substr(lab, 1, index(lab, "\"") - 1)
                    v = substr(l, RSTART, RLENGTH); sub(/^.*=>[ \t]*/, "", v)
                    MAC_DIS[lab] = (v == "disabled" || v == "true")
                }
            }
        }
    }
    loaded = p_run2("launchctl", "print", "system/" name) && CMD_EXIT == 0
    running = loaded && (("\n" CMD_OUT) ~ /\n[ \t]*state = running/)
    plist = p_stat("/System/Library/LaunchDaemons/" name ".plist") || p_stat("/Library/LaunchDaemons/" name ".plist")
    known = (name in MAC_DIS)
    if (!loaded && !plist && !known) return 0
    isdis = known && MAC_DIS[name]
    enabled = loaded || (plist && !isdis && known)
    SV["name"] = "s" name; SV["status"] = running ? "sRunning" : "sStopped"
    SV["starttype"] = isdis ? "sDisabled" : (loaded ? "sEnabled" : "sNotLoaded")
    SV["enabled"] = tv_b(enabled); SV["active"] = tv_b(running); SV["inuse"] = tv_b(loaded || running)
    return 1
}

function p_software(    p, i, n, lines, m, f, a, apps, dirs, d, k, app, plist, v, idn) {
    if (SW_READY) return SW_N
    SW_READY = 1; SW_N = 0
    if (MOCK) {
        p = jchild("M", "software")
        if (p != "" && J[p] == "[") for (i = 1; i <= JN[p]; i++) {
            SW_N++
            SW_NAME[SW_N] = jstr(p SUBSEP i, "Name"); SW_VER[SW_N] = jstr(p SUBSEP i, "Version"); SW_PUB[SW_N] = jstr(p SUBSEP i, "Publisher")
            SW_ARCH[SW_N] = jstr(p SUBSEP i, "Architecture"); SW_SRC[SW_N] = jstr(p SUBSEP i, "Source")
            SW_EPOCH[SW_N] = jstr(p SUBSEP i, "Epoch"); SW_LOC[SW_N] = jstr(p SUBSEP i, "InstallLocation")
        }
        return SW_N
    }
    if (FAMILY == "macOS") {
        dirs[1] = "/Applications"; dirs[2] = "/Applications/Utilities"; dirs[3] = "/Library/Application Support"
        for (d = 1; d <= 3; d++) {
            m = p_dir_into(dirs[d], apps)
            for (k = 1; k <= m; k++) {
                app = apps[k]
                if (app !~ /\.app$/) continue
                plist = dirs[d] "/" app "/Contents/Info.plist"
                if (!p_stat(plist)) continue
                v = ""; idn = ""
                a[1] = "-convert"; a[2] = "json"; a[3] = "-o"; a[4] = "-"; a[5] = plist
                if (p_cmd("plutil", a, 5) && CMD_EXIT == 0 && json_load_text(CMD_OUT, "TMPPL")) {
                    v = jstr("TMPPL", "CFBundleShortVersionString")
                    if (v == "") v = jstr("TMPPL", "CFBundleVersion")
                    idn = jstr("TMPPL", "CFBundleIdentifier")
                    json_clear("TMPPL")
                }
                SW_N++
                SW_NAME[SW_N] = substr(app, 1, length(app) - 4); SW_VER[SW_N] = v; SW_PUB[SW_N] = idn
                SW_SRC[SW_N] = "macos-app"; SW_LOC[SW_N] = dirs[d] "/" app
            }
        }
        return SW_N
    }
    a[1] = "-W"; a[2] = "-f=${db:Status-Abbrev}\\t${binary:Package}\\t${Version}\\t${Maintainer}\\t${Architecture}\\n"
    if (p_cmd("dpkg-query", a, 2) && CMD_EXIT == 0) {
        n = split(CMD_OUT, lines, "\n")
        for (i = 1; i <= n; i++) {
            m = split(lines[i], f, "\t")
            if (m >= 3 && substr(f[1], 1, 2) == "ii") {
                SW_N++; v = f[2]; sub(/:[A-Za-z0-9_]+$/, "", v); SW_NAME[SW_N] = v; SW_VER[SW_N] = f[3]; SW_PUB[SW_N] = (m > 3) ? f[4] : ""
                SW_ARCH[SW_N] = (m > 4) ? f[5] : ""; SW_SRC[SW_N] = "dpkg"
            }
        }
    }
    if (SW_N == 0) {
        a[1] = "-qa"; a[2] = "--qf"; a[3] = "%{NAME}\\t%{VERSION}-%{RELEASE}\\t%{VENDOR}\\t%{ARCH}\\t%{EPOCH}\\n"
        if (p_cmd("rpm", a, 3) && CMD_EXIT == 0) {
            n = split(CMD_OUT, lines, "\n")
            for (i = 1; i <= n; i++) {
                m = split(lines[i], f, "\t")
                if (m >= 2 && f[1] != "gpg-pubkey") {
                    SW_N++; SW_NAME[SW_N] = f[1]; SW_VER[SW_N] = f[2]; SW_PUB[SW_N] = (m > 2 && f[3] != "(none)") ? f[3] : ""
                    SW_ARCH[SW_N] = (m > 3 && f[4] != "(none)") ? f[4] : ""; SW_EPOCH[SW_N] = (m > 4 && f[5] != "(none)") ? f[5] : ""; SW_SRC[SW_N] = "rpm"
                }
            }
        }
    }
    if (SW_N == 0 && p_run1("pacman", "-Q") && CMD_EXIT == 0) {
        n = split(CMD_OUT, lines, "\n")
        for (i = 1; i <= n; i++) { m = split(lines[i], f, " "); if (m >= 2) { SW_N++; SW_NAME[SW_N] = f[1]; SW_VER[SW_N] = f[2]; SW_PUB[SW_N] = ""; SW_SRC[SW_N] = "pacman" } }
    }
    if (SW_N == 0 && p_run2("apk", "info", "-v") && CMD_EXIT == 0) {
        n = split(CMD_OUT, lines, "\n")
        for (i = 1; i <= n; i++) if (match(lines[i], /-[0-9][^-]*-r[0-9]+$/)) { SW_N++; SW_NAME[SW_N] = substr(lines[i], 1, RSTART - 1); SW_VER[SW_N] = substr(lines[i], RSTART + 1); SW_PUB[SW_N] = ""; SW_SRC[SW_N] = "apk" }
    }
    return SW_N
}

# ---------------------------------------------------------------------------------------------
# OpenSSH server, mounts, kernel modules

function p_sshd(    p, i, k, sshd, n, lines, t, key, v) {
    if (SSHD_READY) return SSHD_OK
    SSHD_READY = 1; SSHD_OK = 0
    if (MOCK) {
        p = jchild("M", "sshd")
        if (p == "" || J[p] != "{") return 0
        for (i = 1; i <= JN[p]; i++) { k = JK[p, i]; SSHD[tolower(k)] = jtyped(p SUBSEP k) }
        SSHD_OK = 1
        return 1
    }
    sshd = ""
    if (p_stat("/usr/sbin/sshd")) sshd = "/usr/sbin/sshd"
    else if (p_stat("/usr/local/sbin/sshd")) sshd = "/usr/local/sbin/sshd"
    if (sshd == "") return 0
    if (!p_run1(sshd, "-T") || CMD_EXIT != 0 || CMD_OUT == "") { SSHD_ERR = "sshd -T failed (run as root): " CMD_ERR; SSHD_OK = -1; return -1 }
    n = split(CMD_OUT, lines, "\n")
    for (i = 1; i <= n; i++) {
        t = trim(lines[i])
        if (t == "" || substr(t, 1, 1) == "#") continue
        key = t; v = ""
        if (match(t, /[ \t]+/)) { key = substr(t, 1, RSTART - 1); v = substr(t, RSTART + RLENGTH) }
        key = tolower(key)
        if ((key in SSHD) && SSHD[key] != "z") SSHD[key] = SSHD[key] ", " v
        else SSHD[key] = "s" v
    }
    SSHD_OK = 1
    return 1
}

function p_mounts(    p, i, n, lines, l, f, m, dev, rest, j, k, opts, q) {
    if (MT_READY) return MT_N
    MT_READY = 1; MT_N = 0
    if (MOCK) {
        p = jchild("M", "mounts")
        if (p != "" && J[p] == "[") for (i = 1; i <= JN[p]; i++) {
            q = p SUBSEP i
            MT_N++; MT_TARGET[MT_N] = jstr(q, "Target"); MT_TYPE[MT_N] = jstr(q, "FsType")
            opts = ""; k = jchild(q, "Options")
            if (k != "" && J[k] == "[") for (j = 1; j <= JN[k]; j++) opts = opts (j > 1 ? "," : "") jstr(k SUBSEP j)
            else if (k != "") opts = jstr(k)
            MT_OPTS[MT_N] = opts
        }
        return MT_N
    }
    if (FAMILY == "macOS") {
        p_run0("mount")
        n = split(CMD_OUT, lines, "\n")
        for (i = 1; i <= n; i++) {
            # /dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)
            l = lines[i]
            if (!match(l, / on .* \([^()]*\)[ \t]*$/)) continue
            rest = substr(l, RSTART + 4)
            j = index(rest, " (")
            while (index(substr(rest, j + 2), " (") > 0) j = j + 1 + index(substr(rest, j + 2), " (")
            MT_N++; MT_TARGET[MT_N] = substr(rest, 1, j - 1)
            opts = substr(rest, j + 2); sub(/\)[ \t]*$/, "", opts); gsub(/, */, ",", opts)
            MT_TYPE[MT_N] = opts; sub(/,.*$/, "", MT_TYPE[MT_N])
            MT_OPTS[MT_N] = (index(opts, ",") > 0) ? substr(opts, index(opts, ",") + 1) : ""
        }
        return MT_N
    }
    n = p_lines("/proc/self/mounts", lines)
    for (i = 1; i <= n; i++) {
        m = split(lines[i], f, " ")
        if (m < 4) continue
        MT_N++; MT_TARGET[MT_N] = str_replace(f[2], "\\040", " "); MT_TYPE[MT_N] = f[3]; MT_OPTS[MT_N] = f[4]
    }
    return MT_N
}

function p_kmod(name,    p, n, lines, i, f, m, k, v) {
    KM_LOADED = 0; KM_AVAILABLE = 0; KM_BUILTIN = 0; KM_DISABLED = 0
    if (MOCK) {
        p = jchild("M" SUBSEP "kernelModules", name)
        if (p == "") return 1
        KM_AVAILABLE = 1
        if (jhas(p, "Loaded")) KM_LOADED = jtrue(p, "Loaded")
        if (jhas(p, "Available")) KM_AVAILABLE = jtrue(p, "Available")
        if (jhas(p, "BuiltIn")) KM_BUILTIN = jtrue(p, "BuiltIn")
        if (jhas(p, "InstallDisabled")) KM_DISABLED = jtrue(p, "InstallDisabled")
        return 1
    }
    if (!KM_READY) {
        KM_READY = 1
        if (p_run1("modprobe", "--showconfig") && CMD_EXIT == 0) {
            n = split(CMD_OUT, lines, "\n")
            for (i = 1; i <= n; i++) {
                m = split(lines[i], f, " ")
                if (m >= 3 && f[1] == "install") {
                    k = f[2]; gsub(/-/, "_", k)
                    v = lines[i]; sub(/^install[ \t]+[^ \t]+[ \t]+/, "", v)
                    KM_INSTALL[k] = trim(v)
                }
            }
        }
        n = p_lines("/proc/modules", lines)
        for (i = 1; i <= n; i++) { split(lines[i], f, " "); KM_LIVE[f[1]] = 1 }
        ERR = ""
    }
    k = name; gsub(/-/, "_", k)
    KM_LOADED = (k in KM_LIVE)
    if (p_run2("modinfo", "-n", name) && CMD_EXIT == 0 && CMD_OUT != "") {
        v = first_line(CMD_OUT)
        KM_BUILTIN = (v ~ /builtin/)
        KM_AVAILABLE = (v !~ /^\(builtin\)$/)
    }
    KM_DISABLED = ((k in KM_INSTALL) && KM_INSTALL[k] ~ /^\/(usr\/)?bin\/(true|false)([ \t]|$)/)
    return 1
}

# ---------------------------------------------------------------------------------------------
# macOS preferences and managed browser policies

function p_pref(domain, key,    p, files, nf, i, a, v, segs, ns, j, cur) {
    if (MOCK) {
        p = jchild("M" SUBSEP "preferences", domain)
        if (p == "") return "z"
        v = jchild(p, key)
        if (v == "" && index(key, ".") > 0) {
            ns = split(key, segs, "."); cur = p
            for (j = 1; j <= ns && cur != ""; j++) cur = jchild(cur, segs[j])
            v = cur
        }
        PREF_PATH = v
        return jtyped(v)
    }
    PREF_PATH = ""
    if (substr(domain, 1, 1) == "/") { files[1] = domain; nf = 1 }
    else { files[1] = "/Library/Managed Preferences/" domain ".plist"; files[2] = "/Library/Preferences/" domain ".plist"; nf = 2 }
    for (i = 1; i <= nf; i++) {
        if (!p_stat(files[i])) continue
        a[1] = "-extract"; a[2] = key; a[3] = "json"; a[4] = "-o"; a[5] = "-"; a[6] = files[i]
        if (p_cmd("plutil", a, 6) && CMD_EXIT == 0 && CMD_OUT != "") {
            PREF_N++
            if (json_load_text(CMD_OUT, "PREF" SUBSEP PREF_N)) { PREF_PATH = "PREF" SUBSEP PREF_N; return jtyped(PREF_PATH) }
        }
        a[3] = "raw"
        if (p_cmd("plutil", a, 6) && CMD_EXIT == 0 && CMD_OUT != "") return "s" trim(CMD_OUT)
    }
    return "z"
}

function p_policy(product,    p, root, dirs, nd, d, n, names, i, files, nf, wrapped, f, doc, k, plist, a, domain) {
    root = "POLM" SUBSEP product
    if (product in POL_DONE) return POL_DONE[product]
    POL_DONE[product] = ""
    if (MOCK) {
        p = jchild("M" SUBSEP "policies", product)
        POL_DONE[product] = (p != "" && J[p] == "{") ? p : ""
        return POL_DONE[product]
    }
    nf = 0; wrapped = 0
    if (FAMILY == "macOS") {
        domain = (product == "chrome") ? "com.google.Chrome" : (product == "chromium") ? "org.chromium.Chromium" : (product == "edge") ? "com.microsoft.Edge" : (product == "firefox") ? "org.mozilla.firefox" : ""
        plist = "/Library/Managed Preferences/" domain ".plist"
        if (domain != "" && p_stat(plist)) {
            a[1] = "-convert"; a[2] = "json"; a[3] = "-o"; a[4] = "-"; a[5] = plist
            if (p_cmd("plutil", a, 5) && CMD_EXIT == 0 && json_load_text(CMD_OUT, "POLF" SUBSEP product SUBSEP 0)) pol_merge(root, "POLF" SUBSEP product SUBSEP 0, 0)
        }
        if (product == "firefox") {
            f = "/Applications/Firefox.app/Contents/Resources/distribution/policies.json"
            if (p_stat(f) && json_load_file(f, "POLF" SUBSEP product SUBSEP 1)) {
                doc = jchild("POLF" SUBSEP product SUBSEP 1, "policies")
                if (doc != "") pol_merge(root, doc, 1)
            }
        }
        POL_DONE[product] = (root in J) ? root : ""
        return POL_DONE[product]
    }
    if (product == "chrome") { dirs[1] = "/etc/opt/chrome/policies/managed"; nd = 1 }
    else if (product == "chromium") { dirs[1] = "/etc/chromium/policies/managed"; dirs[2] = "/etc/chromium-browser/policies/managed"; nd = 2 }
    else if (product == "edge") { dirs[1] = "/etc/opt/edge/policies/managed"; nd = 1 }
    else nd = 0
    for (d = 1; d <= nd; d++) {
        n = p_dir_into(dirs[d], names)
        for (i = 1; i <= n; i++) if (names[i] ~ /\.json$/) files[++nf] = dirs[d] "/" names[i]
    }
    if (product == "firefox") {
        wrapped = 1
        split("/etc/firefox/policies/policies.json /usr/lib/firefox/distribution/policies.json /usr/lib64/firefox/distribution/policies.json /usr/lib/firefox-esr/distribution/policies.json /opt/firefox/distribution/policies.json", a, " ")
        for (i = 1; i <= 5; i++) if (p_stat(a[i])) { files[++nf] = a[i]; break }
    }
    for (i = 1; i <= nf; i++) {
        if (!json_load_file(files[i], "POLF" SUBSEP product SUBSEP i)) { ERR = "Invalid JSON in " files[i] ": " JSON_ERROR; continue }
        doc = "POLF" SUBSEP product SUBSEP i
        if (wrapped) doc = jchild(doc, "policies")
        if (doc != "" && J[doc] == "{") pol_merge(root, doc, 0)
    }
    POL_DONE[product] = (root in J) ? root : ""
    return POL_DONE[product]
}

# Copies the top-level policies of a document into the merged policy object (keep = do not overwrite).
function pol_merge(root, doc, keep,    i, k) {
    if (!(root in J)) { J[root] = "{"; JN[root] = 0 }
    if (J[doc] != "{") return
    for (i = 1; i <= JN[doc]; i++) {
        k = JK[doc, i]
        if (keep && ((root, tolower(k)) in JL)) continue
        jset_copy(root, k, doc SUBSEP k)
    }
}
