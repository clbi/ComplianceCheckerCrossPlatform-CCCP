# api.awk - helpers for script checks (checks/<os>/scripts/*.awk and apps/*/checks/*.awk).
#
# A script check is a JSON check with  "test": { "type": "script", "function": "lnx_acc_020" }  and an awk
# function  script_lnx_acc_020()  that sets the result with
#     return res("Pass" | "Fail" | "Error" | "NotApplicable" | "Skipped", actual, expected, "message")
# where actual/expected are tagged values: tv_s("text"), tv_n(42), tv_b(1), tv_slist(arr, n) or "z" (none).
# Read the computer only through the provider functions (p_lines, p_stat, p_dir_into, p_cmd, p_service,
# p_software, p_pref ...) or the helpers below, so the check also works with machine descriptions (--data).
# Set ERR (or let a provider function set it) to report "Error" with a message.

# A profile parameter as text (e.g. param("MaxLocalAdmins", 3)).
function param(name, def) { return (tolower(name) in PARAM) ? tv_text(PARAM[tolower(name)]) : def }

# OS information as text (Family, Distribution, Version, Caption ...).
function os_text(name) { return tv_text(p_os(name)) }

# The current time (seconds since the epoch, UTC); --now sets it for reproducible tests.
function now() { return NOW }

# Rounds like PowerShell's [int] cast (to nearest, ties to even).
function ps_int(x,    r) {
    r = floor_(x + 0.5)
    if (r - x == 0.5 && r % 2 != 0) r--
    return r
}
function floor_(y) { return (y >= 0 || int(y) == y) ? int(y) : int(y) - 1 }

# Accounts from /etc/passwd: PW_NAME[i] PW_PASS[i] PW_UID[i] PW_GID[i] PW_HOME[i] PW_SHELL[i]; returns the count.
function unix_accounts(    lines, n, i, f, m) {
    if (PW_READY) return PW_N
    PW_N = 0
    n = p_lines("/etc/passwd", lines)
    if (n < 0) { if (ERR == "") ERR = "/etc/passwd could not be read"; return 0 }
    PW_READY = 1
    for (i = 1; i <= n; i++) {
        if (lines[i] == "" || substr(lines[i], 1, 1) == "#") continue
        m = split(lines[i], f, ":")
        if (m < 7) continue
        PW_N++
        PW_NAME[PW_N] = f[1]; PW_PASS[PW_N] = f[2]; PW_UID[PW_N] = f[3] + 0; PW_GID[PW_N] = f[4] + 0; PW_HOME[PW_N] = f[6]; PW_SHELL[PW_N] = f[7]
    }
    return PW_N
}

# Entries of /etc/shadow (needs root): SH_NAME[i] SH_HASH[i] SH_MAX[i] ("" when empty); returns the count.
function unix_shadow(    lines, n, i, f, m) {
    if (SHD_READY) return SHD_N
    SHD_N = 0
    n = p_lines("/etc/shadow", lines)
    if (n < 0) { if (ERR == "") ERR = "/etc/shadow could not be read"; return 0 }
    SHD_READY = 1
    for (i = 1; i <= n; i++) {
        if (lines[i] == "" || substr(lines[i], 1, 1) == "#") continue
        m = split(lines[i], f, ":")
        if (m < 8) continue
        SHD_N++
        SH_NAME[SHD_N] = f[1]; SH_HASH[SHD_N] = f[2]
        SH_MAX[SHD_N] = (f[5] ~ /^-?[0-9]+$/) ? f[5] + 0 : ""
    }
    return SHD_N
}

# Members of a group (explicit members plus accounts whose primary group it is) into arr; -1 when there is no such group.
function group_members(group, arr,    lines, n, i, f, m, gid, k, nm, seen, mem) {
    n = lines_quiet("/etc/group", lines)
    if (n < 0) return -1
    for (i = 1; i <= n; i++) if (substr(lines[i], 1, length(group) + 1) == group ":") break
    if (i > n) return -1
    split(lines[i], f, ":")
    gid = f[3] + 0
    nm = 0
    m = split(f[4], mem, ",")
    for (k = 1; k <= m; k++) if (mem[k] != "" && !(mem[k] in seen)) { seen[mem[k]] = 1; arr[++nm] = mem[k] }
    unix_accounts()
    for (k = 1; k <= PW_N; k++) if (PW_GID[k] == gid && !(PW_NAME[k] in seen)) { seen[PW_NAME[k]] = 1; arr[++nm] = PW_NAME[k] }
    return nm
}

# A value from /etc/login.defs, or def.
function login_defs(key, def,    lines, n, v) {
    n = lines_quiet("/etc/login.defs", lines)
    if (n < 0) return def
    v = config_value(lines, n, key, "")
    return CV_FOUND ? v : def
}

# Names of installed packages / applications that match a regular expression into arr; returns the count.
function packages_matching(pattern, arr,    n, i, k) {
    n = p_software(); k = 0
    for (i = 1; i <= n; i++) if (SW_NAME[i] != "" && re_match(SW_NAME[i], pattern)) arr[++k] = SW_NAME[i]
    return k
}

# The services in the space-separated list that are running, into arr.
function active_services(list, arr,    names, n, i, k) {
    n = split(list, names, " "); k = 0
    for (i = 1; i <= n; i++) if (p_service(names[i]) && tv_bool(SV["active"])) arr[++k] = names[i]
    return k
}

# Does the distribution (ID / ID_LIKE) belong to a family: debian, redhat or suse?
function linux_family(fam,    ids) {
    ids = os_text("Distribution") " " os_text("DistributionLike")
    if (fam == "debian") return re_match(ids, "\\b(debian|ubuntu)\\b")
    if (fam == "redhat") return re_match(ids, "\\b(rhel|fedora|centos|rocky|almalinux|ol|amzn)\\b")
    if (fam == "suse") return re_match(ids, "\\b(suse|sles|opensuse)")
    return 0
}

# Lines of every file in a directory whose name matches a wildcard: LF_FILE[i] LF_LINE[i]; returns the count.
function dir_lines(dir, glob,    names, n, i, lines, m, j, k) {
    n = p_dir_into(dir, names); k = 0
    for (i = 1; i <= n; i++) {
        if (!glob_match(names[i], glob)) continue
        m = lines_quiet(dir "/" names[i], lines)
        if (m < 0) continue
        for (j = 1; j <= m; j++) { k++; LF_FILE[k] = dir "/" names[i]; LF_LINE[k] = lines[j] }
    }
    return k
}

# Reads a file that may be unreadable without failing the check (returns -1 and clears ERR).
function lines_quiet(path, arr,    n, saved) {
    saved = ERR
    n = p_lines(path, arr)
    if (ERR != saved) { ERR = saved; return -1 }
    return n
}

# The part of s (lower-cased) that matches an awk regular expression, "" when none (RX_OK tells them apart).
function rx(s, re) {
    RX_OK = match(tolower(s), re)
    return RX_OK ? substr(tolower(s), RSTART, RLENGTH) : ""
}

# The last run of digits in a string ("" when none).
function last_num(s) { if (!match(s, /[0-9]+[^0-9]*$/)) return ""; s = substr(s, RSTART, RLENGTH); sub(/[^0-9]+$/, "", s); return s }

# Is the character after the last rx() match a word boundary (end of text or not a letter, digit or _)?
function rx_wordend(s,    c) { c = substr(tolower(s), RSTART + RLENGTH, 1); return c == "" || c !~ /[a-z0-9_]/ }

# Adds v to arr[1..n] unless it is already there; returns the new count.
function add_unique(arr, n, v,    i) {
    for (i = 1; i <= n; i++) if (arr[i] == v) return n
    arr[++n] = v
    return n
}

# Sorts arr[1..n] as numbers.
function sort_num(arr, n,    i, j, t) {
    for (i = 2; i <= n; i++) {
        t = arr[i]
        for (j = i - 1; j >= 1 && arr[j] + 0 > t + 0; j--) arr[j + 1] = arr[j]
        arr[j + 1] = t
    }
}

# Shell start-up files that set defaults for every user: /etc/profile, bash.bashrc, bashrc and /etc/profile.d/*.sh.
function shell_profile_files(arr,    names, n, i, k) {
    arr[1] = "/etc/profile"; arr[2] = "/etc/bash.bashrc"; arr[3] = "/etc/bashrc"; k = 3
    n = p_dir_into("/etc/profile.d", names)
    for (i = 1; i <= n; i++) if (glob_match(names[i], "*.sh")) arr[++k] = "/etc/profile.d/" names[i]
    return k
}

# An octal string as a number ("027" -> 23).
function oct_num(s,    i, v) { v = 0; for (i = 1; i <= length(s); i++) v = v * 8 + substr(s, i, 1); return v }

# ---------------------------------------------------------------------------------------------
# Linux host firewall: FW_ACTIVE FW_DENY FW_PRODUCT FW_POLICY FW_DETAIL.

function linux_firewall(    text, notes, ufw, fwd, nft, ipt, zone, target, n, lines, i, inputs, drops, policy, rules, a) {
    if (FW_READY) return FW_ACTIVE
    FW_READY = 1; FW_ACTIVE = 0; FW_DENY = 0; FW_PRODUCT = ""; FW_POLICY = ""; FW_DETAIL = ""
    notes = ""
    ufw = p_run2("ufw", "status", "verbose")
    if (ufw) {
        text = CMD_OUT
        if (re_match(text, "Status:\\s*active")) {
            FW_ACTIVE = 1; FW_PRODUCT = "ufw"
            if (match(tolower(text), /default:[ \t]*[a-z0-9_]+[ \t]*\(incoming\)/)) {
                FW_POLICY = substr(tolower(text), RSTART, RLENGTH); sub(/^default:[ \t]*/, "", FW_POLICY); sub(/[ \t]*\(incoming\)$/, "", FW_POLICY)
                FW_DENY = (FW_POLICY == "deny" || FW_POLICY == "reject")
            }
            FW_DETAIL = "ufw status: active"
            return 1
        }
        notes = "ufw: " (re_match(text, "inactive") ? "inactive" : "unknown")
    }
    fwd = p_service("firewalld.service")
    if (fwd && tv_bool(SV["active"])) {
        zone = p_run1("firewall-cmd", "--get-default-zone") ? trim(first_line(CMD_OUT)) : ""
        target = p_run3("firewall-cmd", "--permanent", "--zone=" zone, "--get-target") ? trim(first_line(CMD_OUT)) : ""
        FW_ACTIVE = 1; FW_PRODUCT = "firewalld"; FW_POLICY = "zone " zone ", target " target
        FW_DENY = (target != "" && toupper(target) != "ACCEPT")
        FW_DETAIL = "firewalld is running"
        return 1
    }
    else if (fwd) notes = notes (notes != "" ? "; " : "") "firewalld: not running"
    nft = p_run2("nft", "list", "ruleset")
    if (nft && CMD_EXIT == 0) {
        n = split(CMD_OUT, lines, "\n"); inputs = 0; drops = 0
        for (i = 1; i <= n; i++) if (re_match(lines[i], "hook\\s+input\\b")) { inputs++; if (re_match(lines[i], "policy\\s+drop")) drops++ }
        if (inputs) {
            FW_ACTIVE = 1; FW_PRODUCT = "nftables"; FW_DENY = (drops > 0)
            FW_POLICY = FW_DENY ? "input chain policy drop" : "input chain policy accept"
            FW_DETAIL = inputs " nftables input chain(s)"
            return 1
        }
        notes = notes (notes != "" ? "; " : "") "nftables: no input chain"
    }
    ipt = p_run2("iptables", "-S", "INPUT")
    if (ipt && CMD_EXIT == 0) {
        n = split(CMD_OUT, lines, "\n"); policy = ""; rules = 0
        for (i = 1; i <= n; i++) {
            if (policy == "" && lines[i] ~ /^-P INPUT/) policy = lines[i]
            if (lines[i] ~ /^-A INPUT/) rules++
        }
        if (re_match(policy, "DROP|REJECT") || rules > 0) {
            FW_ACTIVE = 1; FW_PRODUCT = "iptables"; FW_POLICY = policy " (" rules " rule(s))"
            FW_DENY = re_match(policy, "DROP|REJECT")
            FW_DETAIL = "iptables INPUT rules"
            return 1
        }
        notes = notes (notes != "" ? "; " : "") "iptables: INPUT accepts everything"
    }
    if (!ufw && !fwd && !nft && !ipt) notes = notes (notes != "" ? "; " : "") "no firewall tools found"
    FW_DETAIL = notes
    return 0
}

# ---------------------------------------------------------------------------------------------
# macOS password policy from a configuration profile (com.apple.mobiledevice.passwordpolicy) and
# "pwpolicy -getaccountpolicies": PP_MINLEN PP_MAXFAIL PP_MAXAGE PP_HISTORY ("" when not set), PP_SOURCE.

function mac_password_policy(    keys, names, i, v, text, found, low, t) {
    if (PP_READY) return
    PP_READY = 1; PP_MINLEN = ""; PP_MAXFAIL = ""; PP_MAXAGE = ""; PP_HISTORY = ""; PP_SOURCE = ""
    split("minLength maxFailedAttempts maxPINAgeInDays pinHistory", keys, " ")
    for (i = 1; i <= 4; i++) {
        v = p_pref("com.apple.mobiledevice.passwordpolicy", keys[i])
        if (v == "z") continue
        v = int(tv_num(v))
        if (i == 1) PP_MINLEN = v; else if (i == 2) PP_MAXFAIL = v; else if (i == 3) PP_MAXAGE = v; else PP_HISTORY = v
        if (PP_SOURCE == "") PP_SOURCE = "profile"
    }
    if (p_run1("pwpolicy", "-getaccountpolicies") && CMD_EXIT == 0) {
        text = CMD_OUT; low = tolower(text); found = 0
        if (PP_MINLEN == "" && match(low, /matches[ \t\r\n]+'\.\{[0-9]+,/)) { t = substr(low, RSTART, RLENGTH); gsub(/[^0-9]/, "", t); PP_MINLEN = t + 0; found = 1 }
        if (PP_MAXFAIL == "" && (t = plist_int(low, "policyattributemaximumfailedauthentications")) != "") { PP_MAXFAIL = t; found = 1 }
        if (PP_MAXAGE == "" && (t = plist_int(low, "policyattributeexpireseveryndays")) != "") { PP_MAXAGE = t; found = 1 }
        if (PP_HISTORY == "" && (t = plist_int(low, "policyattributepasswordhistorydepth")) != "") { PP_HISTORY = t; found = 1 }
        if (found) PP_SOURCE = PP_SOURCE (PP_SOURCE != "" ? ", " : "") "pwpolicy"
    }
}

# "<key>name</key> <integer>N</integer>" in (lower-case) plist text -> N, "" when absent.
function plist_int(text, name,    t) {
    if (!match(text, "<key>" name "</key>[ \t\r\n]*<integer>[0-9]+")) return ""
    t = substr(text, RSTART, RLENGTH); sub(/^.*<integer>/, "", t)
    return t + 0
}
