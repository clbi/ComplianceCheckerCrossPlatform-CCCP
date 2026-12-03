# Script checks: Linux accounts, password storage, umask, session timeout and administrators.
# Metadata is in accounts.json; each function is named script_<test.function>.

function script_lnx_acc_020(    n, i, names, k) {
    n = unix_shadow(); if (ERR != "") return
    k = 0
    for (i = 1; i <= n; i++) if (SH_HASH[i] == "") k = add_unique(names, k, SH_NAME[i])
    n = unix_accounts(); if (ERR != "") return
    for (i = 1; i <= n; i++) if (PW_PASS[i] == "") k = add_unique(names, k, PW_NAME[i])
    if (k) return res("Fail", tv_slist(names, k), tv_s("(none)"), "Accounts without a password: " join_arr(names, k, ", "))
    return res("Pass", tv_s("(none)"), tv_s("(none)"), "Every account has a password or is locked")
}

function script_lnx_acc_021(    n, i, zero, k, extra) {
    n = unix_accounts(); if (ERR != "") return
    k = 0; extra = 0
    for (i = 1; i <= n; i++) if (PW_UID[i] == 0) { zero[++k] = PW_NAME[i]; if (PW_NAME[i] != "root") extra++ }
    return res(extra ? "Fail" : "Pass", tv_slist(zero, k), tv_s("root"), "UID 0 accounts: " join_arr(zero, k, ", "))
}

# Group-Object: keys sorted, members in their original order.
function dup_groups(keys, names, n, numeric, label, mode, dups, nd,    uk, nk, i, j, c, list, nl) {
    nk = 0
    for (i = 1; i <= n; i++) nk = add_unique(uk, nk, keys[i])
    if (numeric) sort_num(uk, nk); else sort_arr(uk, nk)
    for (j = 1; j <= nk; j++) {
        c = 0; nl = 0
        for (i = 1; i <= n; i++) if (keys[i] == uk[j]) { c++; list[++nl] = names[i] }
        if (c < 2) continue
        dups[++nd] = (mode == "names") ? label " " uk[j] ": " join_arr(list, nl, ", ") : label " " uk[j] " x" c
    }
    return nd
}

function script_lnx_acc_022(    n, i, uk, un, lines, m, f, gk, gn, ng, dups, nd) {
    n = unix_accounts(); if (ERR != "") return
    for (i = 1; i <= n; i++) { uk[i] = PW_UID[i]; un[i] = PW_NAME[i] }
    m = lines_quiet("/etc/group", lines); ng = 0
    for (i = 1; i <= m; i++) if (lines[i] ~ /^[^#:]+:[^:]*:[0-9]+:/) { split(lines[i], f, ":"); ng++; gk[ng] = f[3]; gn[ng] = f[1] }
    nd = 0
    nd = dup_groups(uk, un, n, 1, "UID", "names", dups, nd)
    nd = dup_groups(un, un, n, 0, "user", "count", dups, nd)
    nd = dup_groups(gk, gn, ng, 0, "GID", "names", dups, nd)
    nd = dup_groups(gn, gn, ng, 0, "group", "count", dups, nd)
    if (nd) return res("Fail", tv_slist(dups, nd), tv_s("(no duplicates)"), "Duplicates: " join_arr(dups, nd, "; "))
    return res("Pass", tv_s("(none)"), tv_s("(no duplicates)"), n " users and " ng " groups, no duplicates")
}

function script_lnx_acc_023(    uidmin, n, i, bad, k, nm) {
    uidmin = int(login_defs("UID_MIN", 1000))
    n = unix_accounts(); if (ERR != "") return
    k = 0
    for (i = 1; i <= n; i++) {
        nm = PW_NAME[i]
        if (PW_UID[i] < uidmin && nm != "root" && nm != "sync" && nm != "shutdown" && nm != "halt" && PW_UID[i] != 65534 && PW_SHELL[i] != "" && tolower(PW_SHELL[i]) !~ /\/(nologin|false)$/)
            bad[++k] = nm " (" PW_SHELL[i] ")"
    }
    if (k) return res("Fail", tv_slist(bad, k), tv_s("nologin / false"), "System accounts with a login shell: " join_arr(bad, k, ", "))
    return res("Pass", tv_s("(none)"), tv_s("nologin / false"), "All system accounts use nologin or false")
}

function script_lnx_acc_024(    src, val, nv, ld, files, nf, i, lines, m, j, t, weak, nw, acts, mk) {
    nv = 0
    ld = login_defs("UMASK", "")
    if (ld != "") { nv++; src[nv] = "/etc/login.defs"; val[nv] = ld }
    nf = shell_profile_files(files)
    for (i = 1; i <= nf; i++) {
        m = lines_quiet(files[i], lines)
        for (j = 1; j <= m; j++) {
            t = rx(lines[j], "^[" SPACES "]*umask[" SPACES "]+[0-9][0-9][0-9][0-9]?")
            if (RX_OK && rx_wordend(lines[j])) { nv++; src[nv] = files[i]; val[nv] = last_num(t) }
        }
    }
    if (!nv) return res("Fail", tv_s("(not set)"), tv_s("027 or stricter"), "No default umask is configured (the shell default 022 applies)")
    nw = 0
    for (i = 1; i <= nv; i++) {
        acts[i] = src[i] ": " val[i]
        mk = oct_num(val[i])
        if (!(bit_set(mk, 0) && bit_set(mk, 1) && bit_set(mk, 2) && bit_set(mk, 4))) weak[++nw] = src[i] " (" val[i] ")"   # 027 = group w, other rwx
    }
    if (nw) return res("Fail", tv_slist(acts, nv), tv_s("027 or stricter"), "Permissive umask in: " join_arr(weak, nw, ", "))
    return res("Pass", tv_slist(acts, nv), tv_s("027 or stricter"), "The default umask is 027 or stricter")
}

function script_lnx_acc_025(    max, files, nf, i, lines, m, j, t, nfound, acts, vals, ok, sp) {
    max = int(param("InactivityTimeoutSeconds", 900))
    sp = "[" SPACES "]"
    nf = shell_profile_files(files); nfound = 0
    for (i = 1; i <= nf; i++) {
        m = lines_quiet(files[i], lines)
        for (j = 1; j <= m; j++) {
            t = rx(lines[j], "^" sp "*(readonly" sp "+|export" sp "+|declare" sp "+-[rx]+" sp "+|typeset" sp "+-[rx]+" sp "+)?tmout=[0-9]+")
            if (RX_OK) { nfound++; vals[nfound] = last_num(t) + 0; acts[nfound] = files[i] ": TMOUT=" vals[nfound] }
        }
    }
    if (!nfound) return res("Fail", tv_s("(not set)"), tv_s("1.." max " seconds"), "TMOUT is not set")
    ok = 1
    for (i = 1; i <= nfound; i++) if (vals[i] < 1 || vals[i] > max) ok = 0
    return res(ok ? "Pass" : "Fail", tv_slist(acts, nfound), tv_s("1.." max " seconds"), "TMOUT = " join_arr(vals, nfound, ", "))
}

function script_lnx_acc_026(    max, n, i, withpw, bad, k, h) {
    max = int(param("MaxPasswordAgeDays", 365))
    n = unix_shadow(); if (ERR != "") return
    withpw = 0; k = 0
    for (i = 1; i <= n; i++) {
        h = SH_HASH[i]
        if (h == "" || h ~ /^[!*]/) continue
        withpw++
        if (SH_MAX[i] == "" || SH_MAX[i] > max || SH_MAX[i] < 1) bad[++k] = SH_NAME[i] " (" (SH_MAX[i] == "" ? "none" : SH_MAX[i]) ")"
    }
    if (k) return res("Fail", tv_slist(bad, k), tv_s("<= " max " days"), "Accounts with a longer or no maximum password age: " join_arr(bad, k, ", "))
    return res("Pass", tv_s("(none)"), tv_s("<= " max " days"), withpw " account(s) with a password, all expire within " max " days")
}

function script_lnx_acc_027(    n, i, h, weak, k) {
    n = unix_shadow(); if (ERR != "") return
    k = 0
    for (i = 1; i <= n; i++) {
        h = SH_HASH[i]; sub(/^!+/, "", h)
        if (h != "" && h !~ /^\*/ && (substr(h, 1, 3) == "$1$" || substr(h, 1, 1) != "$")) weak[++k] = SH_NAME[i]
    }
    if (k) return res("Fail", tv_slist(weak, k), tv_s("SHA-512 / yescrypt"), "Weak password hashes for: " join_arr(weak, k, ", "))
    return res("Pass", tv_s("(none)"), tv_s("SHA-512 / yescrypt"), "No DES or MD5 password hashes")
}

function script_lnx_acc_028(    min, lines, n, v, files, i, m, j, t, ok) {
    min = 60 * int(param("LockoutDurationMinutes", 15))
    n = lines_quiet("/etc/security/faillock.conf", lines)
    v = ""
    if (n > 0) { v = config_value(lines, n, "unlock_time", "="); if (!CV_FOUND) v = "" }
    if (v == "") {
        files[1] = "/etc/pam.d/common-auth"; files[2] = "/etc/pam.d/system-auth"
        for (i = 1; i <= 2; i++) {
            m = lines_quiet(files[i], lines)
            for (j = 1; j <= m; j++) { t = rx(lines[j], "pam_faillock\\.so.*unlock_time=[0-9]+"); if (RX_OK) v = last_num(t) }
        }
    }
    if (v == "") v = 600   # pam_faillock default
    ok = (int(v) == 0 || int(v) >= min)
    return res(ok ? "Pass" : "Fail", tv_s(v " seconds"), tv_s("0 or >= " min " seconds"), "unlock_time = " v " seconds")
}

function script_lnx_acc_029(    min, v, conf, nc, pamon, files, i, m, j, l, lines, t, c) {
    min = int(param("PasswordHistory", 24))
    v = ""; pamon = 0
    nc = lines_quiet("/etc/security/pwhistory.conf", conf)
    files[1] = "/etc/pam.d/common-password"; files[2] = "/etc/pam.d/system-auth"; files[3] = "/etc/pam.d/password-auth"
    for (i = 1; i <= 3; i++) {
        m = lines_quiet(files[i], lines)
        for (j = 1; j <= m; j++) {
            l = tolower(lines[j])
            if (l ~ "^[" SPACES "]*#") continue
            if (index(l, "pam_pwhistory.so")) pamon = 1
            t = rx(l, "pam_(pwhistory|unix)\\.so.*[^a-z0-9_]remember=[0-9]+")
            if (RX_OK) { v = last_num(t) + 0; pamon = 1 }
        }
    }
    if (v == "" && pamon && nc > 0) { c = config_value(conf, nc, "remember", "="); if (CV_FOUND) v = int(c) }
    if (!pamon) return res("Fail", tv_s("(not configured)"), tv_s(">= " min), "Neither pam_pwhistory nor pam_unix remember= is configured")
    if (v == "") v = 10   # pam_pwhistory default
    return res(v >= min ? "Pass" : "Fail", tv_n(v), tv_s(">= " min), "Password history remembers " v " password(s)")
}

function script_lnx_acc_030(    pk, max, idle, lock, dbs, nd, i, files, nf, j, lines, m, k, t, sp, ok, idt, lkt) {
    if (!packages_matching("^(gnome-shell|gdm3|gdm)$", pk)) return res("NotApplicable", "z", "z", "GNOME is not installed; check the screen lock of the desktop in use manually")
    max = int(param("InactivityTimeoutSeconds", 900))
    idle = ""; lock = ""; sp = "[" SPACES "]"
    nd = p_dir_into("/etc/dconf/db", dbs)
    for (i = 1; i <= nd; i++) {
        if (!glob_match(dbs[i], "*.d")) continue
        delete files
        nf = p_dir_into("/etc/dconf/db/" dbs[i], files)
        for (j = 1; j <= nf; j++) {
            if (files[j] == "locks") continue
            m = lines_quiet("/etc/dconf/db/" dbs[i] "/" files[j], lines)
            for (k = 1; k <= m; k++) {
                t = rx(lines[k], "^" sp "*idle-delay" sp "*=" sp "*(uint32" sp "+)?[0-9]+"); if (RX_OK) idle = last_num(t) + 0
                t = rx(lines[k], "^" sp "*lock-enabled" sp "*=" sp "*(true|false)"); if (RX_OK) lock = (t ~ /true$/) ? "True" : "False"
            }
        }
    }
    ok = (lock == "True" && idle != "" && idle >= 1 && idle <= max)
    idt = (idle == "") ? "(not set)" : idle
    lkt = (lock == "") ? "(not set)" : lock
    return res(ok ? "Pass" : "Fail", tv_s("idle-delay=" idt ", lock-enabled=" lkt), tv_s("idle-delay 1.." max ", lock-enabled=true"),
        "GNOME system settings: idle-delay " (idle == "" ? "not set" : idle " s") ", lock-enabled " (lock == "" ? "not set" : lock))
}

function script_lnx_priv_010(    max, groups, g, mem, nm, i, all, k) {
    max = int(param("MaxLocalAdmins", 3))
    split("sudo wheel admin", groups, " "); k = 0
    for (g = 1; g <= 3; g++) {
        delete mem
        nm = group_members(groups[g], mem)
        if (ERR != "") return
        for (i = 1; i <= nm; i++) if (mem[i] != "" && mem[i] != "root") k = add_unique(all, k, mem[i])
    }
    return res(k <= max ? "Pass" : "Fail", tv_n(k), tv_s("<= " max), k " administrator(s)" (k ? ": " join_arr(all, k, ", ") : ""))
}
