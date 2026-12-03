# Script checks for macOS: release lifecycle, pending updates, XProtect, password policy, administrators
# and file permissions. Metadata is in macos.json.

function script_mac_upd_001(    data, ver, major, vp, p, i, rel, end, days, est, name) {
    data = data_json("unix-lifecycle.json"); if (ERR != "") return
    ver = os_text("Version"); split(ver, vp, "."); major = int(vp[1])
    rel = ""; p = jchild(data, "macos")
    if (p != "") for (i = 1; i <= JN[p]; i++) if (int(jstr(p SUBSEP i, "major")) == major) { rel = p SUBSEP i; break }
    if (rel == "") return res("Fail", tv_s("macOS " ver), tv_s("a supported release"), "macOS " major " is not in the lifecycle table: it is either too old or newer than the table (update data/unix-lifecycle.json)")
    end = parse_date(jstr(rel, "end")); name = jstr(rel, "name")
    days = ps_int((end - now()) / 86400)
    est = jtrue(rel, "estimated") ? " (estimated)" : ""
    if (days < 0) return res("Fail", tv_s(name), tv_s("supported"), name " stopped receiving security updates around " date_fmt(end) est)
    return res("Pass", tv_s(name " " ver), tv_s("supported"), name " is supported until about " date_fmt(end) est)
}

# One RecommendedUpdates entry as "Display Name Display Version".
function mac_update_name(p) { return trim(jstr(p, "Display Name") " " jstr(p, "Display Version")) }

function script_mac_upd_007(    maxage, v, p, i, names, k, last, when, age) {
    maxage = int(param("MaxPatchAgeDays", 35))
    v = p_pref("com.apple.SoftwareUpdate", "RecommendedUpdates"); p = PREF_PATH; k = 0
    if (p != "" && J[p] == "[") { for (i = 1; i <= JN[p]; i++) if (J[p SUBSEP i] == "{") names[++k] = mac_update_name(p SUBSEP i) }
    else if (p != "" && J[p] == "{") names[++k] = mac_update_name(p)
    if (k) return res("Fail", tv_slist(names, k), tv_s("no pending updates"), "Pending updates: " join_arr(names, k, ", "))
    last = tv_text(p_pref("com.apple.SoftwareUpdate", "LastFullSuccessfulDate"))
    if (last == "") return res("Fail", tv_s("(never)"), tv_s("checked within " maxage " days"), "No successful software update check is recorded")
    when = parse_date(last)
    if (when < 0) { ERR = "Unreadable LastFullSuccessfulDate '" last "'"; return }
    age = ps_int((now() - when) / 86400)
    return res(age <= maxage ? "Pass" : "Fail", tv_s("last check " age " day(s) ago"), tv_s("checked within " maxage " days"),
        "No pending updates; last successful check " date_fmt(when) " (" age " day(s) ago)")
}

function script_mac_mal_001(    max, paths, i, path, age, ver) {
    max = 60
    paths[1] = "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist"
    paths[2] = "/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist"
    path = ""
    for (i = 1; i <= 2; i++) if (p_stat(paths[i])) { path = paths[i]; break }
    if (path == "") return res("Fail", tv_s("(missing)"), tv_s("XProtect present"), "The XProtect bundle was not found")
    age = ps_int((now() - ST_MTIME) / 86400)
    ver = tv_text(p_pref(path, "CFBundleShortVersionString"))
    return res(age <= max ? "Pass" : "Fail", tv_s("version " ver ", " age " day(s) old"), tv_s("<= " max " days old"), "XProtect definitions version " ver " were updated " age " day(s) ago")
}

function script_mac_acc_020(    min) {
    min = int(param("MinPasswordLength", 14))
    mac_password_policy()
    if (PP_MINLEN == "") return res("Fail", tv_s("(not set)"), tv_s(">= " min), "No minimum password length is configured")
    return res(PP_MINLEN >= min ? "Pass" : "Fail", tv_n(PP_MINLEN), tv_s(">= " min), "Minimum password length " PP_MINLEN " (" PP_SOURCE ")")
}

function script_mac_acc_021(    max, ok) {
    max = int(param("LockoutThreshold", 5))
    mac_password_policy()
    if (PP_MAXFAIL == "") return res("Fail", tv_s("(not set)"), tv_s("1.." max), "No account lockout is configured")
    ok = (PP_MAXFAIL >= 1 && PP_MAXFAIL <= max)
    return res(ok ? "Pass" : "Fail", tv_n(PP_MAXFAIL), tv_s("1.." max), "Accounts lock after " PP_MAXFAIL " failed attempts")
}

function script_mac_acc_022(    max, ok) {
    max = int(param("MaxPasswordAgeDays", 365))
    mac_password_policy()
    if (PP_MAXAGE == "") return res("Fail", tv_s("(not set)"), tv_s("1.." max " days"), "Passwords never expire")
    ok = (PP_MAXAGE >= 1 && PP_MAXAGE <= max)
    return res(ok ? "Pass" : "Fail", tv_n(PP_MAXAGE), tv_s("1.." max " days"), "Passwords expire after " PP_MAXAGE " days")
}

function script_mac_acc_023(    min) {
    min = int(param("PasswordHistory", 24))
    mac_password_policy()
    if (PP_HISTORY == "") return res("Fail", tv_s("(not set)"), tv_s(">= " min), "No password history is configured")
    return res(PP_HISTORY >= min ? "Pass" : "Fail", tv_n(PP_HISTORY), tv_s(">= " min), "Password history remembers " PP_HISTORY " password(s)")
}

function script_mac_acc_024(    a, text, enabled, st) {
    a[1] = "."; a[2] = "-read"; a[3] = "/Users/root"; a[4] = "AuthenticationAuthority"
    if (!p_cmd("dscl", a, 4)) return res("Error", "z", "z", "dscl is not available")
    text = CMD_OUT " " CMD_ERR
    gsub(/[\r\n]/, " ", text)
    enabled = (CMD_EXIT == 0 && re_match(text, "AuthenticationAuthority:\\s*\\S") && !re_match(text, "No such key"))
    st = enabled ? "enabled" : "disabled"
    return res(enabled ? "Fail" : "Pass", tv_s(st), tv_s("disabled"), "The root account is " st)
}

function script_mac_acc_025(    max, a, text, f, n, i, mem, k) {
    max = int(param("MaxLocalAdmins", 3))
    a[1] = "."; a[2] = "-read"; a[3] = "/Groups/admin"; a[4] = "GroupMembership"
    if (!p_cmd("dscl", a, 4) || CMD_EXIT != 0) return res("Error", "z", "z", "The admin group could not be read")
    text = CMD_OUT
    gsub(/[\r\n]/, " ", text)
    sub("^[" SPACES "]*[Gg][Rr][Oo][Uu][Pp][Mm][Ee][Mm][Bb][Ee][Rr][Ss][Hh][Ii][Pp]:[" SPACES "]*", "", text)
    n = split(text, f, "[" SPACES "]+"); k = 0
    for (i = 1; i <= n; i++) if (f[i] != "" && f[i] != "root") mem[++k] = f[i]
    return res(k <= max ? "Pass" : "Fail", tv_n(k), tv_s("<= " max), k " administrator(s)" (k ? ": " join_arr(mem, k, ", ") : ""))
}

function script_mac_file_001(    names, n, i, h, lh, rows, nr, bad, nb) {
    n = p_dir_into("/Users", names); nr = 0; nb = 0
    for (i = 1; i <= n; i++) {
        h = names[i]; lh = tolower(h)
        if (lh == "shared" || lh == "guest" || lh == "deleted users" || substr(h, 1, 1) == ".") continue
        if (!p_stat("/Users/" h) || ST_TYPE != "Directory") continue
        rows[++nr] = h " " ST_MODE
        if (!op_test(tv_s(ST_MODE), "modeMax", tv_s("0711"))) bad[++nb] = h " (" ST_MODE ")"
    }
    if (nb) return res("Fail", tv_slist(rows, nr), tv_s("0711 or stricter"), "Readable home folders: " join_arr(bad, nb, ", "))
    return res("Pass", tv_slist(rows, nr), tv_s("0711 or stricter"), nr " home folder(s) are private")
}

function script_mac_file_002(    names, n, i, apps, bad, nb, m) {
    n = p_dir_into("/Applications", names); apps = 0; nb = 0
    for (i = 1; i <= n; i++) {
        if (!glob_match(names[i], "*.app")) continue
        apps++
        if (!p_stat("/Applications/" names[i])) continue
        m = mode_num(tv_s(ST_MODE))
        if (m >= 0 && bit_set(m, 1)) bad[++nb] = names[i]
    }
    if (nb) return res("Fail", tv_slist(bad, nb), tv_s("(none)"), "World-writable applications: " join_arr(bad, nb, ", "))
    return res("Pass", tv_s("(none)"), tv_s("(none)"), apps " application(s) checked")
}
