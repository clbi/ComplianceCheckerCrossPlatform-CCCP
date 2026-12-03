# types.awk - test types for macOS and Linux checks. Each takes the JSON path of a test definition, reads
# through the provider and sets the result: R_ST (Pass|Fail|Error|NotApplicable|Skipped), R_ACT and R_EXP
# (tagged values) and R_MSG. Software tests also fill R_EVN / R_EVNAME[i] / R_EVVER[i] (evidence).
#
#   sysctl configValue fileLine jsonValue filePermission kernelModule mount sshd preference browserPolicy command
#   package service file software os all any not script shell
#
# New test types: add a function t_<type>(T) and a line in eval_test().

function res(st, act, ex, msg) { R_ST = st; R_ACT = act; R_EXP = ex; R_MSG = msg; return st }

function eval_test(T,    type) {
    R_EVN = 0
    if (T == "" || J[T] != "{") { ERR = "Test definition is missing"; return res("Error", "z", "z", ERR) }
    type = tolower(jstr(T, "type"))
    if (type == "") { ERR = "Test definition has no \"type\"."; return res("Error", "z", "z", ERR) }
    if (type == "sysctl") return t_sysctl(T)
    if (type == "configvalue") return t_configvalue(T)
    if (type == "fileline") return t_fileline(T)
    if (type == "jsonvalue") return t_jsonvalue(T)
    if (type == "filepermission") return t_filepermission(T)
    if (type == "kernelmodule") return t_kernelmodule(T)
    if (type == "mount") return t_mount(T)
    if (type == "sshd") return t_sshd(T)
    if (type == "preference") return t_preference(T)
    if (type == "browserpolicy") return t_browserpolicy(T)
    if (type == "command") return t_command(T)
    if (type == "package") return t_package(T)
    if (type == "service") return t_service(T)
    if (type == "file") return t_file(T)
    if (type == "software") return t_software(T)
    if (type == "os") return t_os(T)
    if (type == "all") return t_all(T)
    if (type == "any") return t_any(T)
    if (type == "not") return t_not(T)
    if (type == "script") return t_script(T)
    if (type == "shell") return t_shell(T)
    ERR = "Unknown test type '" jstr(T, "type") "'."
    return res("Error", "z", "z", ERR)
}

# Does the test (or a nested test) need root? (sshd -T does.)
function test_needs_root(T,    i, p) {
    if (T == "" || J[T] != "{") return 0
    if (tolower(jstr(T, "type")) == "sshd") return 1
    p = jchild(T, "tests")
    if (p != "" && J[p] == "[") for (i = 1; i <= JN[p]; i++) if (test_needs_root(p SUBSEP i)) return 1
    p = jchild(T, "test")
    if (p != "" && test_needs_root(p)) return 1
    return 0
}

# "$param:Name" references in expected values are replaced with profile parameters.
function resolve_param(v,    n, arr, i, out, name) {
    if (substr(v, 1, 1) == "l") {
        n = tv_items(v, arr)
        for (i = 1; i <= n; i++) arr[i] = resolve_param(arr[i])
        return tv_list(arr, n)
    }
    if (v ~ /^s\$param:[A-Za-z0-9_]+$/) {
        name = substr(v, 9)
        if (tolower(name) in PARAM) return PARAM[tolower(name)]
        ERR = "Unknown profile parameter '" name "'."
        return "z"
    }
    return v
}

function on_missing_status(T, def,    m) {
    m = tolower(jstr(T, "onMissing"))
    if (m == "") m = def
    if (m == "pass") return "Pass"
    if (m == "notapplicable") return "NotApplicable"
    if (m == "error") return "Error"
    if (m == "fail") return "Fail"
    return (def == "notapplicable") ? "NotApplicable" : "Fail"
}

# Resolve-WCComparison: read a value, compare it, handle missing values.
function compare(act, T, subject, mm,    op, ex, etext, lop, missing, st, msg, ok) {
    op = jstr(T, "operator"); if (op == "") op = "eq"
    lop = tolower(op)
    ex = resolve_param(jtyped(jchild(T, "expected")))
    etext = fmt_expected(op, ex)
    missing = (act == "z" || act == "") || (act == "s" && jtrue(T, "emptyIsMissing"))
    if (missing && lop != "exists" && lop != "notexists" && lop != "empty" && lop != "notempty") {
        st = on_missing_status(T, "fail")
        msg = jstr(T, "missingMessage")
        if (msg == "") msg = (mm != "") ? mm : subject " is not configured"
        if (st == "Pass") msg = msg " (the default is compliant)"
        return res(st, "z", "s" etext, msg)
    }
    ok = op_test(act, op, ex)
    if (OP_ERR != "") { ERR = OP_ERR; return res("Error", act, "s" etext, OP_ERR) }
    return res(ok ? "Pass" : "Fail", act, "s" etext, subject " = " tv_fmt(act))
}

# "path", "paths" and wildcards in any path segment (e.g. /etc/postgresql/*/main/postgresql.conf).
function resolve_paths(T, out,    n, list, nl, i, p, j, seen, got, ng, k) {
    nl = 0
    p = jchild(T, "path")
    if (p != "") { if (J[p] == "[") { for (j = 1; j <= JN[p]; j++) list[++nl] = jstr(p SUBSEP j) } else if (jstr(p) != "") list[++nl] = jstr(p) }
    p = jchild(T, "paths")
    if (p != "") { if (J[p] == "[") { for (j = 1; j <= JN[p]; j++) list[++nl] = jstr(p SUBSEP j) } else if (jstr(p) != "") list[++nl] = jstr(p) }
    n = 0
    for (i = 1; i <= nl; i++) {
        if (list[i] !~ /[*?[]/) { if (!(list[i] in seen)) { seen[list[i]] = 1; out[++n] = list[i] }; continue }
        ng = glob_paths(list[i], got)
        for (k = 1; k <= ng; k++) if (!(got[k] in seen)) { seen[got[k]] = 1; out[++n] = got[k] }
    }
    return n
}

# Expands a path with wildcards in any segment into existing paths (sorted per directory level).
function glob_paths(pat, out,    segs, ns, cur, nc, nxt, nn, i, j, k, m, names, s, base) {
    ns = split(pat, segs, "/")
    nc = 1; cur[1] = ""
    for (i = 2; i <= ns; i++) {
        s = segs[i]; nn = 0
        if (s == "") continue
        for (k = 1; k <= nc; k++) {
            base = cur[k]
            if (s ~ /[*?[]/) {
                m = p_dir_into(base == "" ? "/" : base, names)
                for (j = 1; j <= m; j++) if (glob_match(names[j], s)) nxt[++nn] = base "/" names[j]
            }
            else nxt[++nn] = base "/" s
        }
        delete cur
        for (k = 1; k <= nn; k++) cur[k] = nxt[k]
        nc = nn
        delete nxt
        if (nc == 0) break
    }
    m = 0
    for (k = 1; k <= nc; k++) if (cur[k] != "" && p_stat(cur[k])) out[++m] = cur[k]
    return m
}

# The raw "path"/"paths" text for messages.
function raw_paths(T,    p, j, out) {
    out = ""
    p = jchild(T, "path")
    if (p != "") { if (J[p] == "[") { for (j = 1; j <= JN[p]; j++) out = out (out != "" ? ", " : "") jstr(p SUBSEP j) } else if (jstr(p) != "") out = jstr(p) }
    p = jchild(T, "paths")
    if (p != "") { if (J[p] == "[") { for (j = 1; j <= JN[p]; j++) out = out (out != "" ? ", " : "") jstr(p SUBSEP j) } else if (jstr(p) != "") out = out (out != "" ? ", " : "") jstr(p) }
    return out
}

function basename(p) { sub(/\/+$/, "", p); sub(/^.*\//, "", p); return p }

# Get-WCConfigValue: "key value" / "key = value" (last match wins, comments ignored, inline "# ..." removed).
# Sets CV_FOUND. sep: "" for "=" or whitespace, otherwise that separator.
# section: only lines inside that INI section ("[mysqld]") count.
function config_value(lines, n, key, sep, section,    i, l, t, rest, v, found, kl, insec, sn) {
    CV_FOUND = 0; v = ""; kl = length(key); insec = (section == "")
    for (i = 1; i <= n; i++) {
        l = lines[i]
        if (l ~ /^[ \t]*[#;]/) continue
        t = l; sub(/^[ \t]+/, "", t)
        if (section != "" && substr(t, 1, 1) == "[" && index(t, "]") > 2) {
            sn = trim(substr(t, 2, index(t, "]") - 2)); insec = (sn == section); continue
        }
        if (!insec) continue
        if (tolower(substr(t, 1, kl)) != tolower(key)) continue
        rest = substr(t, kl + 1)
        if (sep != "") {
            sub(/^[ \t]+/, "", rest)
            if (substr(rest, 1, length(sep)) != sep) continue
            rest = substr(rest, length(sep) + 1)
            sub(/^[ \t]+/, "", rest)
        }
        else if (rest ~ /^[ \t]*=/) { sub(/^[ \t]*=[ \t]*/, "", rest) }
        else if (rest ~ /^[ \t]+/) { sub(/^[ \t]+/, "", rest) }
        else continue
        sub(/[ \t\r]+$/, "", rest)
        sub(/[ \t]+#.*$/, "", rest)
        v = rest; CV_FOUND = 1
    }
    if (CV_FOUND && length(v) >= 2 && substr(v, 1, 1) == "\"" && substr(v, length(v), 1) == "\"") v = substr(v, 2, length(v) - 2)
    return v
}

# ---------------------------------------------------------------------------------------------

# A value in a JSON file ("name" walks nested objects with "/"); the last file that sets it wins.
function t_jsonvalue(T,    files, n, i, txt, root, v, value, from, name, q) {
    name = jstr(T, "name"); value = "z"; from = ""
    n = resolve_paths(T, files)
    for (i = 1; i <= n; i++) {
        if (p_lines(files[i], txt) < 0) continue
        root = "JV" SUBSEP i
        if (!json_load_text(p_text(files[i]), root)) { ERR = "Invalid JSON in " files[i] ": " JSON_ERROR; return res("Error", "z", "z", ERR) }
        q = jwalk(root, name)
        v = (q != "") ? jtyped(q) : "z"
        if (v != "z") { value = v; from = files[i] }
        json_clear(root)
    }
    compare(value, T, name, "")
    if (from != "") R_MSG = R_MSG " (" from ")"
    return R_ST
}

function t_sysctl(T,    name) {
    name = jstr(T, "name")
    return compare(p_sysctl(name), T, "sysctl " name, "")
}

function t_configvalue(T,    files, n, i, lines, k, v, value, from, key, sep, sec) {
    key = jstr(T, "key"); sep = jstr(T, "separator"); sec = jstr(T, "section")
    value = "z"; from = ""
    n = resolve_paths(T, files)
    for (i = 1; i <= n; i++) {
        k = p_lines(files[i], lines)
        if (k < 0) continue
        v = config_value(lines, k, key, sep, sec)
        if (CV_FOUND) { value = "s" v; from = files[i] }
    }
    compare(value, T, (sec != "" ? "[" sec "] " : "") key, "")
    if (from != "") R_MSG = R_MSG " (" from ")"
    return R_ST
}

function t_fileline(T,    want, files, n, i, lines, k, j, l, hits, nh, found, pat, subject, st, inc, act, exptext, a5) {
    want = jhas(T, "expected") ? tv_bool(jtyped(jchild(T, "expected"))) : 1
    pat = jstr(T, "pattern"); inc = jtrue(T, "includeComments")
    n = resolve_paths(T, files)
    nh = 0; found = 0
    for (i = 1; i <= n; i++) {
        k = p_lines(files[i], lines)
        if (k < 0) continue
        found++
        for (j = 1; j <= k; j++) {
            l = lines[j]
            if (!inc && l ~ /^[ \t]*#/) continue
            if (re_match(l, pat)) hits[++nh] = basename(files[i]) ": " trim(l)
        }
    }
    subject = ""
    for (i = 1; i <= n && i <= 3; i++) subject = subject (i > 1 ? ", " : "") files[i]
    if (subject == "") subject = raw_paths(T)
    exptext = want ? "a line matching /" pat "/" : "no line matching /" pat "/"
    if (found == 0) {
        st = on_missing_status(T, want ? "fail" : "pass")
        return res(st, "s(file not found)", "s" exptext, subject " not found")
    }
    if (nh > 0) { for (i = 1; i <= nh && i <= 5; i++) a5[i] = hits[i]; act = tv_slist(a5, (nh < 5) ? nh : 5) }
    else act = "s(no matching line)"
    return res(((nh > 0) == want) ? "Pass" : "Fail", act, "s" exptext, (nh > 0) ? nh " matching line(s) in " subject : "No line matching /" pat "/ in " subject)
}

function t_filepermission(T,    files, n, i, maxm, ownp, grpp, ownv, grpv, exptext, rows, bad, texts, nb, probs, msg, st, okc, badmsg) {
    maxm = jstr(T, "maxMode")
    ownv = jtyped(jchild(T, "owner")); grpv = jtyped(jchild(T, "group"))
    exptext = ""
    if (maxm != "") exptext = "mode <= " maxm
    if (ownv != "z") exptext = exptext (exptext != "" ? ", " : "") "owner " str_replace(tv_text(ownv), " ", "|")
    if (grpv != "z") exptext = exptext (exptext != "" ? ", " : "") "group " str_replace(tv_text(grpv), " ", "|")
    n = resolve_paths(T, files)
    rows = 0; nb = 0; badmsg = ""
    for (i = 1; i <= n; i++) {
        if (!p_stat(files[i])) continue
        rows++
        probs = ""
        if (maxm != "" && !op_test("s" ST_MODE, "modeMax", "s" maxm)) probs = "mode " ST_MODE " (max " maxm ")"
        if (ownv != "z" && !op_test("s" ST_OWNER, "in", ownv)) probs = probs (probs != "" ? ", " : "") "owner " ST_OWNER
        if (grpv != "z" && !op_test("s" ST_GROUP, "in", grpv)) probs = probs (probs != "" ? ", " : "") "group " ST_GROUP
        texts[rows] = files[i] " " ST_MODE " " ST_OWNER ":" ST_GROUP
        if (probs != "") { nb++; badmsg = badmsg (badmsg != "" ? "; " : "") files[i] ": " probs }
    }
    if (rows == 0) {
        st = on_missing_status(T, "notapplicable")
        return res(st, "s(not found)", "s" exptext, raw_paths(T) " does not exist")
    }
    return res(nb ? "Fail" : "Pass", tv_slist(texts, rows), "s" exptext, nb ? badmsg : rows " path(s) compliant")
}

function t_kernelmodule(T,    name, state, ok) {
    name = jstr(T, "name")
    p_kmod(name)
    state = KM_LOADED ? "loaded" : (KM_BUILTIN ? "built into the kernel" : (!KM_AVAILABLE ? "not available on this system" : (KM_DISABLED ? "disabled" : "loadable")))
    ok = !KM_LOADED && !KM_BUILTIN && (!KM_AVAILABLE || KM_DISABLED)
    return res(ok ? "Pass" : "Fail", "s" state, "snot loaded and not loadable", "Kernel module " name " is " state)
}

function t_mount(T,    target, n, i, m, want, nw, p, j, opts, have, missing, nm, st, wtext, k) {
    target = jstr(T, "target"); sub(/\/+$/, "", target)
    if (target == "") target = "/"
    n = p_mounts(); m = 0
    for (i = 1; i <= n; i++) if (MT_TARGET[i] == target) m = i
    nw = 0
    p = jchild(T, "options")
    if (p != "" && J[p] == "[") for (j = 1; j <= JN[p]; j++) if (jstr(p SUBSEP j) != "") want[++nw] = jstr(p SUBSEP j)
    wtext = (nw > 0) ? join_arr(want, nw, ",") : "separate file system"
    if (m == 0) {
        st = on_missing_status(T, jtrue(T, "separate") ? "fail" : "notapplicable")
        return res(st, "s(not a separate file system)", "s" wtext, target " is not a separate mount")
    }
    k = split(MT_OPTS[m], have, ",")
    for (i = 1; i <= k; i++) opts[have[i]] = 1
    missing = ""; nm = 0
    for (i = 1; i <= nw; i++) if (!(want[i] in opts)) { nm++; missing = missing (nm > 1 ? ", " : "") want[i] }
    return res(nm ? "Fail" : "Pass", "s" MT_TYPE[m] " " MT_OPTS[m], "s" wtext, nm ? target " is mounted without " missing : target " is a separate " MT_TYPE[m] " mount" (nw ? " with " join_arr(want, nw, ",") : ""))
}

function t_sshd(T,    ok, key) {
    ok = p_sshd()
    if (ok == 0) return res("NotApplicable", "z", "z", "The OpenSSH server is not installed")
    if (ok < 0) { ERR = SSHD_ERR; return res("Error", "z", "z", SSHD_ERR) }
    key = tolower(jstr(T, "key"))
    return compare((key in SSHD) ? SSHD[key] : "z", T, "sshd " key, "")
}

function t_preference(T,    d, k) {
    d = jstr(T, "domain"); k = jstr(T, "key")
    return compare(p_pref(d, k), T, d " " k, "")
}

function t_browserpolicy(T,    doc, name, product, v, mm) {
    product = jstr(T, "product"); name = jstr(T, "name")
    doc = p_policy(product)
    v = (doc != "") ? jtyped(jwalk(doc, name)) : "z"
    mm = "Policy " name " is not set" ((doc == "") ? " (no managed " product " policies found)" : "")
    return compare(v, T, "Policy " name, mm)
}

function t_command(T,    cmd, args, n, p, j, subject, prop, value, mm) {
    cmd = jstr(T, "command"); n = 0
    p = jchild(T, "arguments")
    if (p != "" && J[p] == "[") for (j = 1; j <= JN[p]; j++) if (J[p SUBSEP j] != "z") args[++n] = tv_text(J[p SUBSEP j])
    subject = "'" cmd (n ? " " join_arr(args, n, " ") : "") "'"
    if (!p_cmd(cmd, args, n)) return compare("z", T, subject, cmd " is not available")
    prop = jstr(T, "property"); if (prop == "") prop = "Output"
    value = (tolower(prop) == "exitcode") ? "n" CMD_EXIT : "s" trim(CMD_OUT)
    compare(value, T, subject, "")
    if (tolower(prop) != "exitcode" && length(R_MSG) > 300) R_MSG = substr(R_MSG, 1, 300) "..."
    return R_ST
}

function t_package(T,    want, pat, n, i, nh, desc, d) {
    want = jhas(T, "installed") ? jtrue(T, "installed") : 1
    pat = jstr(T, "name")
    n = p_software(); nh = 0; R_EVN = 0
    for (i = 1; i <= n; i++) if (SW_NAME[i] != "" && re_match(SW_NAME[i], pat)) {
        d = trim(SW_NAME[i] " " SW_VER[i]); desc[++nh] = d
        R_EVN++; R_EVNAME[R_EVN] = SW_NAME[i]; R_EVVER[R_EVN] = SW_VER[i]
    }
    R_ST = ((nh > 0) == want) ? "Pass" : "Fail"
    R_ACT = nh ? tv_slist(desc, nh) : "s(not installed)"
    R_EXP = want ? "sinstalled: /" pat "/" : "snot installed: /" pat "/"
    R_MSG = nh ? "Installed: " join_arr(desc, nh, ", ") : "No package matching /" pat "/ is installed"
    return R_ST
}

function t_service(T,    name, prop) {
    name = jstr(T, "name")
    if (!p_service(name)) return compare("z", T, "Service " name, "Service '" name "' is not installed")
    prop = jstr(T, "property"); if (prop == "") prop = "StartType"
    return compare((tolower(prop) in SV) ? SV[tolower(prop)] : "z", T, "Service " name " " prop, "")
}

function t_file(T,    path, has, want, prop, v, lp) {
    path = jstr(T, "path")
    has = p_stat(path)
    prop = jstr(T, "property")
    if (prop == "") {
        want = jhas(T, "exists") ? jtrue(T, "exists") : 1
        return res((has == want) ? "Pass" : "Fail", tv_b(has), tv_b(want), "File " path " " (has ? "exists" : "does not exist"))
    }
    lp = tolower(prop); v = "z"
    if (has) {
        if (lp == "mode") v = "s" ST_MODE
        else if (lp == "owner") v = "s" ST_OWNER
        else if (lp == "group") v = "s" ST_GROUP
        else if (lp == "type") v = "s" ST_TYPE
        else if (lp == "exists") v = "b1"
        else if (lp == "lastwritetime") v = "s" date_fmt(ST_MTIME)
    }
    return compare(v, T, "File " path " " prop, "")
}

function t_software(T,    np, pp, vop, vexp, n, i, nh, desc) {
    np = jstr(T, "namePattern"); pp = jstr(T, "publisherPattern")
    vop = jstr(T, "versionOperator"); vexp = jtyped(jchild(T, "version"))
    n = p_software(); nh = 0; R_EVN = 0
    for (i = 1; i <= n; i++) {
        if (!re_match(SW_NAME[i], np)) continue
        if (pp != "" && !re_match(SW_PUB[i], pp)) continue
        if (vop != "" && !op_test("s" SW_VER[i], vop, vexp)) continue
        desc[++nh] = trim(SW_NAME[i] " " SW_VER[i])
        R_EVN++; R_EVNAME[R_EVN] = SW_NAME[i]; R_EVVER[R_EVN] = SW_VER[i]
    }
    R_ST = nh ? "Pass" : "Fail"
    R_ACT = tv_slist(desc, nh)
    R_EXP = "ssoftware matching /" np "/"
    R_MSG = nh ? "Found: " join_arr(desc, nh, ", ") : "No software matching /" np "/"
    return R_ST
}

function t_os(T,    prop) {
    prop = jstr(T, "property")
    return compare(p_os(prop), T, "OS " prop, "")
}

# Composite tests. Sub-results are collected before the next sub-test overwrites the R_* globals.
function t_all(T,    p, i, n, st, acts, exps, msgs, relevant, nerr, nfail, nskip, evn, en, ev, vv) {
    p = jchild(T, "tests"); n = (p != "" && J[p] == "[") ? JN[p] : 0
    relevant = 0; nerr = 0; nfail = 0; nskip = 0; evn = 0
    for (i = 1; i <= n; i++) {
        eval_test(p SUBSEP i)
        st = R_ST
        acts[i] = "s" tv_fmt(R_ACT); exps[i] = "s" tv_fmt(R_EXP); msgs[i] = "[" st "] " R_MSG
        if (st != "NotApplicable") relevant++
        if (st == "Error") nerr++
        if (st == "Fail") nfail++
        if (st == "Skipped") nskip++
    }
    st = (relevant == 0) ? "NotApplicable" : (nerr ? "Error" : (nfail ? "Fail" : (nskip ? "Skipped" : "Pass")))
    R_EVN = 0
    if (relevant == 0) return res(st, "z", "z", join_arr(msgs, n, " | "))
    return res(st, tv_list(acts, n), tv_list(exps, n), join_arr(msgs, n, " | "))
}

function t_any(T,    p, i, n, st, acts, msgs, npass, nfail, nerr, evn, evname, evver, k) {
    p = jchild(T, "tests"); n = (p != "" && J[p] == "[") ? JN[p] : 0
    npass = 0; nfail = 0; nerr = 0; evn = 0
    for (i = 1; i <= n; i++) {
        eval_test(p SUBSEP i)
        st = R_ST
        acts[i] = "s" tv_fmt(R_ACT); msgs[i] = "[" st "] " R_MSG
        if (st == "Pass") { npass++; for (k = 1; k <= R_EVN; k++) { evn++; evname[evn] = R_EVNAME[k]; evver[evn] = R_EVVER[k] } }
        if (st == "Fail") nfail++
        if (st == "Error") nerr++
    }
    st = npass ? "Pass" : (nfail ? "Fail" : (nerr ? "Error" : "NotApplicable"))
    res(st, tv_list(acts, n), "sany of the conditions", join_arr(msgs, n, " | "))
    R_EVN = evn
    for (k = 1; k <= evn; k++) { R_EVNAME[k] = evname[k]; R_EVVER[k] = evver[k] }
    return st
}

function t_not(T,    st) {
    eval_test(jchild(T, "test"))
    st = (R_ST == "Pass") ? "Fail" : ((R_ST == "Fail") ? "Pass" : R_ST)
    return res(st, R_ACT, "snot (" tv_fmt(R_EXP) ")", R_MSG)
}

# A check implemented as an awk function (checks/<os>/scripts/*.awk): { "type": "script", "function": "name" }
# calls script_<name>(), which sets the result with res(...).
function t_script(T,    fn) {
    fn = jstr(T, "function")
    R_ST = ""
    run_script(fn)
    if (ERR != "") return R_ST
    if (R_ST == "") { ERR = "Script check returned nothing"; return res("Error", "z", "z", ERR) }
    return R_ST
}

# A check implemented as a shell script: { "type": "shell", "script": "scripts/x.sh", "arguments": [...] }.
# The script prints "status: Pass|Fail|NotApplicable|Error|Skipped" and optional "actual: ...",
# "expected: ...", "message: ..." lines; without a status line exit code 0 = Pass, 1 = Fail, other = Error.
# The path is relative to the check file. Mock scans look the script up in "commands" as "shell <script> <args>".
function t_shell(T,    script, args, n, p, j, path, a, i, lines, m, st, act, ex, msg, l, k, v) {
    script = jstr(T, "script"); n = 0
    p = jchild(T, "arguments")
    if (p != "" && J[p] == "[") for (j = 1; j <= JN[p]; j++) args[++n] = tv_text(J[p SUBSEP j])
    if (MOCK) {
        if (!p_cmd("shell " script, args, n)) return res("Error", "z", "z", "No mock output for shell script " script)
    }
    else {
        path = (substr(script, 1, 1) == "/") ? script : CUR_DIR "/" script
        a[1] = path
        for (i = 1; i <= n; i++) a[i + 1] = args[i]
        if (!p_cmd(SH, a, n + 1)) { ERR = "sh is not available"; return res("Error", "z", "z", ERR) }
    }
    st = ""; act = "z"; ex = "z"; msg = ""
    m = split(CMD_OUT, lines, "\n")
    for (i = 1; i <= m; i++) {
        l = lines[i]; k = index(l, ":")
        if (k < 2) continue
        v = trim(substr(l, k + 1))
        if (tolower(substr(l, 1, k - 1)) == "status") st = v
        else if (tolower(substr(l, 1, k - 1)) == "actual") act = "s" v
        else if (tolower(substr(l, 1, k - 1)) == "expected") ex = "s" v
        else if (tolower(substr(l, 1, k - 1)) == "message") msg = v
    }
    if (st !~ /^(Pass|Fail|Error|NotApplicable|Skipped)$/) {
        st = (CMD_EXIT == 0) ? "Pass" : ((CMD_EXIT == 1) ? "Fail" : "Error")
        if (msg == "") msg = (st == "Error") ? "The script ended with exit code " CMD_EXIT ": " CMD_ERR : trim(CMD_OUT)
    }
    return res(st, act, ex, msg)
}
