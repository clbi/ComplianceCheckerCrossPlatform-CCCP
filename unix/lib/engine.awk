# engine.awk - loads the catalogue (checks, applications, profiles, ISO/IEC 27002 controls), selects checks,
# detects applications, evaluates the checks and builds the scan result. Called by unix/wincompliance.sh,
# which passes the content files in a manifest and the options as WC_* environment variables
# (ENVIRON is used instead of -v because -v would interpret backslashes):
#
#   CMD        scan | list | apps | profiles | sbom (sbom.awk)
#   MANIFEST   tab-separated lines: kind, absolute path, relative path, extra (see wincompliance.sh)
#   LIB TMP SH ROOT   library folder, private temporary folder, the shell, the tool folder
#   DATA       machine description for an offline (mock) scan
#   PROFILE APPS CHECKS CONTROLS CATEGORIES MINSEV TAGS SKIPOS NOMANUAL   scan selection
#   NOW STARTED SCANID   reference time (seconds since the epoch, UTC), start time (ISO 8601), scan id
#   FORMATS OUTDIR NAME FAILON QUIET COLOR SHOWPASSED   output

BEGIN {
    CMD = ENVIRON["WC_CMD"]; MANIFEST = ENVIRON["WC_MANIFEST"]; LIB = ENVIRON["WC_LIB"]; TMP = ENVIRON["WC_TMP"]
    SH = ENVIRON["WC_SH"]; ROOT = ENVIRON["WC_ROOT"]; DATA = ENVIRON["WC_DATA"]; FAMILY = ENVIRON["WC_FAMILY"]
    PROFILE = ENVIRON["WC_PROFILE"]; APPS = ENVIRON["WC_APPS"]; CHECKS = ENVIRON["WC_CHECKS"]; CONTROLS = ENVIRON["WC_CONTROLS"]
    CATEGORIES = ENVIRON["WC_CATEGORIES"]; MINSEV = ENVIRON["WC_MINSEV"]; TAGS = ENVIRON["WC_TAGS"]
    SKIPOS = (ENVIRON["WC_SKIPOS"] == "1"); NOMANUAL = (ENVIRON["WC_NOMANUAL"] == "1")
    STARTED = ENVIRON["WC_STARTED"]; START_EPOCH = ENVIRON["WC_START_EPOCH"] + 0; SCANID = ENVIRON["WC_SCANID"]
    FORMATS = ENVIRON["WC_FORMATS"]; OUTDIR = ENVIRON["WC_OUTDIR"]; NAME = ENVIRON["WC_NAME"]; FAILON = ENVIRON["WC_FAILON"]
    QUIET = (ENVIRON["WC_QUIET"] == "1"); COLOR = (ENVIRON["WC_COLOR"] == "1"); SHOWPASSED = (ENVIRON["WC_SHOWPASSED"] == "1")
    PROGRESS = (ENVIRON["WC_PROGRESS"] == "1"); SILENT = (ENVIRON["WC_SILENT"] == "1"); HOSTNAME = ENVIRON["WC_HOSTNAME"]
    NOW = (ENVIRON["WC_NOW"] != "") ? parse_date(ENVIRON["WC_NOW"]) : START_EPOCH
    core_init()
    SEVRANK["info"] = 0; SEVRANK["low"] = 1; SEVRANK["medium"] = 2; SEVRANK["high"] = 3; SEVRANK["critical"] = 4
    SEVNAME["info"] = "Info"; SEVNAME["low"] = "Low"; SEVNAME["medium"] = "Medium"; SEVNAME["high"] = "High"; SEVNAME["critical"] = "Critical"
    WEIGHT["Info"] = 0; WEIGHT["Low"] = 1; WEIGHT["Medium"] = 2; WEIGHT["High"] = 4; WEIGHT["Critical"] = 8
    split("Pass Fail Error Skipped NotApplicable Manual", STATUSES, " ")
    VERSION = "1.0.0"
    prov_init()
    if (MOCK) {
        FAMILY = jstr(jchild("M", "os"), "Family")
        if (FAMILY == "") FAMILY = "Linux"
        PROVIDER_NAME = "Mock"
    }
    else PROVIDER_NAME = FAMILY
    if (FAMILY != "Linux" && FAMILY != "macOS") fatal("this engine scans macOS and Linux (the machine description says '" FAMILY "')")
    if (CMD == "sbom") { sbom_run(); exit 0 }
    read_manifest()
    if (CMD == "profiles") { list_profiles(); exit 0 }
    load_apps()
    if (CMD == "apps") { list_apps(); exit 0 }
    load_checks()
    if (CMD == "list") { load_profile(); select_checks(); list_checks(); exit 0 }
    run_scan()
    exit EXIT_CODE
}

function fatal(msg) {
    print "wincompliance: " msg > "/dev/stderr"
    FATAL = 1
    exit 2
}

function warn(msg) { print "wincompliance: warning: " msg > "/dev/stderr" }

function sev_rank(s) { return (tolower(s) in SEVRANK) ? SEVRANK[tolower(s)] : 0 }

# Splits a comma-separated option into arr, returns the count.
function opt_list(s, arr,    n, i, raw, m) {
    m = split(s, raw, ","); n = 0
    for (i = 1; i <= m; i++) { raw[i] = trim(raw[i]); if (raw[i] != "") arr[++n] = raw[i] }
    return n
}

function in_glob_list(v, arr, n,    i) { for (i = 1; i <= n; i++) if (glob_match(v, arr[i])) return 1; return 0 }

# ---------------------------------------------------------------------------------------------
# Catalogue

function read_manifest(    line, f, n) {
    NCF = 0; NAF = 0; NPF = 0
    while ((getline line < MANIFEST) > 0) {
        n = split(line, f, "\t")
        if (f[1] == "check") { NCF++; CF_ABS[NCF] = f[2]; CF_REL[NCF] = f[3]; CF_OS[NCF] = f[4]; CF_APP[NCF] = "" }
        else if (f[1] == "appcheck") { NCF++; CF_ABS[NCF] = f[2]; CF_REL[NCF] = f[3]; CF_OS[NCF] = f[4]; CF_APP[NCF] = f[5] }
        else if (f[1] == "app") { NAF++; AF_ABS[NAF] = f[2]; AF_REL[NAF] = f[3]; AF_DIR[NAF] = f[4] }
        else if (f[1] == "profile") { NPF++; PF_ABS[NPF] = f[2]; PF_REL[NPF] = f[3] }
        else if (f[1] == "data") DATAFILE[f[3]] = f[2]
        else if (f[1] == "template") TEMPLATE[f[3]] = f[2]
    }
    close(MANIFEST)
}

# Loads data/<name> once and returns its JSON path.
function data_json(name,    root) {
    root = "DATA" SUBSEP name
    if (root in J) return root
    if (!(name in DATAFILE)) { ERR = "Data file '" name "' not found."; return "" }
    if (!json_load_file(DATAFILE[name], root)) { ERR = "Invalid JSON in data/" name ": " JSON_ERROR; return "" }
    return root
}

# Normalises an "os" value (string or list) to "macOS,Linux" style, or "" when absent.
function os_norm(p,    n, i, out, v, raw, m, j, parts) {
    if (p == "" || J[p] == "z") return ""
    n = 0
    if (J[p] == "[") { for (i = 1; i <= JN[p]; i++) raw[++n] = jstr(p SUBSEP i) }
    else raw[++n] = jstr(p)
    out = ""
    for (i = 1; i <= n; i++) {
        m = split(raw[i], parts, ",")
        for (j = 1; j <= m; j++) {
            v = tolower(trim(parts[j]))
            if (v == "") continue
            if (v == "mac" || v == "osx" || v == "macos") v = "macOS"
            else if (v == "linux") v = "Linux"
            else if (v == "windows") v = "Windows"
            else if (v == "tenant") v = "Tenant"
            else { ERR = "Invalid os '" parts[j] "'"; continue }
            if (index("," out ",", "," v ",") == 0) out = out (out != "" ? "," : "") v
        }
    }
    return out
}

function load_apps(    i, root, nm, os, a, napps, k, found) {
    NAPP = 0
    for (i = 1; i <= NAF; i++) {
        root = "APP" SUBSEP i
        if (!json_load_file(AF_ABS[i], root)) fatal("invalid JSON in " AF_REL[i] ": " JSON_ERROR)
        nm = jstr(root, "name"); if (nm == "") nm = AF_DIR[i]
        os = os_norm(jchild(root, "os")); if (os == "") os = "Windows"
        NAPP++
        APP_NAME[NAPP] = nm; APP_ROOT[NAPP] = root; APP_OS[NAPP] = os
        APP_DISPLAY[NAPP] = jstr(root, "displayName"); if (APP_DISPLAY[NAPP] == "") APP_DISPLAY[NAPP] = nm
        APP_VENDOR[NAPP] = jstr(root, "vendor")
        APP_INDEX[nm] = NAPP
        APPDIR_NAME[AF_DIR[i]] = nm
    }
    # --app filter: names with wildcards, "none" for no applications.
    napps = opt_list(APPS, a)
    APP_NONE = 0
    for (k = 1; k <= napps; k++) if (tolower(a[k]) == "none") APP_NONE = 1
    if (napps && !APP_NONE) {
        for (k = 1; k <= napps; k++) {
            found = 0
            for (i = 1; i <= NAPP; i++) if (glob_match(APP_NAME[i], a[k])) found = 1
            if (!found) {
                nm = ""
                for (i = 1; i <= NAPP; i++) nm = nm (i > 1 ? ", " : "") APP_NAME[i]
                fatal("Unknown application '" a[k] "'. Available: " nm)
            }
        }
    }
    for (i = 1; i <= NAPP; i++) {
        APP_USE[i] = !APP_NONE && (napps == 0 || in_glob_list(APP_NAME[i], a, napps)) && index("," APP_OS[i] ",", "," FAMILY ",") > 0
        if (APP_USE[i]) USED_APP[APP_NAME[i]] = 1
    }
}

# Check field from the check or its file's defaults ("" path when absent in both).
function cfield(i, name,    p) {
    p = jchild(C_PATH[i], name)
    if (p != "") return p
    if (C_DEF[i] != "") return jchild(C_DEF[i], name)
    return ""
}

function cstr(i, name, def,    p) { p = cfield(i, name); return (p == "" || J[p] == "z") ? def : jstr(p) }

# A references list (check value replaces the defaults' value) as "a,b,c".
function cref(i, kind,    p, r, out, j) {
    p = jchild(jchild(C_PATH[i], "references"), kind)
    if (p == "" && C_DEF[i] != "") p = jchild(jchild(C_DEF[i], "references"), kind)
    if (p == "") return ""
    out = ""
    if (J[p] == "[") { for (j = 1; j <= JN[p]; j++) if (jstr(p SUBSEP j) != "") out = out (out != "" ? "\036" : "") jstr(p SUBSEP j) }
    else if (jstr(p) != "") out = jstr(p)
    return out
}

function load_checks(    f, root, doc, defs, p, i, n) {
    NC = 0
    for (f = 1; f <= NCF; f++) {
        root = "CF" SUBSEP f
        if (!json_load_file(CF_ABS[f], root)) fatal("invalid JSON in " CF_REL[f] ": " JSON_ERROR)
        CUR_FILE = f
        if (J[root] == "{" && jhas(root, "checks")) {
            defs = jchild(root, "defaults")
            if (jhas(root, "matrix")) fatal(CF_REL[f] ": \"matrix\" is not supported for macOS and Linux checks")
            p = jchild(root, "checks")
            for (i = 1; i <= JN[p]; i++) add_check(p SUBSEP i, defs, f)
        }
        else if (J[root] == "{") add_check(root, "", f)
        else if (J[root] == "[") for (i = 1; i <= JN[root]; i++) add_check(root SUBSEP i, "", f)
    }
}

function add_check(cp, defs, f,    i, id, os, sev, lvl, rem, p, plat, j, t, app) {
    i = NC + 1
    C_PATH[i] = cp; C_DEF[i] = defs
    id = cstr(i, "id", "")
    if (id == "" || cstr(i, "title", "") == "") fatal("check in '" CF_REL[f] "' is missing 'id' or 'title'")
    ERR = ""
    os = os_norm(cfield(i, "os"))
    if (ERR != "") fatal(ERR " in '" CF_REL[f] "' (use Windows, macOS, Linux)")
    if (os == "") os = CF_OS[f]
    if (index("," os ",", "," FAMILY ",") == 0) return
    app = CF_APP[f]
    if (app in APPDIR_NAME) app = APPDIR_NAME[app]
    if (app != "" && !(app in USED_APP)) return
    if (jhas(cp, "matrix")) fatal("check '" id "': \"matrix\" is not supported for macOS and Linux checks")
    t = cfield(i, "test")
    if (t == "") fatal("check '" id "' in '" CF_REL[f] "' has no 'test'")
    sev = cstr(i, "severity", "Medium")
    if (!(tolower(sev) in SEVRANK)) fatal("check '" id "' has invalid severity '" sev "'")
    lvl = cstr(i, "level", "baseline")
    if (lvl != "baseline" && lvl != "high") fatal("check '" id "' has invalid level '" lvl "' (baseline|high)")
    if (cref(i, "iso27002") == "") fatal("check '" id "' must map to at least one ISO/IEC 27002 control (references.iso27002)")
    if (id in C_BYID) fatal("duplicate check id '" id "' in '" CF_REL[f] "' (already defined in '" C_SRC[C_BYID[id]] "')")
    NC = i
    C_BYID[id] = i
    C_ID[i] = id; C_TITLE[i] = cstr(i, "title", ""); C_SEV[i] = SEVNAME[tolower(sev)]; C_LEVEL[i] = lvl
    C_CAT[i] = cstr(i, "category", "General"); C_DESC[i] = cstr(i, "description", ""); C_RAT[i] = cstr(i, "rationale", "")
    p = cfield(i, "remediation")
    C_REM[i] = (p == "") ? "" : ((J[p] == "{") ? jstr(p, "text") : jstr(p))
    C_APP[i] = app; C_SRC[i] = CF_REL[f]; C_FILE[i] = f; C_OSL[i] = os
    p = cfield(i, "platforms"); plat = ""
    if (p != "" && J[p] == "[") { for (j = 1; j <= JN[p]; j++) plat = plat (plat != "" ? "," : "") jstr(p SUBSEP j) }
    else if (p != "") plat = jstr(p)
    if (plat == "") plat = "Client,Server,DomainController"
    C_PLAT[i] = plat
    C_TEST[i] = t
    C_APPLIES[i] = cfield(i, "appliesTo")
    p = cfield(i, "requiresAdmin")
    C_ROOT[i] = (p != "") ? jtrue(p) : test_needs_root(t)
    p = cfield(i, "tags"); C_TAGS[i] = ""
    if (p != "" && J[p] == "[") for (j = 1; j <= JN[p]; j++) C_TAGS[i] = C_TAGS[i] (j > 1 ? "\036" : "") jstr(p SUBSEP j)
    C_ISO[i] = cref(i, "iso27002"); C_CIS[i] = cref(i, "cisControls"); C_NIST[i] = cref(i, "nist"); C_OTHER[i] = cref(i, "other")
}

function load_profile(    i, root, nm, base, found, p, k, j, file, tmp) {
    found = ""
    if (PROFILE == "") PROFILE = "iso27002"
    if (PROFILE ~ /\.json$/ && (getline tmp < PROFILE) >= 0) {
        close(PROFILE)
        if (!json_load_file(PROFILE, "PROF")) fatal("invalid profile " PROFILE ": " JSON_ERROR)
        base = PROFILE; sub(/^.*\//, "", base); sub(/\.json$/, "", base)
        found = "PROF"
    }
    else {
        for (i = 1; i <= NPF; i++) {
            root = "PF" SUBSEP i
            if (!json_load_file(PF_ABS[i], root)) fatal("invalid JSON in " PF_REL[i] ": " JSON_ERROR)
            nm = jstr(root, "name")
            if (nm == "") { nm = PF_REL[i]; sub(/^.*\//, "", nm); sub(/\.json$/, "", nm) }
            PF_NAME[i] = nm
            if (nm == PROFILE) { found = root; base = nm }
        }
        if (found == "") {
            nm = ""
            for (i = 1; i <= NPF; i++) if (index(", " nm ", ", ", " PF_NAME[i] ", ") == 0) nm = nm (nm != "" ? ", " : "") PF_NAME[i]
            fatal("Unknown profile '" PROFILE "'. Available: " nm)
        }
    }
    PRO = found
    PRO_NAME = jstr(PRO, "name"); if (PRO_NAME == "") PRO_NAME = base
    PRO_DESC = jstr(PRO, "description")
    p = jchild(PRO, "levels"); PRO_LEVELS = ""
    if (p != "" && J[p] == "[") for (j = 1; j <= JN[p]; j++) PRO_LEVELS = PRO_LEVELS "," jstr(p SUBSEP j)
    if (PRO_LEVELS == "") PRO_LEVELS = ",baseline"
    PRO_LEVELS = PRO_LEVELS ","
    PRO_MANUAL = jtrue(PRO, "includeManualControls")
    p = jchild(PRO, "parameters")
    if (p != "" && J[p] == "{") for (j = 1; j <= JN[p]; j++) { k = JK[p, j]; PARAM[tolower(k)] = jtyped(p SUBSEP k) }
    PRO_INC_N = pro_globs("includeChecks", PRO_INC); PRO_EXC_N = pro_globs("excludeChecks", PRO_EXC); PRO_APPS_N = pro_globs("apps", PRO_APPS)
    PRO_SEVOV = jchild(PRO, "severityOverrides")
}

function pro_globs(name, arr,    p, j, n) {
    p = jchild(PRO, name); n = 0
    if (p != "" && J[p] == "[") for (j = 1; j <= JN[p]; j++) arr[++n] = jstr(p SUBSEP j)
    return n
}

# Select-WCCheck: profile and command line filters.
function select_checks(    i, nchk, chk, nctl, ctl, ncat, cat, ntag, tag, minr, k, iso, ni, ok, tg, nt) {
    nchk = opt_list(CHECKS, chk); nctl = opt_list(CONTROLS, ctl); ncat = opt_list(CATEGORIES, cat); ntag = opt_list(TAGS, tag)
    minr = (MINSEV != "") ? sev_rank(MINSEV) : 0
    NSEL = 0
    for (i = 1; i <= NC; i++) {
        if (SKIPOS && C_APP[i] == "") continue
        if (index(PRO_LEVELS, "," C_LEVEL[i] ",") == 0) continue
        if (PRO_EXC_N && in_glob_list(C_ID[i], PRO_EXC, PRO_EXC_N)) continue
        if (PRO_INC_N && !in_glob_list(C_ID[i], PRO_INC, PRO_INC_N)) continue
        if (C_APP[i] != "" && PRO_APPS_N && !in_glob_list(C_APP[i], PRO_APPS, PRO_APPS_N)) continue
        if (nchk && !in_glob_list(C_ID[i], chk, nchk)) continue
        if (nctl) {
            ni = split(C_ISO[i], iso, "\036"); ok = 0
            for (k = 1; k <= ni; k++) if (in_list(iso[k], ctl, nctl)) ok = 1
            if (!ok) continue
        }
        if (ncat && !in_glob_list(C_CAT[i], cat, ncat)) continue
        if (ntag) {
            nt = split(C_TAGS[i], tg, "\036"); ok = 0
            for (k = 1; k <= nt; k++) if (in_list(tg[k], tag, ntag)) ok = 1
            if (!ok) continue
        }
        if (sev_rank(C_SEV[i]) < minr) continue
        SEL[++NSEL] = i
    }
}

function in_list(v, arr, n,    i) { for (i = 1; i <= n; i++) if (tolower(arr[i]) == tolower(v)) return 1; return 0 }

# ---------------------------------------------------------------------------------------------
# Scan

function platform(    dc, srv) {
    if (tv_bool(p_os("IsDomainController"))) return "DomainController"
    if (tv_bool(p_os("IsServer"))) return "Server"
    return "Client"
}

function app_test(a, kind,    by, t) {
    by = jchild(APP_ROOT[a], kind "ByOS")
    if (by != "") { t = jchild(by, FAMILY); if (t != "") return t }
    return jchild(APP_ROOT[a], kind)
}

function detect_apps(    a, det, vt, msg, ver, n, items) {
    for (a = 1; a <= NAPP; a++) {
        if (!APP_USE[a]) continue
        ERR = ""; APP_DET[a] = 0; APP_VER[a] = "z"; msg = ""
        det = app_test(a, "detection"); vt = app_test(a, "version")
        if (det != "") { eval_test(det); APP_DET[a] = (R_ST == "Pass"); msg = R_MSG }
        if (APP_DET[a] && vt != "") {
            eval_test(vt)
            if (R_EVN > 0 && R_EVVER[1] != "") APP_VER[a] = "s" R_EVVER[1]
            else { n = tv_items(R_ACT, items); APP_VER[a] = (n > 0) ? items[1] : "z" }
        }
        if (ERR != "") msg = "Detection failed: " ERR
        APP_MSG[a] = msg
        DETECTED[APP_NAME[a]] = APP_DET[a]
        ERR = ""
    }
}

function run_check(i, sev,    st, applies) {
    ERR = ""; R_ST = ""; R_ACT = "z"; R_EXP = "z"; R_MSG = ""
    CUR_DIR = CF_ABS[C_FILE[i]]; sub(/\/[^\/]*$/, "", CUR_DIR)
    if (index("," C_PLAT[i] ",", "," PLATFORM ",") == 0) res("NotApplicable", "z", "z", "Applies to " str_replace(C_PLAT[i], ",", ", ") " (this is " PLATFORM ")")
    else if (C_APP[i] != "" && !DETECTED[C_APP[i]]) res("NotApplicable", "z", "z", APP_DISPLAY[APP_INDEX[C_APP[i]]] " is not installed")
    else if (C_ROOT[i] && !ELEVATED) res("Skipped", "z", "z", "Requires root (run the scan with sudo)")
    else {
        applies = ""
        if (C_APPLIES[i] != "") { eval_test(C_APPLIES[i]); applies = R_ST }
        if (ERR == "" && applies != "" && applies != "Pass") res("NotApplicable", "z", "z", "Not applicable: " R_MSG)
        else if (ERR == "") eval_test(C_TEST[i])
    }
    if (ERR != "") res("Error", "z", "z", "Check failed to run: " ERR)
    ERR = ""
    RN++
    RS_ID[RN] = C_ID[i]; RS_TITLE[RN] = C_TITLE[i]; RS_KIND[RN] = "Automated"; RS_ST[RN] = R_ST
    RS_SEV[RN] = (sev != "") ? sev : C_SEV[i]; RS_CAT[RN] = C_CAT[i]; RS_APP[RN] = C_APP[i]; RS_LEVEL[RN] = C_LEVEL[i]
    RS_DESC[RN] = C_DESC[i]; RS_RAT[RN] = C_RAT[i]; RS_REM[RN] = C_REM[i]; RS_MSG[RN] = R_MSG
    RS_ACT[RN] = tv_fmt(R_ACT); RS_EXP[RN] = tv_fmt(R_EXP)
    RS_ISO[RN] = C_ISO[i]; RS_CIS[RN] = C_CIS[i]; RS_NIST[RN] = C_NIST[i]; RS_OTHER[RN] = C_OTHER[i]; RS_SRC[RN] = C_SRC[i]
}

function run_scan(    k, i, sev, filtered, nchk) {
    PLATFORM = platform()
    ELEVATED = p_elevated()
    ERR = ""
    detect_apps()
    load_profile()
    select_checks()
    RN = 0
    for (k = 1; k <= NSEL; k++) {
        i = SEL[k]
        sev = (PRO_SEVOV != "") ? jstr(PRO_SEVOV, C_ID[i]) : ""
        if (sev != "" && (tolower(sev) in SEVNAME)) sev = SEVNAME[tolower(sev)]
        if (PROGRESS) printf "\r[%d/%d] %s          ", k, NSEL, C_ID[i] > "/dev/stderr"
        run_check(i, sev)
    }
    if (PROGRESS) printf "\r%60s\r", "" > "/dev/stderr"
    filtered = (CHECKS != "" || CONTROLS != "" || CATEGORIES != "" || MINSEV != "" || APPS != "" || SKIPOS)
    control_summary(!NOMANUAL && PRO_MANUAL && !filtered)
    summarise()
    write_outputs()
    EXIT_CODE = exit_code()
}

function control_summary(manual,    data, p, n, c, cp, id, k, r, iso, ni, j, cnt, assessed, st, theme, title, asm, guid) {
    data = data_json("iso27002-2022.json")
    if (data == "") fatal(ERR)
    p = jchild(data, "controls"); n = JN[p]
    NCTL = n
    for (c = 1; c <= n; c++) {
        cp = p SUBSEP c
        id = jstr(cp, "id"); CT_ID[c] = id; CT_THEME[c] = jstr(cp, "theme"); CT_TITLE[c] = jstr(cp, "title")
        CT_ASM[c] = jstr(cp, "assessment"); CT_GUIDE[c] = jstr(cp, "guidance")
        CT_PASS[c] = 0; CT_FAIL[c] = 0; CT_ERR[c] = 0; CT_SKIP[c] = 0; CT_NA[c] = 0; CT_N[c] = 0
        CT_INDEX[id] = c
    }
    for (r = 1; r <= RN; r++) {
        ni = split(RS_ISO[r], iso, "\036")
        for (j = 1; j <= ni; j++) {
            if (!(iso[j] in CT_INDEX)) continue
            c = CT_INDEX[iso[j]]
            CT_N[c]++
            st = RS_ST[r]
            if (st == "Pass") CT_PASS[c]++
            else if (st == "Fail") CT_FAIL[c]++
            else if (st == "Error") CT_ERR[c]++
            else if (st == "Skipped") CT_SKIP[c]++
            else if (st == "NotApplicable") CT_NA[c]++
        }
    }
    for (c = 1; c <= n; c++) {
        assessed = CT_PASS[c] + CT_FAIL[c]
        if (CT_FAIL[c] > 0) st = "NonCompliant"
        else if (CT_ASM[c] == "organisational") st = "Manual"
        else if (assessed == 0) st = (CT_ASM[c] == "technical") ? "NotAssessed" : "Manual"
        else if (CT_ASM[c] == "partial") st = "PartiallyCompliant"
        else st = "Compliant"
        CT_ST[c] = st
        CT_SCORE[c] = assessed ? round1(100 * CT_PASS[c] / assessed) : ""
        CTL_BY[st]++
    }
    if (!manual) return
    for (c = 1; c <= n; c++) {
        asm = CT_ASM[c]
        if (asm != "organisational" && asm != "partial") continue
        RN++
        RS_ID[RN] = "ISO-" CT_ID[c]; RS_TITLE[RN] = (asm == "partial") ? CT_TITLE[c] " (organisational part)" : CT_TITLE[c]
        RS_KIND[RN] = "Manual"; RS_ST[RN] = "Manual"; RS_SEV[RN] = "Info"; RS_CAT[RN] = "ISO 27002 - " CT_THEME[c]; RS_APP[RN] = ""
        RS_LEVEL[RN] = "baseline"
        RS_DESC[RN] = (asm == "partial") ? "Control " CT_ID[c] " is only partly verifiable on an endpoint. Automated checks cover the technical part; the rest needs manual review." : "Control " CT_ID[c] " is organisational, people or physical and cannot be verified from the endpoint."
        RS_RAT[RN] = ""; RS_REM[RN] = CT_GUIDE[c]; RS_MSG[RN] = "Manual verification required"; RS_ACT[RN] = ""; RS_EXP[RN] = "Documented evidence"
        RS_ISO[RN] = CT_ID[c]; RS_CIS[RN] = ""; RS_NIST[RN] = ""; RS_OTHER[RN] = ""; RS_SRC[RN] = "data/iso27002-2022.json"
    }
}

function summarise(    r, s, wt, wp, w) {
    for (s = 1; s <= 6; s++) BY[STATUSES[s]] = 0
    FBS["Critical"] = 0; FBS["High"] = 0; FBS["Medium"] = 0; FBS["Low"] = 0; FBS["Info"] = 0
    wt = 0; wp = 0
    for (r = 1; r <= RN; r++) {
        BY[RS_ST[r]]++
        if (RS_ST[r] == "Fail") FBS[RS_SEV[r]]++
        if (RS_ST[r] == "Pass" || RS_ST[r] == "Fail") { w = WEIGHT[RS_SEV[r]]; wt += w; if (RS_ST[r] == "Pass") wp += w }
    }
    SCORE = (BY["Pass"] + BY["Fail"]) ? round1(100 * BY["Pass"] / (BY["Pass"] + BY["Fail"])) : ""
    WSCORE = wt ? round1(100 * wp / wt) : ""
}

function exit_code(    r, rank) {
    rank = sev_rank(FAILON != "" ? FAILON : "Low")
    for (r = 1; r <= RN; r++) if (RS_ST[r] == "Fail" && sev_rank(RS_SEV[r]) >= rank) return 1
    if (BY["Error"] > 0) return 2
    return 0
}

# ---------------------------------------------------------------------------------------------
# list / apps / profiles commands

function list_checks(    k, i) {
    printf "%-18s %-9s %-9s %-14s %s\n", "Id", "Severity", "Level", "Iso27002", "Title"
    for (k = 1; k <= NSEL; k++) {
        i = SEL[k]
        printf "%-18s %-9s %-9s %-14s %s\n", C_ID[i], C_SEV[i], C_LEVEL[i], str_replace(C_ISO[i], "\036", ","), C_TITLE[i]
    }
    printf "\n%d check(s) for %s.\n", NSEL, FAMILY
}

function list_apps(    a) {
    for (a = 1; a <= NAPP; a++) if (index("," APP_OS[a] ",", "," FAMILY ",") > 0) printf "%-20s %s\n", APP_NAME[a], APP_DISPLAY[a]
}

function list_profiles(    i, root, nm) {
    for (i = 1; i <= NPF; i++) {
        root = "PF" SUBSEP i
        if (!json_load_file(PF_ABS[i], root)) continue
        nm = jstr(root, "name"); if (nm == "") { nm = PF_REL[i]; sub(/^.*\//, "", nm); sub(/\.json$/, "", nm) }
        printf "%-12s %s\n", nm, jstr(root, "description")
    }
}
