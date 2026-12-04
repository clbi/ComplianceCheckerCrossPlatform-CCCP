# report.awk - writes the scan result: JSON (same layout as the PowerShell engine, so "merge" and the fleet
# report read it unchanged), the interactive HTML report (same template), CSV and the console summary.

function tv_json(v,    t) {
    t = substr(v, 1, 1)
    if (v == "z" || v == "") return "null"
    if (v == "b1") return "true"
    if (v == "b0") return "false"
    if (t == "n") return substr(v, 2)
    if (t == "l") return jarr_typed(v)
    return json_str(substr(v, 2))
}

function jarr_typed(v,    n, arr, i, out) {
    n = tv_items(v, arr); out = ""
    for (i = 1; i <= n; i++) out = out (i > 1 ? "," : "") tv_json(arr[i])
    return "[" out "]"
}

# "\036"-separated strings as a JSON array.
function jlist(s,    n, arr, i, out) {
    if (s == "") return "[]"
    n = split(s, arr, "\036"); out = ""
    for (i = 1; i <= n; i++) out = out (i > 1 ? "," : "") json_str(arr[i])
    return "[" out "]"
}

function jnull_str(s) { return (s == "") ? "null" : json_str(s) }
function jnum_or_null(x) { return (x == "") ? "null" : num_fmt(x) }

function now_text(fmt,    cmd, line) {
    cmd = "date -u " sh_quote(fmt)
    line = ""
    cmd | getline line
    close(cmd)
    return line
}

function result_json(r) {
    return "{\"Id\":" json_str(RS_ID[r]) ",\"Title\":" json_str(RS_TITLE[r]) ",\"Kind\":" json_str(RS_KIND[r]) \
        ",\"Status\":" json_str(RS_ST[r]) ",\"Severity\":" json_str(RS_SEV[r]) ",\"Category\":" json_str(RS_CAT[r]) \
        ",\"App\":" jnull_str(RS_APP[r]) ",\"Level\":" json_str(RS_LEVEL[r]) ",\"Description\":" json_str(RS_DESC[r]) \
        ",\"Rationale\":" json_str(RS_RAT[r]) ",\"Remediation\":" json_str(RS_REM[r]) ",\"CanRemediate\":false" \
        ",\"Message\":" json_str(RS_MSG[r]) ",\"Actual\":" json_str(RS_ACT[r]) ",\"Expected\":" json_str(RS_EXP[r]) \
        ",\"Iso27002\":" jlist(RS_ISO[r]) ",\"CisControls\":" jlist(RS_CIS[r]) ",\"Nist\":" jlist(RS_NIST[r]) \
        ",\"OtherReferences\":" jlist(RS_OTHER[r]) ",\"Source\":" json_str(RS_SRC[r]) ",\"DurationMs\":0}"
}

function control_json(c) {
    return "{\"Id\":" json_str(CT_ID[c]) ",\"Theme\":" json_str(CT_THEME[c]) ",\"Title\":" json_str(CT_TITLE[c]) \
        ",\"Assessment\":" json_str(CT_ASM[c]) ",\"Status\":" json_str(CT_ST[c]) ",\"Checks\":" CT_N[c] ",\"Pass\":" CT_PASS[c] \
        ",\"Fail\":" CT_FAIL[c] ",\"Error\":" CT_ERR[c] ",\"Skipped\":" CT_SKIP[c] ",\"NotApplicable\":" CT_NA[c] \
        ",\"Score\":" jnum_or_null(CT_SCORE[c]) ",\"Guidance\":" json_str(CT_GUIDE[c]) "}"
}

function filter_json(s,    n, arr) { n = opt_list(s, arr); return (n == 0) ? "[]" : jarr_plain(arr, n) }
function jarr_plain(arr, n,    i, out) { out = ""; for (i = 1; i <= n; i++) out = out (i > 1 ? "," : "") json_str(arr[i]); return "[" out "]" }

function scan_json(    out, a, r, c, sep, apps, finished, dur) {
    finished = now_text("+%Y-%m-%dT%H:%M:%SZ")
    dur = now_text("+%s") - START_EPOCH
    if (dur < 0) dur = 0
    apps = ""; sep = ""
    for (a = 1; a <= NAPP; a++) {
        if (!APP_USE[a]) continue
        apps = apps sep "{\"Name\":" json_str(APP_NAME[a]) ",\"DisplayName\":" json_str(APP_DISPLAY[a]) ",\"Vendor\":" jnull_str(APP_VENDOR[a]) \
            ",\"Detected\":" (APP_DET[a] ? "true" : "false") ",\"Version\":" tv_json(APP_VER[a]) ",\"Message\":" json_str(APP_MSG[a]) "}"
        sep = ","
    }
    out = "{\"Tool\":{\"Name\":\"WinCompliance\",\"Version\":" json_str(VERSION) ",\"Uri\":\"https://github.com/clbi/ComplianceCheckerCrossPlatform-CCCP\",\"Engine\":\"posix-sh\"}"
    out = out ",\"Scan\":{\"Id\":" json_str(SCANID) ",\"StartedAt\":" json_str(STARTED) ",\"FinishedAt\":" json_str(finished) \
        ",\"DurationSeconds\":" dur ",\"Profile\":" json_str(PRO_NAME) ",\"ProfileDescription\":" json_str(PRO_DESC) \
        ",\"Provider\":" json_str(PROVIDER_NAME) ",\"Elevated\":" (ELEVATED ? "true" : "false") \
        ",\"Filters\":{\"App\":" filter_json(APPS) ",\"CheckId\":" filter_json(CHECKS) ",\"Control\":" filter_json(CONTROLS) \
        ",\"Category\":" filter_json(CATEGORIES) ",\"MinSeverity\":" json_str(MINSEV) ",\"SkipOS\":" (SKIPOS ? "true" : "false") "}}"
    out = out ",\"Host\":{\"ComputerName\":" tv_json(p_os("ComputerName")) ",\"MachineId\":" tv_json(p_os("MachineId")) ",\"OS\":" tv_json(p_os("Caption")) ",\"Version\":" tv_json(p_os("Version")) \
        ",\"Build\":" json_str(tv_text(p_os("Build"))) ",\"DisplayVersion\":" tv_json(p_os("DisplayVersion")) ",\"Edition\":" tv_json(p_os("EditionId")) \
        ",\"Platform\":" json_str(PLATFORM) ",\"Domain\":" tv_json(p_os("Domain")) ",\"PartOfDomain\":" (tv_bool(p_os("PartOfDomain")) ? "true" : "false") \
        ",\"Family\":" json_str(FAMILY) ",\"Distribution\":" tv_json(p_os("Distribution")) ",\"Kernel\":" tv_json(p_os("Kernel")) \
        ",\"Architecture\":" tv_json(p_os("Architecture")) "}"
    out = out ",\"Apps\":[" apps "]"
    out = out ",\"Summary\":{\"Total\":" RN ",\"ByStatus\":{\"Pass\":" BY["Pass"] ",\"Fail\":" BY["Fail"] ",\"Error\":" BY["Error"] \
        ",\"Skipped\":" BY["Skipped"] ",\"NotApplicable\":" BY["NotApplicable"] ",\"Manual\":" BY["Manual"] "}" \
        ",\"FailedBySeverity\":{\"Critical\":" FBS["Critical"] ",\"High\":" FBS["High"] ",\"Medium\":" FBS["Medium"] ",\"Low\":" FBS["Low"] ",\"Info\":" FBS["Info"] "}" \
        ",\"Score\":" jnum_or_null(SCORE) ",\"WeightedScore\":" jnum_or_null(WSCORE) \
        ",\"Controls\":{\"Total\":" NCTL ",\"ByStatus\":{\"Compliant\":" (CTL_BY["Compliant"] + 0) ",\"PartiallyCompliant\":" (CTL_BY["PartiallyCompliant"] + 0) \
        ",\"NonCompliant\":" (CTL_BY["NonCompliant"] + 0) ",\"Manual\":" (CTL_BY["Manual"] + 0) ",\"NotAssessed\":" (CTL_BY["NotAssessed"] + 0) "}}}"
    out = out ",\"Controls\":["
    for (c = 1; c <= NCTL; c++) out = out (c > 1 ? "," : "") control_json(c)
    out = out "],\"Results\":["
    for (r = 1; r <= RN; r++) out = out (r > 1 ? ",\n" : "\n") result_json(r)
    return out "\n]}"
}

function write_outputs(    fmts, nf, i, f, base, json, path, written) {
    nf = opt_list(tolower(FORMATS), fmts)
    base = NAME
    if (base == "") base = "wincompliance-" tv_text(p_os("ComputerName")) "-" now_text("+%Y%m%d-%H%M%S")
    json = ""
    for (i = 1; i <= nf; i++) {
        f = fmts[i]
        if (f == "console") continue
        if (f != "json" && f != "html" && f != "csv") { warn("report format '" f "' is not available on macOS and Linux (use json, html, csv)"); continue }
        if (json == "") json = scan_json()
        path = OUTDIR "/" base "." f
        if (f == "json") { printf "%s\n", json > path; close(path) }
        else if (f == "html") write_html(json, path)
        else if (f == "csv") write_csv(path)
        WRITTEN[++NWRITTEN] = path
    }
    for (i = 1; i <= nf; i++) if (fmts[i] == "console") write_console()
    if (!QUIET || NWRITTEN) for (i = 1; i <= NWRITTEN; i++) if (!SILENT) print "Report written: " WRITTEN[i]
}

function html_encode(s) {
    s = str_replace(s, "&", "&amp;"); s = str_replace(s, "<", "&lt;"); s = str_replace(s, ">", "&gt;"); s = str_replace(s, "\"", "&quot;")
    return s
}

function write_html(json, path,    tpl, line, out, data, title, k, pre, post, rc) {
    if (!("report.html" in TEMPLATE)) { warn("the HTML template (src/Reporters/templates/report.html) is missing"); return }
    data = str_replace(json, "</", "<\\/"); data = str_replace(data, "<!--", "<\\!--")
    title = html_encode("WinCompliance - " tv_text(p_os("ComputerName")))
    tpl = TEMPLATE["report.html"]
    while ((rc = (getline line < tpl)) > 0) {
        if (index(line, "__WC_TITLE__")) line = str_replace(line, "__WC_TITLE__", title)
        if ((k = index(line, "/*__WC_DATA__*/null")) > 0) {
            pre = substr(line, 1, k - 1); post = substr(line, k + 19)
            printf "%s%s%s\n", pre, data, post > path
            continue
        }
        printf "%s\n", line > path
    }
    close(tpl); close(path)
}

function csv_q(s) { return "\"" str_replace(s, "\"", "\"\"") "\"" }

function write_csv(path,    r) {
    printf "%s\n", "\"Id\",\"Title\",\"Kind\",\"Status\",\"Severity\",\"Category\",\"App\",\"Iso27002\",\"CisControls\",\"Nist\",\"Message\",\"Actual\",\"Expected\",\"Remediation\",\"Computer\",\"ScanTime\",\"Profile\"" > path
    for (r = 1; r <= RN; r++) {
        printf "%s\n", csv_q(RS_ID[r]) "," csv_q(RS_TITLE[r]) "," csv_q(RS_KIND[r]) "," csv_q(RS_ST[r]) "," csv_q(RS_SEV[r]) "," csv_q(RS_CAT[r]) "," \
            csv_q(RS_APP[r]) "," csv_q(str_replace(RS_ISO[r], "\036", " ")) "," csv_q(str_replace(RS_CIS[r], "\036", " ")) "," csv_q(str_replace(RS_NIST[r], "\036", " ")) "," \
            csv_q(RS_MSG[r]) "," csv_q(RS_ACT[r]) "," csv_q(RS_EXP[r]) "," csv_q(RS_REM[r]) "," csv_q(tv_text(p_os("ComputerName"))) "," csv_q(STARTED) "," csv_q(PRO_NAME) > path
    }
    close(path)
}

function color(text, c) {
    if (!COLOR || c == "") return text
    return "\033[" c "m" text "\033[0m"
}

function status_color(s) {
    if (s == "Pass") return "32"
    if (s == "Fail") return "31"
    if (s == "Error") return "35"
    if (s == "Skipped") return "33"
    if (s == "NotApplicable") return "90"
    if (s == "Manual") return "36"
    return ""
}

function write_console(    a, det, r, n, idx, keys, i, cat, last, tag, s, ws, wcol) {
    print ""
    print color("WinCompliance " VERSION " - " tv_text(p_os("ComputerName")) " - " tv_text(p_os("Caption")) " (" tv_text(p_os("DisplayVersion")) ", build " tv_text(p_os("Build")) ")", "1")
    print color("Profile: " PRO_NAME "   Root: " (ELEVATED ? "True" : "False") "   Engine: sh/awk", "37")
    if (!ELEVATED) print color("WARNING: not running as root - checks that need root were skipped (run with sudo).", "93")
    det = ""
    for (a = 1; a <= NAPP; a++) if (APP_USE[a] && APP_DET[a]) det = det (det != "" ? ", " : "") trim(APP_DISPLAY[a] " " tv_text(APP_VER[a]))
    if (det != "") print color("Applications: " det, "37")
    print ""
    if (!QUIET) {
        n = 0
        for (r = 1; r <= RN; r++) {
            if (RS_KIND[r] != "Automated") continue
            if (!SHOWPASSED && RS_ST[r] != "Fail" && RS_ST[r] != "Error" && RS_ST[r] != "Skipped") continue
            n++; idx[n] = r
            keys[n] = tolower(RS_CAT[r]) "\001" (9 - sev_rank(RS_SEV[r])) "\001" RS_ID[r]
        }
        for (i = 2; i <= n; i++) {
            s = keys[i]; r = idx[i]
            for (a = i - 1; a >= 1 && keys[a] > s; a--) { keys[a + 1] = keys[a]; idx[a + 1] = idx[a] }
            keys[a + 1] = s; idx[a + 1] = r
        }
        last = "\001"
        for (i = 1; i <= n; i++) {
            r = idx[i]
            if (RS_CAT[r] != last) { if (last != "\001") print ""; print color("== " RS_CAT[r] " ==", "1"); last = RS_CAT[r] }
            tag = (RS_ST[r] == "NotApplicable") ? "N/A" : toupper(RS_ST[r])
            print color(sprintf("[%-7s] %-8s %-16s %s", tag, RS_SEV[r], RS_ID[r], RS_TITLE[r]), status_color(RS_ST[r]))
            if (RS_ST[r] != "Pass") {
                print color("           " RS_MSG[r], "90")
                if (RS_ST[r] == "Fail" && RS_EXP[r] != "") print color("           Expected: " RS_EXP[r], "90")
            }
        }
        if (n) print ""
    }
    print color("Summary", "1")
    printf "  Pass %d  Fail %d  Error %d  Skipped %d  N/A %d  Manual %d\n", BY["Pass"], BY["Fail"], BY["Error"], BY["Skipped"], BY["NotApplicable"], BY["Manual"]
    printf "  Failed by severity: Critical %d, High %d, Medium %d, Low %d\n", FBS["Critical"], FBS["High"], FBS["Medium"], FBS["Low"]
    ws = (WSCORE == "") ? 0 : WSCORE
    wcol = (ws >= 90) ? "32" : ((ws >= 70) ? "33" : "31")
    print color("  Score " num_fmt(SCORE + 0) "%  (severity-weighted " num_fmt(ws) "%)", wcol)
    printf "  ISO/IEC 27002:2022 controls: %d compliant, %d partially compliant, %d non-compliant, %d manual, %d not assessed\n", \
        CTL_BY["Compliant"], CTL_BY["PartiallyCompliant"], CTL_BY["NonCompliant"], CTL_BY["Manual"], CTL_BY["NotAssessed"]
    print ""
}
