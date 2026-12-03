# WC-EOL-001 for macOS and Linux: installed software matched against data/software-lifecycle.json.

function script_eol_001(    data, rules, nr, n, i, j, r, fam, ros, oslist, k, ok, minv, line, found, nf) {
    data = data_json("software-lifecycle.json"); if (ERR != "") return
    rules = jchild(data, "rules"); nr = (rules != "" && J[rules] == "[") ? JN[rules] : 0
    n = p_software(); nf = 0
    fam = os_text("Family")
    for (i = 1; i <= n; i++) {
        if (SW_NAME[i] == "" && SW_VER[i] == "") continue
        for (j = 1; j <= nr; j++) {
            r = rules SUBSEP j
            ros = jchild(r, "os")
            if (ros != "" && J[ros] == "[") { ok = 0; for (k = 1; k <= JN[ros]; k++) if (tolower(jstr(ros SUBSEP k)) == tolower(fam)) ok = 1 }
            else if (ros != "" && jstr(r, "os") != "") ok = (tolower(jstr(r, "os")) == tolower(fam))
            else ok = (tolower(fam) == "windows" || tolower(fam) == "macos")
            if (fam != "" && !ok) continue
            if (!re_match(SW_NAME[i], jstr(r, "namePattern"))) continue
            if (jstr(r, "publisherPattern") != "" && !re_match(SW_PUB[i], jstr(r, "publisherPattern"))) continue
            minv = jstr(r, "minVersion")
            if (minv != "") {
                if (SW_VER[i] == "" || !op_test(tv_s(SW_VER[i]), "versionLt", tv_s(minv))) continue
                line = SW_NAME[i] " " SW_VER[i] " (< " minv ": " jstr(r, "reason") ")"
            }
            else if (jtrue(r, "eol")) line = str_replace(SW_NAME[i] " " SW_VER[i] " (end of life: " jstr(r, "reason") ")", "  ", " ")
            else continue
            nf = add_unique(found, nf, line)
        }
    }
    if (!nf) return res("Pass", tv_s("(none)"), tv_s("no EOL/vulnerable software"), n " installed products checked against " nr " rules")
    return res("Fail", tv_slist(found, nf), tv_s("no EOL/vulnerable software"), join_arr(found, nf, "; "))
}
