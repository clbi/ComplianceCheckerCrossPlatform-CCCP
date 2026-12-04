# WC-TOM-009: the DefaultServlet must not be writable (init-param readonly = false).

function script_tom_009(    pats, np, i, k, files, nf, n, all, seen, text, bad, nb, ok) {
    np = split("/etc/tomcat*/web.xml /opt/tomcat*/conf/web.xml /usr/share/tomcat*/conf/web.xml", pats, " ")
    n = 0; nb = 0
    for (i = 1; i <= np; i++) {
        nf = glob_paths(pats[i], files)
        for (k = 1; k <= nf; k++) if (!(files[k] in seen)) { seen[files[k]] = 1; all[++n] = files[k] }
    }
    if (!n) return res("NotApplicable", "z", "z", "No Tomcat web.xml found")
    for (i = 1; i <= n; i++) {
        text = tolower(p_text(all[i]))
        if (ERR != "") return
        gsub(/<!--([^-]|-[^-])*-->/, "", text)
        gsub(/[ \t\r\n]+/, "", text)
        if (index(text, "<param-name>readonly</param-name><param-value>false</param-value>")) bad[++nb] = all[i]
    }
    if (nb) return res("Fail", tv_slist(bad, nb), tv_s("readonly not false"), "The default servlet is writable (readonly = false) in " join_arr(bad, nb, ", "))
    return res("Pass", tv_s("readonly"), tv_s("readonly not false"), n " web.xml file(s) checked")
}
