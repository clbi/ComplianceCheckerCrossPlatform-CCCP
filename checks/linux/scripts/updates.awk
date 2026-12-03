# Script checks: Linux release lifecycle, security updates, package signing and disk space.
# Metadata is in updates.json.

function script_lnx_upd_001(    data, id, ver, cap, p, i, r, best, bl, v, end, days, name) {
    data = data_json("unix-lifecycle.json"); if (ERR != "") return
    id = os_text("Distribution"); ver = os_text("Version"); cap = os_text("Caption")
    p = jchild(data, "rolling")
    if (p != "") for (i = 1; i <= JN[p]; i++) if (tolower(jstr(p SUBSEP i)) == tolower(id))
        return res("Pass", tv_s(cap), tv_s("a supported release"), id " is a rolling release (kept current by regular updates)")
    p = jchild(data, "linux"); best = ""; bl = -1; r = 0
    if (p != "") for (i = 1; i <= JN[p]; i++) {
        if (tolower(jstr(p SUBSEP i, "id")) != tolower(id)) continue
        r++
        v = jstr(p SUBSEP i, "version")
        if ((tolower(ver) == tolower(v) || substr(ver, 1, length(v) + 1) == v ".") && length(v) > bl) { best = p SUBSEP i; bl = length(v) }
    }
    if (!r) return res("NotApplicable", tv_s(id " " ver), "z", "The distribution '" id "' is not in data/unix-lifecycle.json; verify its support status manually or add it to the table")
    if (best == "") return res("Fail", tv_s(cap), tv_s("a supported release"), id " " ver " is not in the lifecycle table: it is either too old or newer than the table (update data/unix-lifecycle.json)")
    end = parse_date(jstr(best, "end")); name = jstr(best, "name")
    days = ps_int((end - now()) / 86400)
    if (days < 0) return res("Fail", tv_s(name), tv_s("supported"), name " reached the end of security support on " date_fmt(end))
    return res("Pass", tv_s(name), tv_s("supported"), name " is supported until " date_fmt(end) " (" days " days left)")
}

function script_lnx_upd_002(    maxage, stamps, i, mt, a, n, lines, sec, ns, all, f, age, uniq, nu, shown, j, k) {
    maxage = int(param("MaxPatchAgeDays", 35))
    if (linux_family("debian")) {
        split("/var/lib/apt/periodic/update-success-stamp /var/cache/apt/pkgcache.bin /var/lib/apt/lists", stamps, " ")
        mt = -1
        for (i = 1; i <= 3; i++) if (p_stat(stamps[i])) { mt = ST_MTIME; break }
        a[1] = "-s"; a[2] = "-o"; a[3] = "Debug::NoLocking=1"; a[4] = "upgrade"
        if (!p_cmd("apt-get", a, 4)) return res("Error", "z", "z", "apt-get is not available")
        n = split(CMD_OUT, lines, "\n"); ns = 0; all = 0
        for (i = 1; i <= n; i++) {
            if (lines[i] !~ "^Inst[" SPACES "]") continue
            all++
            if (index(tolower(lines[i]), "securi")) { split(lines[i], f, "[" SPACES "]+"); sec[++ns] = f[2] }
        }
        if (ns) {
            for (i = 1; i <= ns && i <= 15; i++) shown[i] = sec[i]
            return res("Fail", tv_s(ns " security update(s)"), tv_s("none pending"), ns " security update(s) pending: " join_arr(shown, i - 1, ", ") (ns > 15 ? " ..." : ""))
        }
        if (mt > 0) {
            age = ps_int((now() - mt) / 86400)
            if (age > maxage) return res("Fail", tv_s("package lists " age " days old"), tv_s("refreshed within " maxage " days"), "The package lists were last refreshed " age " days ago, so pending updates are unknown (run apt-get update regularly)")
        }
        return res("Pass", tv_s("none pending"), tv_s("none pending"), "No security updates pending (" all " other update(s) available)")
    }
    if (linux_family("redhat")) {
        a[1] = "-q"; a[2] = "--cacheonly"; a[3] = "updateinfo"; a[4] = "list"; a[5] = "--security"
        if (!p_cmd("dnf", a, 5)) {
            delete a; a[1] = "-q"; a[2] = "-C"; a[3] = "updateinfo"; a[4] = "list"; a[5] = "security"
            if (!p_cmd("yum", a, 5)) return res("Error", "z", "z", "Neither dnf nor yum is available")
        }
        if (CMD_EXIT != 0) return res("Error", "z", "z", "The package manager could not list security updates (exit code " CMD_EXIT "): " CMD_ERR)
        n = split(CMD_OUT, lines, "\n"); nu = 0
        for (i = 1; i <= n; i++) {
            if (!(index(lines[i], "/Sec.") || index(tolower(lines[i]), "security") || lines[i] ~ /^[^ \t]+-[0-9][0-9][0-9][0-9]:[0-9]+/)) continue
            k = split(lines[i], f, "[" SPACES "]+")
            nu = add_unique(uniq, nu, f[k])
        }
        if (nu) {
            for (i = 1; i <= nu && i <= 15; i++) shown[i] = uniq[i]
            return res("Fail", tv_s(nu " package(s)"), tv_s("none pending"), "Security updates pending for: " join_arr(shown, i - 1, ", ") (nu > 15 ? " ..." : ""))
        }
        return res("Pass", tv_s("none pending"), tv_s("none pending"), "No security updates pending in the local repository metadata")
    }
    if (linux_family("suse")) {
        a[1] = "--non-interactive"; a[2] = "--no-refresh"; a[3] = "list-patches"; a[4] = "--category"; a[5] = "security"
        if (!p_cmd("zypper", a, 5)) return res("Error", "z", "z", "zypper is not available")
        n = split(CMD_OUT, lines, "\n"); ns = 0
        for (i = 1; i <= n; i++) if (tolower(lines[i]) ~ ("\\|[" SPACES "]*security[" SPACES "]*\\|")) ns++
        if (ns) return res("Fail", tv_s(ns " patch(es)"), tv_s("none pending"), ns " security patch(es) pending")
        return res("Pass", tv_s("none pending"), tv_s("none pending"), "No security patches pending")
    }
    return res("NotApplicable", "z", "z", "No supported package manager check for " os_text("Distribution") "; verify patching manually")
}

function script_lnx_upd_003(    pk, files, nf, names, n, i, uf, nu, lines, m, j, t, on, timers, en, ne, apply, cl, nc, ok, hasinst, hascron) {
    if (linux_family("debian")) {
        if (!packages_matching("^unattended-upgrades$", pk)) return res("Fail", tv_s("not installed"), tv_s("unattended-upgrades enabled"), "unattended-upgrades is not installed")
        nf = 2; files[1] = "/etc/apt/apt.conf.d/20auto-upgrades"; files[2] = "/etc/apt/apt.conf.d/10periodic"
        n = p_dir_into("/etc/apt/apt.conf.d", names)
        for (i = 1; i <= n; i++) files[++nf] = "/etc/apt/apt.conf.d/" names[i]
        nu = 0; for (i = 1; i <= nf; i++) nu = add_unique(uf, nu, files[i])
        on = 0
        for (i = 1; i <= nu; i++) {
            m = lines_quiet(uf[i], lines)
            for (j = 1; j <= m; j++) {
                t = rx(lines[j], "^[" SPACES "]*apt::periodic::unattended-upgrade[" SPACES "]+\"?[0-9]+")
                if (RX_OK) on = (last_num(t) + 0 > 0)
            }
        }
        return res(on ? "Pass" : "Fail", tv_s(on ? "enabled" : "disabled"), tv_s("enabled"), "APT::Periodic::Unattended-Upgrade is " (on ? "enabled" : "not enabled"))
    }
    if (linux_family("redhat")) {
        split("dnf-automatic-install.timer dnf-automatic.timer dnf5-automatic.timer yum-cron.service", timers, " ")
        ne = 0; hasinst = 0; hascron = 0
        for (i = 1; i <= 4; i++) if (p_service(timers[i]) && tv_bool(SV["enabled"])) {
            en[++ne] = timers[i]
            if (i == 1) hasinst = 1
            if (i == 4) hascron = 1
        }
        if (!ne) return res("Fail", tv_s("no timer enabled"), tv_s("dnf-automatic enabled"), "No dnf-automatic timer (or yum-cron) is enabled")
        if (hasinst) return res("Pass", tv_slist(en, ne), tv_s("enabled"), "dnf-automatic-install.timer installs updates")
        nc = lines_quiet("/etc/dnf/automatic.conf", cl)
        apply = (nc > 0) ? config_value(cl, nc, "apply_updates", "") : ""
        if (nc <= 0 || !CV_FOUND) apply = ""
        ok = hascron || (apply != "" && tv_bool(tv_s(apply)))
        return res(ok ? "Pass" : "Fail", tv_s("apply_updates = " apply), tv_s("apply_updates = yes"), join_arr(en, ne, ", ") " enabled; apply_updates = " apply)
    }
    return res("NotApplicable", "z", "z", "No automatic update check for " os_text("Distribution") "; verify manually")
}

function script_lnx_upd_004(    lines, n, i, k, fl, ln, sp, re, bad, nb, files, nfs, main, g, gfound, ml, nm, problems, np, offf, no, l, dirn, d) {
    sp = "[" SPACES "]"
    if (linux_family("debian")) {
        k = 0
        n = lines_quiet("/etc/apt/sources.list", lines)
        for (i = 1; i <= n; i++) { k++; fl[k] = "/etc/apt/sources.list"; ln[k] = lines[i] }
        k = dir_append("/etc/apt/sources.list.d", "*.list", fl, ln, k)
        k = dir_append("/etc/apt/sources.list.d", "*.sources", fl, ln, k)
        k = dir_append("/etc/apt/apt.conf.d", "*", fl, ln, k)
        re = "(trusted" sp "*=" sp "*yes|^" sp "*trusted:" sp "*yes|allowunauthenticated" sp "+\"?(true|1)|allowinsecurerepositories" sp "+\"?(true|1)|allowdowngradetoinsecurerepositories" sp "+\"?(true|1))"
        nb = 0; nfs = 0
        for (i = 1; i <= k; i++) {
            l = tolower(ln[i])
            if (l ~ ("^" sp "*(#|//)") || l !~ re) continue
            bad[++nb] = fl[i] ": " trim(ln[i])
            nfs = add_unique(files, nfs, fl[i])
        }
        if (nb) return res("Fail", tv_slist(bad, nb), tv_s("signatures required"), "Signature checking is weakened in: " join_arr(files, nfs, ", "))
        return res("Pass", tv_s("signatures required"), tv_s("signatures required"), "APT requires signed repositories")
    }
    if (linux_family("redhat")) {
        main = ""
        if (lines_quiet("/etc/dnf/dnf.conf", ml) >= 0) main = "/etc/dnf/dnf.conf"
        else if (lines_quiet("/etc/yum.conf", ml) >= 0) main = "/etc/yum.conf"
        g = ""; gfound = 0
        if (main != "") { nm = lines_quiet(main, ml); g = config_value(ml, nm, "gpgcheck", "="); gfound = CV_FOUND; if (!gfound) g = "" }
        k = dir_append("/etc/yum.repos.d", "*.repo", fl, ln, 0)
        no = 0
        for (i = 1; i <= k; i++) {
            l = tolower(ln[i])
            if (l ~ ("^" sp "*(gpgcheck|repo_gpgcheck)" sp "*=" sp "*(0|false|no)([^a-z0-9_]|$)") && index(l, "repo_gpgcheck") == 0) no = add_unique(offf, no, fl[i])
        }
        np = 0
        if (!gfound || !tv_bool(tv_s(g))) problems[++np] = "gpgcheck = " (gfound ? g : "(not set)") " in " main
        if (no) problems[++np] = "gpgcheck=0 in " join_arr(offf, no, ", ")
        if (np) return res("Fail", tv_slist(problems, np), tv_s("gpgcheck=1 everywhere"), join_arr(problems, np, "; "))
        return res("Pass", tv_s("gpgcheck=1"), tv_s("gpgcheck=1 everywhere"), "gpgcheck is enabled for the main configuration and all repositories")
    }
    return res("NotApplicable", "z", "z", "No package signature check for " os_text("Distribution") "; verify manually")
}

# Appends the lines of the files in dir matching glob to fl[] (file) / ln[] (line) after position k; returns the new count.
function dir_append(dir, glob, fl, ln, k,    n, i) {
    n = dir_lines(dir, glob)
    for (i = 1; i <= n; i++) { k++; fl[k] = LF_FILE[i]; ln[k] = LF_LINE[i] }
    return k
}

function script_lnx_upd_005(    pk, n, u, nu, i, a, lines, m, first) {
    if (p_stat("/var/run/reboot-required") || p_stat("/run/reboot-required")) {
        n = lines_quiet("/var/run/reboot-required.pkgs", pk); nu = 0
        for (i = 1; i <= n; i++) nu = add_unique(u, nu, pk[i])
        return res("Fail", tv_s("restart required"), tv_s("no restart pending"), "A restart is required" (n > 0 ? " (packages: " join_arr(u, nu, ", ") ")" : ""))
    }
    a[1] = "-r"
    if (p_cmd("needs-restarting", a, 1) && CMD_EXIT == 1) {
        m = split(CMD_OUT, lines, "\n")
        for (i = 1; i <= m && i <= 3; i++) first[i] = lines[i]
        return res("Fail", tv_s("restart required"), tv_s("no restart pending"), "needs-restarting: " join_arr(first, i - 1, " "))
    }
    return res("Pass", tv_s("no restart pending"), tv_s("no restart pending"), "No pending restart was found")
}

function script_lnx_upd_006(    min, a, n, lines, i, f, m, mount, free, rows, nr, low, nl) {
    min = param("MinFreeDiskPercent", 10) + 0
    a[1] = "-P"; a[2] = "-k"
    if (!p_cmd("df", a, 2) || CMD_EXIT != 0) return res("Error", "z", "z", "df failed")
    n = split(CMD_OUT, lines, "\n"); nr = 0; nl = 0
    for (i = 2; i <= n; i++) {
        m = split(lines[i], f, "[" SPACES "]+")
        if (m < 6) continue
        mount = f[6]
        if ((mount == "/" || mount == "/var" || mount == "/var/log" || mount == "/tmp") && f[2] + 0 > 0) {
            free = round1(100 * f[4] / f[2])
            rows[++nr] = mount " " num_fmt(free) "% free"
            if (free < min) low[++nl] = mount " " num_fmt(free) "%"
        }
    }
    if (nl) return res("Fail", tv_slist(rows, nr), tv_s(">= " num_fmt(min) "% free"), "Low disk space: " join_arr(low, nl, ", "))
    return res("Pass", tv_slist(rows, nr), tv_s(">= " num_fmt(min) "% free"), nr " file system(s) above " num_fmt(min) "% free")
}
