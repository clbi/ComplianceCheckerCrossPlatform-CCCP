# Script checks: Linux host firewall, mandatory access control, anti-malware, file integrity,
# disk encryption and time synchronisation. Metadata is in protection.json.

function script_lnx_net_020() {
    if (linux_firewall()) return res("Pass", tv_s(FW_PRODUCT), tv_s("an active host firewall"), FW_PRODUCT " is active (" FW_DETAIL ")")
    return res("Fail", tv_s("none"), tv_s("an active host firewall"), "No active host firewall was found (" FW_DETAIL ")")
}

function script_lnx_net_021() {
    if (!linux_firewall()) return res("Fail", tv_s("no firewall"), tv_s("default deny"), "No active host firewall")
    return res(FW_DENY ? "Pass" : "Fail", tv_s(FW_PRODUCT ": " FW_POLICY), tv_s("default deny"), FW_PRODUCT " incoming default: " FW_POLICY)
}

function script_lnx_mal_001(    se, n, cfg, cl, nc, cur, ok, aa, prof, np, i, enf, cmp) {
    n = lines_quiet("/sys/fs/selinux/enforce", se)
    if (n >= 0) {
        nc = lines_quiet("/etc/selinux/config", cl)
        cfg = (nc > 0) ? config_value(cl, nc, "SELINUX", "=") : ""
        if (nc <= 0 || !CV_FOUND) cfg = ""
        cur = (trim(se[1]) == "1") ? "enforcing" : "permissive"
        ok = (cur == "enforcing" && (cfg == "" || tolower(cfg) == "enforcing"))
        return res(ok ? "Pass" : "Fail", tv_s("SELinux " cur " (config: " cfg ")"), tv_s("enforcing"), "SELinux is " cur "; /etc/selinux/config SELINUX=" cfg)
    }
    n = lines_quiet("/sys/module/apparmor/parameters/enabled", aa)
    if (n >= 1 && toupper(trim(aa[1])) == "Y") {
        np = lines_quiet("/sys/kernel/security/apparmor/profiles", prof)
        if (np < 0) return res("Pass", tv_s("AppArmor enabled"), tv_s("enforcing"), "AppArmor is enabled (run as root to count the loaded profiles)")
        enf = 0; cmp = 0
        for (i = 1; i <= np; i++) {
            if (index(tolower(prof[i]), "(enforce)")) enf++
            if (index(tolower(prof[i]), "(complain)")) cmp++
        }
        return res(enf > 0 ? "Pass" : "Fail", tv_s("AppArmor: " enf " enforce, " cmp " complain"), tv_s("enforcing"),
            "AppArmor is enabled with " enf " profile(s) in enforce and " cmp " in complain mode")
    }
    return res("Fail", tv_s("none"), tv_s("SELinux enforcing or AppArmor enabled"), "Neither SELinux nor AppArmor is active")
}

function script_lnx_mal_002(    names, k, dirs, i) {
    k = packages_matching("^(mdatp|falcon-sensor|sentinelagent|SentinelAgent|sophos-spl.*|savlinux|ds-agent|ds_agent|eset.*|cb-psc-sensor|cbagentd|cylance.*|elastic-agent|bitdefender.*|clamav-daemon|clamd|clamav-server|f-secure.*|withsecure.*|kesl|mcafee.*|trellix.*)$", names)
    split("/opt/CrowdStrike /opt/microsoft/mdatp /opt/sentinelone /opt/sophos-spl", dirs, " ")
    for (i = 1; i <= 4; i++) if (p_stat(dirs[i])) names[++k] = dirs[i]
    if (k) return res("Pass", tv_slist(names, k), tv_s("an anti-malware / EDR agent"), "Found: " join_arr(names, k, ", "))
    return res("Fail", tv_s("(none)"), tv_s("an anti-malware / EDR agent"), "No known anti-malware or EDR agent was found")
}

function script_lnx_mal_003(    names, k) {
    k = packages_matching("^(aide|aide-common|tripwire|samhain|ossec-hids|ossec-hids-agent|wazuh-agent)$", names)
    if (k) return res("Pass", tv_slist(names, k), tv_s("a FIM tool"), "Installed: " join_arr(names, k, ", "))
    return res("Fail", tv_s("(none)"), tv_s("a FIM tool"), "No file integrity monitoring tool is installed")
}

# Walks an lsblk JSON tree; sets CRY_ROOT (device name of "/") and CRY_ENC (an ancestor or itself is "crypt").
function lsblk_walk(path, crypt,    c, i, ch) {
    c = crypt || tolower(jstr(path, "type")) == "crypt"
    if (jstr(path, "mountpoint") == "/") { CRY_ENC = c; CRY_ROOT = jstr(path, "name") }
    ch = jchild(path, "children")
    if (ch != "" && J[ch] == "[") for (i = 1; i <= JN[ch]; i++) lsblk_walk(ch SUBSEP i, c)
}

function script_lnx_cry_001(    a, ok, bd, i) {
    a[1] = "-J"; a[2] = "-o"; a[3] = "NAME,TYPE,MOUNTPOINT"
    if (!p_cmd("lsblk", a, 3) || CMD_EXIT != 0) return res("Error", "z", "z", "lsblk failed")
    if (!json_load_text(CMD_OUT, "LSBLK")) { ERR = "lsblk output could not be read: " JSON_ERROR; return }
    CRY_ROOT = ""; CRY_ENC = 0
    bd = jchild("LSBLK", "blockdevices")
    if (bd != "" && J[bd] == "[") for (i = 1; i <= JN[bd]; i++) lsblk_walk(bd SUBSEP i, 0)
    json_clear("LSBLK")
    if (CRY_ROOT == "") return res("NotApplicable", "z", "z", "The root file system is not on a local block device (container, network or virtual root)")
    return res(CRY_ENC ? "Pass" : "Fail", tv_s(CRY_ROOT (CRY_ENC ? " (encrypted)" : " (not encrypted)")), tv_s("LUKS / dm-crypt"),
        "The root file system on " CRY_ROOT " is " (CRY_ENC ? "" : "not ") "encrypted")
}

function script_lnx_time_001(    act, k) {
    k = active_services("chrony.service chronyd.service systemd-timesyncd.service ntp.service ntpd.service ntpsec.service openntpd.service", act)
    if (k) return res("Pass", tv_slist(act, k), tv_s("a running time service"), "Running: " join_arr(act, k, ", "))
    return res("Fail", tv_s("(none)"), tv_s("a running time service"), "No time synchronisation service is running")
}

function script_lnx_time_002(    files, nf, names, n, i, lines, m, j, hits, k, sp, ns, l, first) {
    split("/etc/chrony/chrony.conf /etc/chrony.conf /etc/ntp.conf /etc/ntpsec/ntp.conf /etc/openntpd/ntpd.conf /etc/systemd/timesyncd.conf", files, " ")
    nf = 6
    n = p_dir_into("/etc/chrony/sources.d", names); for (i = 1; i <= n; i++) files[++nf] = "/etc/chrony/sources.d/" names[i]
    delete names
    n = p_dir_into("/etc/systemd/timesyncd.conf.d", names); for (i = 1; i <= n; i++) files[++nf] = "/etc/systemd/timesyncd.conf.d/" names[i]
    sp = "[" SPACES "]"; ns = "[^" SPACES "]"
    k = 0
    for (i = 1; i <= nf; i++) {
        m = lines_quiet(files[i], lines)
        for (j = 1; j <= m; j++) {
            l = tolower(lines[j])
            if (l ~ ("^" sp "*(server|pool|servers)" sp "+" ns) || l ~ ("^" sp "*(ntp|fallbackntp)=" ns)) hits[++k] = basename(files[i]) ": " trim(lines[j])
        }
    }
    if (!k) return res("Fail", tv_s("(none)"), tv_s("a configured time source"), "No time source is configured")
    for (i = 1; i <= k && i <= 5; i++) first[i] = hits[i]
    return res("Pass", tv_slist(first, i - 1), tv_s("a configured time source"), k " time source line(s) configured")
}
