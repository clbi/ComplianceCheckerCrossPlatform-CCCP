# sbom.awk - software bill of materials (SBOM) of the scanned computer: "wincompliance.sh sbom".
#
# Lists the operating system and every installed package / application (p_software: dpkg, rpm, pacman, apk,
# macOS applications; plus snap and flatpak packages on Linux) and writes it as
#   CycloneDX 1.6 JSON  <name>.cdx.json   (default; Dependency-Track, Grype, Trivy ...)
#   SPDX 2.3 JSON       <name>.spdx.json
# Linux packages get a Package URL (purl: pkg:deb/..., pkg:rpm/..., pkg:apk/..., pkg:alpm/...) so vulnerability
# scanners can match them against advisories. Read-only, like the scan. Uses FORMATS, OUTDIR, NAME, STARTED,
# SCANID and VERSION from engine.awk.

function sbom_run(    fmts, nf, i, f, base, path, n) {
    n = sbom_collect()
    nf = opt_list(tolower(FORMATS), fmts)
    base = NAME
    if (base == "") base = "sbom-" tv_text(p_os("ComputerName")) "-" now_text("+%Y%m%d-%H%M%S")
    for (i = 1; i <= nf; i++) {
        f = fmts[i]
        if (f == "cyclonedx" || f == "cdx") path = OUTDIR "/" base ".cdx.json"
        else if (f == "spdx") path = OUTDIR "/" base ".spdx.json"
        else { warn("SBOM format '" f "' is not supported (use cyclonedx, spdx or all)"); continue }
        if (f == "spdx") printf "%s\n", sbom_spdx() > path
        else printf "%s\n", sbom_cyclonedx() > path
        close(path)
        if (!SILENT) print "SBOM written: " path " (" n " components)"
    }
}

# ---------------------------------------------------------------------------------------------
# Inventory: C_NAME[i] C_VER[i] C_PUB[i] C_ARCH[i] C_SRC[i] C_LOC[i] C_ID[i] C_PURL[i], sorted by name.

function sbom_add(name, ver, pub, arch, src, loc, id, epoch,    k) {
    if (name == "") return
    k = tolower(name) SUBSEP ver SUBSEP arch SUBSEP src
    if (k in C_SEEN) return
    C_SEEN[k] = 1
    C_N++
    C_NAME[C_N] = name; C_VER[C_N] = ver; C_PUB[C_N] = pub; C_ARCH[C_N] = arch; C_SRC[C_N] = src; C_LOC[C_N] = loc; C_ID[C_N] = id
    C_PURL[C_N] = sbom_purl(name, ver, arch, src, epoch)
}

function sbom_collect(    n, i, src, pub, id) {
    C_N = 0
    OS_ID = tolower(tv_text(p_os("Distribution"))); if (OS_ID == "macos") OS_ID = ""
    OS_VER = tv_text(p_os("Version"))
    n = p_software()
    for (i = 1; i <= n; i++) {
        src = SW_SRC[i]
        if (src == "") src = sbom_default_source()
        pub = SW_PUB[i]; id = ""
        # macOS applications carry their bundle identifier in the publisher field (com.google.Chrome).
        if (SW_SRC[i] == "macos-app") { id = pub; pub = "" }
        sbom_add(SW_NAME[i], SW_VER[i], pub, SW_ARCH[i], src, SW_LOC[i], id, SW_EPOCH[i])
    }
    if (!MOCK && FAMILY == "Linux") sbom_snap_flatpak()
    sbom_sort()
    return C_N
}

# Package manager of a machine description (--data) that does not name one: from the distribution.
function sbom_default_source(    like) {
    if (FAMILY == "macOS") return "macos-app"
    like = " " OS_ID " " tolower(tv_text(p_os("DistributionLike"))) " "
    if (like ~ / (debian|ubuntu|linuxmint|raspbian|kali|pop) /) return "dpkg"
    if (like ~ / (rhel|fedora|centos|rocky|almalinux|ol|amzn|suse|opensuse|sles|opensuse-leap|opensuse-tumbleweed) /) return "rpm"
    if (like ~ / alpine /) return "apk"
    if (like ~ / (arch|manjaro|endeavouros) /) return "pacman"
    return ""
}

function sbom_snap_flatpak(    n, lines, i, f, m) {
    # snap list: Name Version Rev Tracking Publisher Notes
    if (p_run1("snap", "list") && CMD_EXIT == 0) {
        n = split(CMD_OUT, lines, "\n")
        for (i = 2; i <= n; i++) {
            m = split(lines[i], f, " ")
            if (m >= 2) sbom_add(f[1], f[2], (m >= 5) ? f[5] : "", "", "snap", "", "", "")
        }
    }
    if (p_run3("flatpak", "list", "--columns=application,version,origin", "--system") && CMD_EXIT == 0) {
        n = split(CMD_OUT, lines, "\n")
        for (i = 1; i <= n; i++) {
            m = split(lines[i], f, "\t")
            if (m >= 1 && trim(f[1]) != "") sbom_add(trim(f[1]), (m >= 2) ? trim(f[2]) : "", (m >= 3) ? trim(f[3]) : "", "", "flatpak", "", trim(f[1]), "")
        }
    }
}

# Heap sort of the component indexes by name and version (package lists can have thousands of entries).
function sbom_sort(    i, n, t, key) {
    n = C_N
    for (i = 1; i <= n; i++) { C_ORD[i] = i; C_KEY[i] = tolower(C_NAME[i]) "\001" C_VER[i] "\001" C_ARCH[i] "\001" C_SRC[i] }
    for (i = int(n / 2); i >= 1; i--) sbom_sift(i, n)
    for (i = n; i > 1; i--) { t = C_ORD[1]; C_ORD[1] = C_ORD[i]; C_ORD[i] = t; sbom_sift(1, i - 1) }
}

function sbom_sift(i, n,    c, t) {
    while (2 * i <= n) {
        c = 2 * i
        if (c < n && C_KEY[C_ORD[c + 1]] > C_KEY[C_ORD[c]]) c++
        if (C_KEY[C_ORD[i]] >= C_KEY[C_ORD[c]]) return
        t = C_ORD[i]; C_ORD[i] = C_ORD[c]; C_ORD[c] = t
        i = c
    }
}

# ---------------------------------------------------------------------------------------------
# Package URLs (https://github.com/package-url/purl-spec)

function purl_init(    i, c) {
    if (PURL_READY) return
    PURL_READY = 1
    for (i = 32; i < 127; i++) { c = sprintf("%c", i); PURL_HEX[c] = sprintf("%%%02X", i) }
}

# Percent-encodes everything except letters, digits and . - _ ~ (and ":" in versions, as the spec allows).
function purl_enc(s, keepcolon,    out, i, c, n) {
    purl_init()
    out = ""; n = length(s)
    for (i = 1; i <= n; i++) {
        c = substr(s, i, 1)
        if (c ~ /[A-Za-z0-9._~-]/ || (keepcolon && c == ":")) out = out c
        else if (c in PURL_HEX) out = out PURL_HEX[c]
        else out = out c
    }
    return out
}

function sbom_purl(name, ver, arch, src, epoch,    type, ns, q, v) {
    if (src == "dpkg") { type = "deb"; name = tolower(name) }
    else if (src == "rpm") type = "rpm"
    else if (src == "apk") type = "apk"
    else if (src == "pacman") type = "alpm"
    else return ""
    ns = OS_ID
    if (ns == "") ns = (type == "deb") ? "debian" : (type == "apk") ? "alpine" : (type == "alpm") ? "arch" : ""
    v = ver
    if (type == "rpm" && match(v, /^[0-9]+:/)) { if (epoch == "") epoch = substr(v, 1, RLENGTH - 1); v = substr(v, RLENGTH + 1) }
    q = ""
    if (arch != "") q = q "&arch=" purl_enc(arch)
    if (type == "rpm" && epoch != "" && epoch != "0") q = q "&epoch=" purl_enc(epoch)
    if (OS_ID != "" && OS_VER != "") q = q "&distro=" purl_enc(OS_ID "-" OS_VER)
    if (q != "") q = "?" substr(q, 2)
    return "pkg:" type "/" (ns != "" ? purl_enc(ns) "/" : "") purl_enc(name) (v != "" ? "@" purl_enc(v, 1) : "") q
}

# ---------------------------------------------------------------------------------------------
# CycloneDX 1.6

function cdx_prop(name, value) { return (value == "") ? "" : ",{\"name\":" json_str("wincompliance:" name) ",\"value\":" json_str(value) "}" }
function cdx_props(s) { return (s == "") ? "" : ",\"properties\":[" substr(s, 2) "]" }

function sbom_os_name(    d) {
    if (FAMILY == "macOS") return "macOS"
    d = tv_text(p_os("Distribution"))
    return (d != "") ? d : "linux"
}

# A random version 4 UUID from the scan id (CycloneDX serial numbers must be RFC 4122 UUIDs).
function sbom_uuid(    u, c) {
    u = tolower(SCANID)
    if (length(u) != 36 || substr(u, 9, 1) != "-" || substr(u, 24, 1) != "-") return u
    c = index("0123456789abcdef", substr(u, 20, 1)); if (c < 1) c = 1
    return substr(u, 1, 14) "4" substr(u, 16, 4) substr("89ab", (c - 1) % 4 + 1, 1) substr(u, 21)
}

function sbom_cyclonedx(    out, host, i, k, p) {
    host = tv_text(p_os("ComputerName"))
    out = "{\"$schema\":\"http://cyclonedx.org/schema/bom-1.6.schema.json\",\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\"" \
        ",\"serialNumber\":" json_str("urn:uuid:" sbom_uuid()) ",\"version\":1"
    out = out ",\n\"metadata\":{\"timestamp\":" json_str(STARTED) ",\"lifecycles\":[{\"phase\":\"operations\"}]" \
        ",\"tools\":{\"components\":[{\"type\":\"application\",\"name\":\"WinCompliance\",\"version\":" json_str(VERSION) \
        ",\"externalReferences\":[{\"type\":\"vcs\",\"url\":\"https://github.com/clbi/ComplianceCheckerCrossPlatform-CCCP\"}]}]}"
    p = cdx_prop("os", tv_text(p_os("Caption"))) cdx_prop("kernel", tv_text(p_os("Kernel"))) cdx_prop("architecture", tv_text(p_os("Architecture"))) \
        cdx_prop("domain", tv_text(p_os("Domain"))) cdx_prop("machineId", tv_text(p_os("MachineId"))) cdx_prop("engine", "posix-sh") cdx_prop("provider", PROVIDER_NAME)
    out = out ",\"component\":{\"type\":\"device\",\"bom-ref\":\"host\",\"name\":" json_str(host) cdx_props(p) "}}"
    p = cdx_prop("family", FAMILY) cdx_prop("build", tv_text(p_os("Build"))) cdx_prop("kernel", tv_text(p_os("Kernel"))) \
        cdx_prop("architecture", tv_text(p_os("Architecture")))
    out = out ",\n\"components\":[\n{\"type\":\"operating-system\",\"bom-ref\":\"os\",\"name\":" json_str(sbom_os_name()) \
        (OS_VER != "" ? ",\"version\":" json_str(OS_VER) : "") ",\"description\":" json_str(tv_text(p_os("Caption"))) cdx_props(p) "}"
    for (k = 1; k <= C_N; k++) {
        i = C_ORD[k]
        out = out ",\n{\"type\":\"application\",\"bom-ref\":" json_str("pkg-" k) ",\"name\":" json_str(C_NAME[i])
        if (C_VER[i] != "") out = out ",\"version\":" json_str(C_VER[i])
        if (C_PUB[i] != "") out = out ",\"publisher\":" json_str(C_PUB[i])
        if (C_PURL[i] != "") out = out ",\"purl\":" json_str(C_PURL[i])
        p = cdx_prop("source", C_SRC[i]) cdx_prop("architecture", C_ARCH[i]) cdx_prop("install-location", C_LOC[i]) cdx_prop("identifier", C_ID[i])
        out = out cdx_props(p) "}"
    }
    return out "\n]}"
}

# ---------------------------------------------------------------------------------------------
# SPDX 2.3

# SPDX supplier: "Organization: name (email)" or NOASSERTION; "Name <mail@x>" (Debian maintainers) is rewritten.
function spdx_supplier(s,    name, mail) {
    s = trim(s)
    if (s == "") return "NOASSERTION"
    if (match(s, /<[^>]*>/)) { mail = substr(s, RSTART + 1, RLENGTH - 2); name = trim(substr(s, 1, RSTART - 1)); s = name (mail != "" ? " (" mail ")" : "") }
    return "Organization: " s
}

function spdx_package(id, name, ver, supplier, purpose, purl, comment,    out) {
    out = "{\"SPDXID\":" json_str(id) ",\"name\":" json_str(name)
    if (ver != "") out = out ",\"versionInfo\":" json_str(ver)
    out = out ",\"supplier\":" json_str(supplier) ",\"downloadLocation\":\"NOASSERTION\",\"filesAnalyzed\":false" \
        ",\"primaryPackagePurpose\":" json_str(purpose)
    if (purl != "") out = out ",\"externalRefs\":[{\"referenceCategory\":\"PACKAGE-MANAGER\",\"referenceType\":\"purl\",\"referenceLocator\":" json_str(purl) "}]"
    if (comment != "") out = out ",\"comment\":" json_str(comment)
    return out "}"
}

function spdx_rel(a, type, b) { return "{\"spdxElementId\":" json_str(a) ",\"relationshipType\":" json_str(type) ",\"relatedSpdxElement\":" json_str(b) "}" }

function sbom_spdx(    out, host, safe, i, k, c, rels) {
    host = tv_text(p_os("ComputerName"))
    safe = host; gsub(/[^A-Za-z0-9.-]/, "-", safe)
    out = "{\"spdxVersion\":\"SPDX-2.3\",\"dataLicense\":\"CC0-1.0\",\"SPDXID\":\"SPDXRef-DOCUMENT\"" \
        ",\"name\":" json_str(host " installed software") \
        ",\"documentNamespace\":" json_str("https://github.com/clbi/ComplianceCheckerCrossPlatform-CCCP/spdx/" safe "-" sbom_uuid()) \
        ",\"creationInfo\":{\"created\":" json_str(STARTED) ",\"creators\":[" json_str("Tool: WinCompliance-" VERSION) "]}"
    out = out ",\n\"packages\":[\n" spdx_package("SPDXRef-Host", host, "", "NOASSERTION", "DEVICE", "", tv_text(p_os("Caption")))
    out = out ",\n" spdx_package("SPDXRef-OperatingSystem", sbom_os_name(), OS_VER, "NOASSERTION", "OPERATING_SYSTEM", "", tv_text(p_os("Caption")))
    rels = spdx_rel("SPDXRef-DOCUMENT", "DESCRIBES", "SPDXRef-Host") ",\n" spdx_rel("SPDXRef-Host", "CONTAINS", "SPDXRef-OperatingSystem")
    for (k = 1; k <= C_N; k++) {
        i = C_ORD[k]
        c = "Source: " C_SRC[i] (C_ARCH[i] != "" ? "; architecture: " C_ARCH[i] : "") (C_LOC[i] != "" ? "; location: " C_LOC[i] : "") (C_ID[i] != "" ? "; identifier: " C_ID[i] : "")
        if (C_SRC[i] == "") c = ""
        out = out ",\n" spdx_package("SPDXRef-Package-" k, C_NAME[i], C_VER[i], spdx_supplier(C_PUB[i]), "APPLICATION", C_PURL[i], c)
        rels = rels ",\n" spdx_rel("SPDXRef-Host", "CONTAINS", "SPDXRef-Package-" k)
    }
    return out "\n],\n\"relationships\":[\n" rels "\n]}"
}
