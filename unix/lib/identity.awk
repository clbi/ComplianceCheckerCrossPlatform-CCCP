# identity.awk - which computer a scan report or SBOM describes, for CCCP Server uploads.
# Usage: awk -f json.awk -f core.awk -f identity.awk FILE
# Prints one line separated by \037 (unit separator, so empty fields survive shell splitting): document kind (scan, cyclonedx, spdx), machine id, computer name, domain, asset
# kind (host, tenant). Prints "error<US>message" when the file is not a report or SBOM.
BEGIN {
    if (!json_load_file(ARGV[1], "M")) { printf "error\037not valid JSON\n"; exit }
    doc = ""; mid = ""; name = ""; dom = ""; kind = "host"
    if (tolower(jstr("M", "bomFormat")) == "cyclonedx") {
        doc = "cyclonedx"
        c = jwalk("M", "metadata/component")
        if (c != "") {
            name = jstr(c, "name")
            p = jchild(c, "properties")
            if (p != "") for (i = 1; i <= JN[p]; i++) {
                n = jstr(p SUBSEP i, "name")
                if (n == "wincompliance:machineId") mid = jstr(p SUBSEP i, "value")
                if (n == "wincompliance:domain") dom = jstr(p SUBSEP i, "value")
            }
        }
    }
    else if (jstr("M", "spdxVersion") != "") {
        doc = "spdx"
        p = jchild("M", "packages")
        if (p != "") for (i = 1; i <= JN[p]; i++) {
            if (jstr(p SUBSEP i, "SPDXID") == "SPDXRef-Host" || jstr(p SUBSEP i, "primaryPackagePurpose") == "DEVICE") { name = jstr(p SUBSEP i, "name"); break }
        }
    }
    else if (jhas("M", "Scan") && jhas("M", "Host")) {
        doc = "scan"
        h = jchild("M", "Host")
        name = jstr(h, "ComputerName"); mid = jstr(h, "MachineId"); dom = jstr(h, "Domain")
        if (jstr(h, "Family") == "Tenant") kind = "tenant"
    }
    else { printf "error\037not a WinCompliance scan report or an SBOM\n"; exit }
    if (name == "") { printf "error\037the file does not say which computer it describes\n"; exit }
    gsub(/[\t\r\n\037]/, " ", name); gsub(/[\t\r\n\037]/, " ", dom); gsub(/[\t\r\n\037]/, "", mid)
    printf "%s\037%s\037%s\037%s\037%s\n", doc, tolower(trim(mid)), name, dom, kind
    exit
}
