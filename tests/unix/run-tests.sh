#!/bin/sh
# Tests for the macOS / Linux engine (unix/). Needs nothing but sh and awk, so it runs on every awk the engine
# supports (mawk, gawk, BWK awk on macOS, busybox): WC_AWK=busybox\ awk sh tests/unix/run-tests.sh
#
#   1. unit.awk     regular expression translation, operators, versions, file modes, dates, JSON
#   2. fixtures     scans the machine descriptions in tests/fixtures and compares every check status with
#                   tests/unix/expected/<name>.tsv (generated from the PowerShell engine when the Unix checks
#                   moved to sh, so both engines agree). Refresh after an intended change with --update.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
LIB=$ROOT/unix/lib
AWK=${WC_AWK:-awk}
UPDATE=0
[ "${1:-}" = "--update" ] && UPDATE=1
TMP=$(mktemp -d 2>/dev/null || mktemp -d -t wctest) || exit 2
trap 'rm -rf "$TMP"' EXIT
fail=0

echo "awk: $AWK ($($AWK -W version 2>/dev/null | head -n 1 || true))"

echo "== unit tests"
if $AWK -f "$LIB/json.awk" -f "$LIB/core.awk" -f "$HERE/unit.awk" < /dev/null; then :; else fail=1; fi

echo "== fixture scans"
for spec in linux-hardened: linux-weak: macos-hardened: macos-weak: linux-weak:baseline linux-weak:high; do
    fx=${spec%%:*}; prof=${spec#*:}
    name=$fx${prof:+-$prof}
    WC_AWK=$AWK sh "$ROOT/unix/wincompliance.sh" scan --data "$ROOT/tests/fixtures/$fx.json" ${prof:+--profile "$prof"} \
        --now 2026-12-01T12:00:00 --format json --output "$TMP" --name "$name" --silent
    rc=$?
    if [ ! -s "$TMP/$name.json" ]; then echo "FAIL $name: no result (exit code $rc)"; fail=1; continue; fi
    $AWK -f "$LIB/json.awk" -f "$LIB/core.awk" -f "$HERE/results.awk" "$TMP/$name.json" | LC_ALL=C sort > "$TMP/$name.tsv"
    if [ "$UPDATE" -eq 1 ]; then cp "$TMP/$name.tsv" "$HERE/expected/$name.tsv"; echo "updated $name"; continue; fi
    # diff is not on every minimal image (e.g. Rocky Linux containers), so compare with awk.
    if $AWK 'NR == FNR { e[FNR] = $0; ne = FNR; next } { a[FNR] = $0; na = FNR }
        END { n = (ne > na) ? ne : na; bad = 0
              for (i = 1; i <= n; i++) if (e[i] != a[i]) { bad = 1; if (i in e) print "< " e[i]; if (i in a) print "> " a[i] }
              exit bad }' "$HERE/expected/$name.tsv" "$TMP/$name.tsv" > "$TMP/$name.diff"; then
        echo "ok   $name ($(wc -l < "$TMP/$name.tsv" | tr -d ' ') checks, exit code $rc)"
    else
        echo "FAIL $name: statuses differ from tests/unix/expected/$name.tsv (< expected, > actual)"; cat "$TMP/$name.diff"; fail=1
    fi
done

echo "== command line"
out=$(sh "$ROOT/unix/wincompliance.sh" list --os linux 2>&1); case "$out" in *WC-LNX-SSH-001*) echo "ok   list --os linux" ;; *) echo "FAIL list --os linux"; fail=1 ;; esac
sh "$ROOT/unix/wincompliance.sh" scan --profile nope --data "$ROOT/tests/fixtures/linux-weak.json" --silent > /dev/null 2>&1
[ $? -eq 2 ] && echo "ok   unknown profile gives exit code 2" || { echo "FAIL unknown profile exit code"; fail=1; }
sh "$ROOT/unix/wincompliance.sh" scan --data "$ROOT/tests/fixtures/weak.json" --silent > /dev/null 2>&1
[ $? -eq 2 ] && echo "ok   a Windows machine description is refused" || { echo "FAIL Windows description"; fail=1; }
WC_AWK=$AWK sh "$ROOT/unix/wincompliance.sh" scan --data "$ROOT/tests/fixtures/macos-weak.json" --format json,html,csv --output "$TMP/r" --name all --silent
rep=ok
for f in json html csv; do [ -s "$TMP/r/all.$f" ] || { echo "FAIL no $f report"; rep=; fail=1; }; done
[ -n "$rep" ] && grep -q '__WC_DATA__' "$TMP/r/all.html" && { echo "FAIL the HTML report has no data"; rep=; fail=1; }
[ -n "$rep" ] && echo "ok   json, html and csv reports"

echo "== SBOM (CycloneDX and SPDX)"
sbom_ok() {   # description, file, fixed strings that must all be in the file
    d=$1; f=$2; shift 2
    if [ ! -s "$f" ]; then echo "FAIL $d: $f was not written"; fail=1; return; fi
    for s in "$@"; do
        if ! grep -qF -- "$s" "$f"; then echo "FAIL $d: '$s' is missing in $f"; fail=1; return; fi
    done
    # The file must be one valid JSON document.
    if ! $AWK -f "$LIB/json.awk" -f "$LIB/core.awk" -v F="$f" 'BEGIN { json_init(); exit !json_load_file(F, "D") }' < /dev/null; then echo "FAIL $d: $f is not valid JSON"; fail=1; return; fi
    echo "ok   $d"
}
WC_AWK=$AWK sh "$ROOT/unix/wincompliance.sh" sbom --data "$ROOT/tests/fixtures/linux-weak.json" --format all --output "$TMP/sbom" --name deb --silent
sbom_ok "CycloneDX for a Debian/Ubuntu machine (purl pkg:deb)" "$TMP/sbom/deb.cdx.json" '"bomFormat":"CycloneDX","specVersion":"1.6"' \
    '"type":"operating-system","bom-ref":"os","name":"ubuntu","version":"24.04"' '"type":"device","bom-ref":"host","name":"lnx-weak"' \
    '"purl":"pkg:deb/ubuntu/openssh-server@1:9.6p1-3ubuntu13?distro=ubuntu-24.04"' '"bom-ref":"pkg-10"' '"phase":"operations"'
grep -qF '"bom-ref":"pkg-11"' "$TMP/sbom/deb.cdx.json" && { echo "FAIL deb: more components than installed packages"; fail=1; }
sbom_ok "SPDX 2.3 for the same machine" "$TMP/sbom/deb.spdx.json" '"spdxVersion":"SPDX-2.3"' '"dataLicense":"CC0-1.0"' \
    '"SPDXID":"SPDXRef-Package-10"' '"relationshipType":"DESCRIBES"' '"primaryPackagePurpose":"OPERATING_SYSTEM"' \
    '"referenceType":"purl","referenceLocator":"pkg:deb/ubuntu/openssh-server@1:9.6p1-3ubuntu13?distro=ubuntu-24.04"'
WC_AWK=$AWK sh "$ROOT/unix/wincompliance.sh" sbom --data "$ROOT/tests/sbom/rocky.json" --format cyclonedx,spdx --output "$TMP/sbom" --name rpm --silent
sbom_ok "rpm packages: epoch, architecture, encoded names, duplicates removed" "$TMP/sbom/rpm.cdx.json" \
    '"purl":"pkg:rpm/rocky/openssl@3.0.7-27.el9?arch=x86_64&epoch=1&distro=rocky-9.4"' \
    '"purl":"pkg:rpm/rocky/libstdc%2B%2B@11.4.1-3.el9?arch=x86_64&distro=rocky-9.4"' \
    '"purl":"pkg:rpm/rocky/bash@5.1.8-9.el9?arch=x86_64&distro=rocky-9.4"' '"publisher":"Rocky Enterprise Software Foundation"'
[ "$(grep -c '"name":"bash"' "$TMP/sbom/rpm.cdx.json")" -eq 1 ] || { echo "FAIL rpm: the duplicate bash package was not removed"; fail=1; }
sbom_ok "SPDX supplier" "$TMP/sbom/rpm.spdx.json" '"supplier":"Organization: Rocky Enterprise Software Foundation"' '"supplier":"NOASSERTION"'
WC_AWK=$AWK sh "$ROOT/unix/wincompliance.sh" sbom --data "$ROOT/tests/fixtures/macos-weak.json" --output "$TMP/sbom" --name mac --silent
sbom_ok "macOS applications (CycloneDX is the default format)" "$TMP/sbom/mac.cdx.json" '"name":"macOS"' '"name":"Google Chrome","version":"120.0.6099.109","publisher":"Google LLC"' \
    '"value":"macos-app"'
grep -qF '"purl"' "$TMP/sbom/mac.cdx.json" && { echo "FAIL mac: macOS applications have no package URL type"; fail=1; }
[ -f "$TMP/sbom/mac.spdx.json" ] && { echo "FAIL mac: SPDX written without --format spdx"; fail=1; }
out=$(sh "$ROOT/unix/wincompliance.sh" sbom --data "$ROOT/tests/fixtures/macos-weak.json" --format pdf --output "$TMP/sbom" 2>&1)
case "$out" in *"not supported"*) echo "ok   unknown SBOM format is reported" ;; *) echo "FAIL unknown SBOM format: $out"; fail=1 ;; esac

echo "== extension points (script and shell checks from a content folder, live scan)"
mkdir -p "$TMP/content/checks"
cat > "$TMP/content/checks/extra.json" <<'JSON'
{ "defaults": { "os": ["macOS", "Linux"], "category": "Test", "references": { "iso27002": ["8.9"] } },
  "checks": [
    { "id": "WC-TST-001", "title": "shell check", "test": { "type": "shell", "script": "probe.sh", "arguments": ["hello world"] } },
    { "id": "WC-TST-002", "title": "awk check", "test": { "type": "script", "function": "tst_002" } }
  ] }
JSON
printf '#!/bin/sh\necho "status: Pass"\necho "actual: $1"\necho "message: got $1"\n' > "$TMP/content/checks/probe.sh"
printf 'function script_tst_002() { return res("Fail", tv_s("x"), tv_s("y"), "max " param("MaxLocalAdmins", 3)) }\n' > "$TMP/content/checks/extra.awk"
WC_AWK=$AWK sh "$ROOT/unix/wincompliance.sh" scan --checks-path "$TMP/content" --check 'WC-TST-*' --format json --output "$TMP" --name ext --silent
$AWK -f "$LIB/json.awk" -f "$LIB/core.awk" -f "$HERE/results.awk" "$TMP/ext.json" | LC_ALL=C sort > "$TMP/ext.tsv"
if [ "$(cat "$TMP/ext.tsv")" = "WC-TST-001	Pass
WC-TST-002	Fail" ] && grep -q 'got hello world' "$TMP/ext.json" && grep -q '"max 3"' "$TMP/ext.json"; then
    echo "ok   shell and awk script checks"
else
    echo "FAIL shell and awk script checks:"; cat "$TMP/ext.tsv"; fail=1
fi

if [ "$fail" -ne 0 ]; then echo "FAILED"; exit 1; fi
echo "All tests passed."
