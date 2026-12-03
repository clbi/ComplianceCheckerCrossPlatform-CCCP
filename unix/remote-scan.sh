#!/bin/sh
# Runs a scan for a controller ("wincompliance.ps1 remote --transport ssh" or another tool that collects
# results) and prints the result in a form that survives any terminal or SSH channel:
#
#   WINCOMPLIANCE-EXIT:<scan exit code>
#   WINCOMPLIANCE-HOST:<computer name>
#   WINCOMPLIANCE-GZIP-BEGIN        base64 of the gzip-compressed JSON result
#   ...
#   WINCOMPLIANCE-GZIP-END
#
# Without base64 or gzip on the computer the JSON is printed as it is between WINCOMPLIANCE-JSON-BEGIN and
# WINCOMPLIANCE-JSON-END. Scan options (--profile, --app, --check ...) are passed on to wincompliance.sh.
#
# "--sbom cyclonedx,spdx" as the first options also writes an SBOM of the computer after the scan and prints
# each file between WINCOMPLIANCE-SBOM-GZIP-BEGIN:<cdx.json|spdx.json> (or -JSON-BEGIN:) and WINCOMPLIANCE-SBOM-END.
# Nothing is written outside a private temporary folder, which is removed at the end.

set -u
HERE=$(cd "$(dirname "$0")" && pwd)
umask 077
OUT=$(mktemp -d 2>/dev/null || mktemp -d -t wincompliance 2>/dev/null) || { echo "WINCOMPLIANCE-ERROR:cannot create a temporary folder"; exit 5; }
trap 'rm -rf "$OUT"' EXIT
SBOM=
if [ "${1:-}" = "--sbom" ] && [ $# -ge 2 ]; then SBOM=$2; shift 2; fi
GZ=0
command -v gzip >/dev/null 2>&1 && command -v base64 >/dev/null 2>&1 && GZ=1

sh "$HERE/wincompliance.sh" scan "$@" --format json --output "$OUT" --name result --silent 2> "$OUT/stderr"
rc=$?
echo "WINCOMPLIANCE-EXIT:$rc"
echo "WINCOMPLIANCE-HOST:$(uname -n | sed 's/\..*$//')"
if [ ! -s "$OUT/result.json" ]; then
    echo "WINCOMPLIANCE-ERROR:$(tr '\n' ' ' < "$OUT/stderr" | cut -c1-2000)"
    exit "$rc"
fi
if [ "$GZ" -eq 1 ]; then
    echo "WINCOMPLIANCE-GZIP-BEGIN"
    gzip -c "$OUT/result.json" | base64
    echo "WINCOMPLIANCE-GZIP-END"
else
    echo "WINCOMPLIANCE-JSON-BEGIN"
    cat "$OUT/result.json"
    echo
    echo "WINCOMPLIANCE-JSON-END"
fi
if [ -n "$SBOM" ]; then
    # A step of its own: a failing SBOM does not change the scan result.
    sh "$HERE/wincompliance.sh" sbom --format "$SBOM" --output "$OUT" --name result --silent 2>> "$OUT/stderr"
    for ext in cdx.json spdx.json; do
        [ -s "$OUT/result.$ext" ] || continue
        if [ "$GZ" -eq 1 ]; then
            echo "WINCOMPLIANCE-SBOM-GZIP-BEGIN:$ext"
            gzip -c "$OUT/result.$ext" | base64
        else
            echo "WINCOMPLIANCE-SBOM-JSON-BEGIN:$ext"
            cat "$OUT/result.$ext"
            echo
        fi
        echo "WINCOMPLIANCE-SBOM-END"
    done
fi
exit "$rc"
