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
# Nothing is written outside a private temporary folder, which is removed at the end.

set -u
HERE=$(cd "$(dirname "$0")" && pwd)
umask 077
OUT=$(mktemp -d 2>/dev/null || mktemp -d -t wincompliance 2>/dev/null) || { echo "WINCOMPLIANCE-ERROR:cannot create a temporary folder"; exit 5; }
trap 'rm -rf "$OUT"' EXIT

sh "$HERE/wincompliance.sh" scan "$@" --format json --output "$OUT" --name result --silent 2> "$OUT/stderr"
rc=$?
echo "WINCOMPLIANCE-EXIT:$rc"
echo "WINCOMPLIANCE-HOST:$(uname -n | sed 's/\..*$//')"
if [ ! -s "$OUT/result.json" ]; then
    echo "WINCOMPLIANCE-ERROR:$(tr '\n' ' ' < "$OUT/stderr" | cut -c1-2000)"
    exit "$rc"
fi
if command -v gzip >/dev/null 2>&1 && command -v base64 >/dev/null 2>&1; then
    echo "WINCOMPLIANCE-GZIP-BEGIN"
    gzip -c "$OUT/result.json" | base64
    echo "WINCOMPLIANCE-GZIP-END"
else
    echo "WINCOMPLIANCE-JSON-BEGIN"
    cat "$OUT/result.json"
    echo
    echo "WINCOMPLIANCE-JSON-END"
fi
exit "$rc"
