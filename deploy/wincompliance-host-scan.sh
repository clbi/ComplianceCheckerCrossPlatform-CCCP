#!/bin/sh
# Runs a WinCompliance scan on this macOS or Linux computer and delivers the result - the POSIX sh counterpart
# of Invoke-WCHostScan.ps1. Needs nothing but the base system (sh, awk; curl for --upload-url and --server;
# unzip for a .zip).
#
#   * to a folder or mounted share   (--result-path /mnt/share/results)
#   * to Azure Blob Storage          (--upload-url 'https://<account>.blob.core.windows.net/<container>?<SAS>')
#   * to CCCP Server                 (--server https://cccp.example.com; registers itself the first time with the
#                                     enrollment token from WINCOMPLIANCE_ENROLLMENT_TOKEN or
#                                     /etc/wincompliance/enrollment-token, then uses its own upload key)
#
# Used by the launchd / systemd / cron job from register-wincompliance-scan.sh, by deployment tools (Ansible,
# Jamf, Intune shell scripts ...) and by hand. <COMPUTER>.status.json is delivered on every run, also when the
# scan fails, so "wincompliance.ps1 merge" can show which computers failed and why.
#
# Exit codes: the scan's own exit code (0 = compliant, 1 = findings, 2 = errors), 4 = timeout,
# 5 = other failure (tool missing, delivery failed ...).
#
#   sudo sh wincompliance-host-scan.sh --tool /mnt/share/wincompliance-tool.tar.gz --result-path /mnt/share/results
#   sudo sh wincompliance-host-scan.sh --tool /mnt/share/wincompliance-tool.tar.gz --result-path /mnt/share/results --format json,html,cyclonedx
#   sudo sh wincompliance-host-scan.sh --upload-url 'https://acct.blob.core.windows.net/wincompliance?sv=...' --scan-args '--profile baseline'
set -u

TOOL=; RESULT_PATH=; UPLOAD_URL=; SERVER=; SCAN_ARGS=; FORMAT=json,html; TIMEOUT=1800; NAME=
SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)

usage() {
    cat <<'USAGE'
Usage: wincompliance-host-scan.sh [options]

  --tool PATH          Folder, .tar.gz/.tgz or .zip with the tool (default: the folder above this script).
  --result-path DIR    Folder or mounted share for <COMPUTER>.json/.html/.status.json.
  --upload-url URL     Azure Blob container URL with a SAS token (create/write permission only; needs curl).
  --server URL         CCCP Server to send the report (and SBOM) to (needs curl).
  --scan-args "ARGS"   Options for the scan, e.g. "--profile baseline --app none".
  --format LIST        Report formats, comma separated (default json,html; json is always included).
                       Add cyclonedx and/or spdx to also deliver an SBOM (<NAME>.cdx.json / <NAME>.spdx.json).
  --timeout SEC        Stop the scan after this many seconds (default 1800).
  --name NAME          File base name (default: the computer name).
USAGE
}
die() { echo "wincompliance-host-scan: $*" >&2; exit 5; }
need_value() { [ $# -ge 2 ] || die "$1 needs a value"; }
while [ $# -gt 0 ]; do
    case "$1" in
        --tool) need_value "$@"; TOOL=$2; shift 2 ;;
        --result-path) need_value "$@"; RESULT_PATH=$2; shift 2 ;;
        --upload-url) need_value "$@"; UPLOAD_URL=$2; shift 2 ;;
        --server) need_value "$@"; SERVER=$2; shift 2 ;;
        --scan-args) need_value "$@"; SCAN_ARGS=$2; shift 2 ;;
        --format) need_value "$@"; FORMAT=$2; shift 2 ;;
        --timeout) need_value "$@"; TIMEOUT=$2; shift 2 ;;
        --name) need_value "$@"; NAME=$2; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; die "unknown option: $1" ;;
    esac
done
case "$TIMEOUT" in ""|*[!0-9]*) die "--timeout must be a whole number of seconds" ;; esac

COMPUTER=$(uname -n | sed 's/\..*$//')
[ -n "$NAME" ] || NAME=$COMPUTER
START=$(date -u +%s)
STATUS=Failed; EXITCODE=; MESSAGE=; DELIVERED=

umask 077
WORK=$(mktemp -d 2>/dev/null || mktemp -d -t wincompliance 2>/dev/null) || die "cannot create a temporary folder"
trap 'rm -rf "$WORK"' EXIT

json_escape() { printf '%s' "$1" | tr '\n\r\t' '   ' | sed 's/\\/\\\\/g; s/"/\\"/g'; }

deliver() {   # source file, delivered file name
    if [ -n "$RESULT_PATH" ]; then
        mkdir -p "$RESULT_PATH" 2>/dev/null
        # Copy to a temporary name first so a collector never reads a half-written file.
        tmp="$RESULT_PATH/$2.$$.tmp"
        if cp "$1" "$tmp" && chmod 644 "$tmp" && mv -f "$tmp" "$RESULT_PATH/$2"; then DELIVERED="$DELIVERED
  -> $RESULT_PATH/$2"
        else rm -f "$tmp"; return 1; fi
    fi
    if [ -n "$UPLOAD_URL" ]; then
        command -v curl >/dev/null 2>&1 || { MESSAGE="curl is needed for --upload-url. $MESSAGE"; return 1; }
        base=${UPLOAD_URL%%\?*}; base=${base%/}
        sas=; case "$UPLOAD_URL" in *\?*) sas="?${UPLOAD_URL#*\?}" ;; esac
        file=$(printf '%s' "$2" | sed 's/%/%25/g; s/ /%20/g; s/#/%23/g; s/?/%3F/g')
        type=application/json; case "$2" in *.html) type='text/html; charset=utf-8' ;; *.csv) type='text/csv' ;; esac
        curl -fsS -X PUT -H 'x-ms-blob-type: BlockBlob' -H 'x-ms-version: 2020-10-02' -H "Content-Type: $type" \
            --data-binary "@$1" "$base/$file$sas" > /dev/null || return 1
        DELIVERED="$DELIVERED
  -> $base/$2"
    fi
    return 0
}

# ---- the tool ----
[ -n "$TOOL" ] || TOOL=$(dirname "$SCRIPT_DIR")
if [ -d "$TOOL" ]; then
    TOOLDIR=$(cd "$TOOL" && pwd)
elif [ -f "$TOOL" ]; then
    TOOLDIR=$WORK/tool; mkdir -p "$TOOLDIR"
    case "$TOOL" in
        *.tar.gz|*.tgz) gzip -dc "$TOOL" | (cd "$TOOLDIR" && tar -xf -) || MESSAGE="could not unpack $TOOL" ;;
        *.zip)
            if command -v unzip >/dev/null 2>&1; then unzip -q "$TOOL" -d "$TOOLDIR" || MESSAGE="could not unpack $TOOL"
            elif command -v ditto >/dev/null 2>&1; then ditto -x -k "$TOOL" "$TOOLDIR" || MESSAGE="could not unpack $TOOL"
            else MESSAGE="unzip is needed for a .zip tool package (or use a .tar.gz: wincompliance.ps1 package --output tool.tar.gz)"; fi ;;
        *) MESSAGE="unknown tool package type: $TOOL (use a folder, .tar.gz or .zip)" ;;
    esac
else
    MESSAGE="tool not found: $TOOL"
fi
if [ -z "$MESSAGE" ] && [ ! -f "$TOOLDIR/unix/wincompliance.sh" ]; then MESSAGE="unix/wincompliance.sh was not found in the tool ($TOOL)"; fi

# ---- the scan ----
if [ -z "$MESSAGE" ]; then
    OUT=$WORK/out
    FORMATS=json; SBOM_FORMATS=
    old_ifs=$IFS; IFS=,
    for f in $FORMAT; do
        f=$(echo "$f" | tr -d ' ' | tr 'A-Z' 'a-z')
        case "$f" in
            ""|json|console) ;;
            cyclonedx|cdx|spdx) SBOM_FORMATS="${SBOM_FORMATS:+$SBOM_FORMATS,}$f" ;;
            *) FORMATS="$FORMATS,$f" ;;
        esac
    done
    IFS=$old_ifs
    # shellcheck disable=SC2086  # SCAN_ARGS holds several options on purpose
    (cd "$TOOLDIR" && exec sh unix/wincompliance.sh scan $SCAN_ARGS --format "$FORMATS" --output "$OUT" --name result --no-color --quiet) > "$WORK/output" 2>&1 &
    pid=$!
    (
        n=0
        while [ "$n" -lt "$TIMEOUT" ]; do sleep 5; kill -0 "$pid" 2>/dev/null || exit 0; n=$((n + 5)); done
        : > "$WORK/timeout"
        command -v pkill >/dev/null 2>&1 && pkill -TERM -P "$pid" 2>/dev/null
        kill "$pid" 2>/dev/null
    ) > /dev/null 2>&1 &
    wait "$pid"
    EXITCODE=$?
    if [ -f "$WORK/timeout" ]; then
        STATUS=Timeout; EXITCODE=; MESSAGE="The scan did not finish within $TIMEOUT seconds and was stopped."
    elif [ -s "$OUT/result.json" ]; then
        STATUS=Completed
        if [ -n "$SBOM_FORMATS" ]; then
            # The SBOM is a step of its own: a failure here does not change the scan result.
            # An offline scan of a machine description (--data, for tests) gets the SBOM of the same description.
            # shellcheck disable=SC2086
            set -- $SCAN_ARGS; SBOM_DATA=
            while [ $# -gt 0 ]; do [ "$1" = --data ] && [ $# -gt 1 ] && SBOM_DATA=$2; shift; done
            (cd "$TOOLDIR" && exec sh unix/wincompliance.sh sbom ${SBOM_DATA:+--data "$SBOM_DATA"} --format "$SBOM_FORMATS" --output "$OUT" --name result --silent) >> "$WORK/output" 2>&1 ||
                MESSAGE="No SBOM was written: $(tail -c 500 "$WORK/output" | tr '\n' ' ')"
        fi
        if [ -n "$RESULT_PATH$UPLOAD_URL" ]; then
            for f in "$OUT"/result.*; do
                deliver "$f" "$NAME.${f##*/result.}" || { STATUS=Failed; MESSAGE="Delivery failed for ${f##*/}. $MESSAGE"; }
            done
        fi
        if [ -n "$SERVER" ]; then
            set --
            for f in "$OUT/result.json" "$OUT/result.cdx.json" "$OUT/result.spdx.json"; do [ -f "$f" ] && set -- "$@" "$f"; done
            if (cd "$TOOLDIR" && exec sh unix/wincompliance.sh upload "$@" --server "$SERVER") > "$WORK/upload" 2>&1; then
                DELIVERED="$DELIVERED
  -> $SERVER"
            else
                STATUS=Failed; MESSAGE="Delivery to $SERVER failed: $(tail -c 1000 "$WORK/upload" | tr '\n' ' ') $MESSAGE"
            fi
        fi
    else
        MESSAGE="The scan produced no result (exit code $EXITCODE). Output: $(tail -c 2000 "$WORK/output" | tr '\n' ' ')"
    fi
fi

# ---- status file ----
FINISHED=$(date -u +%Y-%m-%dT%H:%M:%SZ)
DURATION=$(( $(date -u +%s) - START ))
if [ -n "$RESULT_PATH$UPLOAD_URL" ]; then
    cat > "$WORK/status.json" <<JSON
{
  "Tool": { "Name": "WinCompliance", "Kind": "HostStatus" },
  "HostStatus": {
    "ComputerName": "$(json_escape "$COMPUTER")",
    "Status": "$STATUS",
    "ExitCode": ${EXITCODE:-null},
    "Message": "$(json_escape "$MESSAGE")",
    "FinishedAt": "$FINISHED",
    "DurationSeconds": $DURATION,
    "Engine": "posix-sh"
  }
}
JSON
    if ! deliver "$WORK/status.json" "$NAME.status.json"; then
        [ "$STATUS" = Completed ] && STATUS=Failed
        MESSAGE="Delivery failed: could not write $NAME.status.json. $MESSAGE"
    fi
fi

echo "WinCompliance $COMPUTER: $STATUS${MESSAGE:+ - $MESSAGE}$DELIVERED"
case "$STATUS" in
    Completed) exit "$EXITCODE" ;;
    Timeout) exit 4 ;;
    *) exit 5 ;;
esac
