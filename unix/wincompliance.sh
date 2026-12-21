#!/bin/sh
# WinCompliance for macOS and Linux.
#
# Read-only security compliance audit mapped to ISO/IEC 27002:2022, written in POSIX sh and awk so it runs on
# every Mac and Linux computer as it is: no PowerShell, Python or other runtime to install. It reads the same
# check definitions (checks/linux, checks/macos, apps/*) and writes the same JSON/HTML results as the
# PowerShell engine on Windows, so "wincompliance.ps1 merge" builds one fleet report from all of them.
#
#   sudo sh unix/wincompliance.sh scan --profile baseline --format console,json,html --output /tmp/wc
#   sh unix/wincompliance.sh list
#   sudo sh unix/wincompliance.sh sbom --format cyclonedx,spdx --output /tmp/wc
#   sh unix/wincompliance.sh help
#
# Exit codes: 0 no failed checks at/above --fail-on, 1 failed checks found, 2 usage/tool error or checks that
# could not be evaluated.

set -u

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(dirname "$HERE")
LIB=$HERE/lib

usage() {
    cat <<'EOF'
WinCompliance for macOS and Linux (POSIX sh + awk) - security compliance audit, ISO/IEC 27002:2022

USAGE
  sh wincompliance.sh <command> [options]

COMMANDS
  scan        Scan this computer (default)
  list        List the checks for this operating system (honours --profile, --app, --check, --os ...)
  apps        List the application modules for this operating system
  profiles    List the scan profiles
  sbom        Write a software bill of materials (SBOM) of this computer: the operating system and every
              installed package/application, as CycloneDX 1.6 JSON (default) and/or SPDX 2.3 JSON
  upload      Send scan reports and SBOMs (files or folders) to CCCP Server (see SERVER OPTIONS)
  version     Show the version
  help        Show this help

OPTIONS
  -p, --profile <name|file>   baseline, high, iso27002 (default) or a profile JSON file
  -a, --app <names>           Only these application modules (comma separated, wildcards); "none" = no apps
      --skip-os               Only application checks
  -c, --check <ids>           Only these check ids (comma separated, wildcards)
      --control <ids>         Only checks mapped to these ISO 27002 controls (e.g. 8.5,8.7)
      --category <names>      Only these categories
      --tag <names>           Only checks with these tags
  -s, --severity <level>      Minimum severity: Info, Low, Medium, High, Critical
  -f, --format <list>         console,json,html,csv or "all" (default: console,html)
                              sbom: cyclonedx, spdx or "all" (default: cyclonedx)
  -o, --output <dir>          Folder for report files (default: ./reports)
      --name <basename>       Report file base name (default: wincompliance-<computer>-<time>,
                              sbom: sbom-<computer>-<time>; files <basename>.cdx.json / .spdx.json)
      --fail-on <level>       Lowest failed severity that gives exit code 1 (default: Low)
      --show-passed           Also print passed checks on the console
      --no-manual             Leave out the manual (organisational) ISO 27002 controls
      --checks-path <dirs>    Extra content folders with checks/, apps/, profiles/ (comma separated)
      --data <file.json>      Offline scan of a machine description instead of this computer
      --os <linux|macos>      list/apps: show the checks of another operating system
      --now <date>            Reference date for age checks (YYYY-MM-DD[THH:MM:SS], UTC; for tests)
      --no-color              Plain console output
  -q, --quiet                 Only print the summary

SERVER OPTIONS (scan, sbom, upload; CCCP Server, https://github.com/clbi/CCCP-Server; needs curl)
      --server <url>          Send the report to this server after the scan/sbom, or the files given to
                              upload. upload also reads WINCOMPLIANCE_SERVER
      --enrollment-token <t>  The server's enrollment token, only needed the first time a computer sends (it
                              then gets its own upload key). Prefer WINCOMPLIANCE_ENROLLMENT_TOKEN
      --key-file <file>       Where upload keys are kept (default /etc/wincompliance/server-keys as root,
                              else ~/.config/wincompliance/server-keys; or WINCOMPLIANCE_KEY_FILE)
      --ca-file <file>        Trust the server's certificate through this CA (PEM), e.g. a company CA that is
                              not in the system's trust store; or WINCOMPLIANCE_CA_FILE
      --sbom                  scan: also send a CycloneDX SBOM of the computer
                              A failed upload gives exit code 3 (the report stays on disk).

Run as root (sudo) for full coverage; without root, checks that need it are reported as Skipped.
EOF
}

die() { echo "wincompliance: $*" >&2; exit 2; }

CMD=scan
case "${1:-}" in
    scan|list|apps|profiles|sbom|upload|version|help) CMD=$1; shift ;;
    -h|--help) CMD=help; shift ;;
esac

PROFILE=; APPS=; CHECKS=; CONTROLS=; CATEGORIES=; TAGS=; MINSEV=; FORMATS=console,html; OUTDIR=./reports
SERVER=; ENROLL_TOKEN=; KEY_FILE=; CA_FILE=; SBOM_TOO=0; UPLOAD_ARGS=
FORMAT_SET=0; NAME=; FAILON=Low; SHOWPASSED=0; NOMANUAL=0; CHECKS_PATH=; DATA=; OS_OPT=; NOW=; NOCOLOR=0; QUIET=0; SKIPOS=0; SILENT=0

need() { [ $# -ge 2 ] || die "$1 needs a value"; }
while [ $# -gt 0 ]; do
    case "$1" in
        -p|--profile) need "$@"; PROFILE=$2; shift 2 ;;
        -a|--app) need "$@"; APPS=$2; shift 2 ;;
        --skip-os) SKIPOS=1; shift ;;
        -c|--check) need "$@"; CHECKS=$2; shift 2 ;;
        --control) need "$@"; CONTROLS=$2; shift 2 ;;
        --category) need "$@"; CATEGORIES=$2; shift 2 ;;
        --tag) need "$@"; TAGS=$2; shift 2 ;;
        -s|--severity) need "$@"; MINSEV=$2; shift 2 ;;
        -f|--format) need "$@"; FORMATS=$2; FORMAT_SET=1; shift 2 ;;
        -o|--output) need "$@"; OUTDIR=$2; shift 2 ;;
        --name) need "$@"; NAME=$2; shift 2 ;;
        --fail-on) need "$@"; FAILON=$2; shift 2 ;;
        --show-passed) SHOWPASSED=1; shift ;;
        --no-manual) NOMANUAL=1; shift ;;
        --checks-path) need "$@"; CHECKS_PATH=$2; shift 2 ;;
        --data) need "$@"; DATA=$2; shift 2 ;;
        --os) need "$@"; OS_OPT=$2; shift 2 ;;
        --now) need "$@"; NOW=$2; shift 2 ;;
        --no-color) NOCOLOR=1; shift ;;
        -q|--quiet) QUIET=1; shift ;;
        --silent) SILENT=1; QUIET=1; shift ;;
        --server) need "$@"; SERVER=$2; shift 2 ;;
        --enrollment-token) need "$@"; ENROLL_TOKEN=$2; shift 2 ;;
        --key-file) need "$@"; KEY_FILE=$2; shift 2 ;;
        --ca-file) need "$@"; CA_FILE=$2; shift 2 ;;
        --sbom) SBOM_TOO=1; shift ;;
        -h|--help) CMD=help; shift ;;
        -*) usage >&2; die "unknown option: $1" ;;
        *) [ "$CMD" = upload ] || { usage >&2; die "unknown option: $1"; }
           UPLOAD_ARGS="$UPLOAD_ARGS$1
"; shift ;;
    esac
done

case "$CMD" in
    help) usage; exit 0 ;;
    version) echo "WinCompliance 1.0.0 (POSIX sh/awk engine for macOS and Linux)"; exit 0 ;;
esac

if [ "$CMD" = sbom ]; then
    [ "$FORMAT_SET" -eq 1 ] || FORMATS=cyclonedx
    case "$FORMATS" in all) FORMATS=cyclonedx,spdx ;; esac
fi
case "$FORMATS" in all) FORMATS=console,json,html,csv ;; esac
if [ "$CMD" = upload ] && [ -z "$SERVER" ]; then SERVER=${WINCOMPLIANCE_SERVER:-}; fi
if [ -n "$SERVER" ]; then
    case "$CMD" in
        scan) case ",$FORMATS," in *,json,*) ;; *) FORMATS="$FORMATS,json" ;; esac
              [ -n "$NAME" ] || NAME="wincompliance-$(uname -n | sed 's/\..*//')-$(date +%Y%m%d-%H%M%S)" ;;
        sbom) [ -n "$NAME" ] || NAME="sbom-$(uname -n | sed 's/\..*//')-$(date +%Y%m%d-%H%M%S)" ;;
        upload) ;;
        *) die "--server only works with scan, sbom and upload" ;;
    esac
elif [ "$CMD" = upload ]; then
    die "give the server with --server <url> (or WINCOMPLIANCE_SERVER)"
fi
case "$MINSEV" in ""|[Ii]nfo|[Ll]ow|[Mm]edium|[Hh]igh|[Cc]ritical) ;; *) die "--severity must be Info, Low, Medium, High or Critical" ;; esac
case "$FAILON" in [Ii]nfo|[Ll]ow|[Mm]edium|[Hh]igh|[Cc]ritical) ;; *) die "--fail-on must be Info, Low, Medium, High or Critical" ;; esac

# ---------------------------------------------------------------------------------------------
# An awk that understands what the engine needs (functions, regular expressions, getline from commands).

awk_ok() {
    $1 'function f(x) { return x "b" } BEGIN { s = f("a"); if (s == "ab" && "x\ty" ~ "^x[ \t]y$" && "ab" ~ /^(a|c)b$/ && toupper("a") == "A") exit 0; exit 1 }' </dev/null >/dev/null 2>&1
}
AWK=${WC_AWK:-}
if [ -n "$AWK" ]; then
    awk_ok "$AWK" || die "WC_AWK=$AWK does not work"
else
    for c in awk gawk nawk mawk original-awk; do
        if command -v "$c" >/dev/null 2>&1 && awk_ok "$c"; then AWK=$c; break; fi
    done
    if [ -z "$AWK" ] && command -v busybox >/dev/null 2>&1 && awk_ok "busybox awk"; then AWK="busybox awk"; fi
    [ -n "$AWK" ] || die "no usable awk was found (awk is part of every macOS and Linux base system)"
fi

TMP=$(mktemp -d 2>/dev/null || mktemp -d -t wincompliance 2>/dev/null) || TMP=
if [ -z "$TMP" ]; then TMP=/tmp/wincompliance.$$; (umask 077; mkdir "$TMP") || die "cannot create a temporary folder"; fi
chmod 700 "$TMP"
trap 'rm -rf "$TMP"' EXIT
trap 'exit 130' INT TERM

if [ "$CMD" = upload ]; then
    . "$LIB/upload.sh"
    [ -n "$UPLOAD_ARGS" ] || die "give the report and SBOM files or folders to send, e.g. upload ./reports"
    old_ifs=$IFS; IFS='
'
    # shellcheck disable=SC2086
    set -- $UPLOAD_ARGS
    IFS=$old_ifs
    wc_upload "$@"
    rc=$?
    # 2: nothing could be sent (bad URL, no files); 3: the server did not store everything.
    [ "$rc" -eq 0 ] || exit "$rc"
    exit 0
fi

# ---------------------------------------------------------------------------------------------
# Operating system family: this computer, the machine description (--data) or --os (list/apps).

if [ -n "$DATA" ]; then
    [ -f "$DATA" ] || die "--data file not found: $DATA"
    # "D:/x" (sh on Windows, from wincompliance.ps1) is absolute too.
    case "$DATA" in /*|[A-Za-z]:[/\\]*) ;; *) DATA=$(pwd)/$DATA ;; esac
    FAMILY=$($AWK -f "$LIB/json.awk" -f "$LIB/core.awk" -f "$LIB/osfamily.awk" "$DATA")
elif [ -n "$OS_OPT" ]; then
    case "$OS_OPT" in [Ll]inux) FAMILY=Linux ;; [Mm]ac*|[Oo][Ss][Xx]) FAMILY=macOS ;; *) die "--os must be linux or macos" ;; esac
    case "$CMD" in scan|sbom) die "--os only works with list and apps (use --data for an offline scan)" ;; esac
else
    case "$(uname -s)" in
        Darwin) FAMILY=macOS ;;
        Linux) FAMILY=Linux ;;
        *) die "unsupported operating system $(uname -s) (macOS and Linux are supported; use wincompliance.ps1 on Windows)" ;;
    esac
fi
case "$FAMILY" in Linux|macOS) ;; *) die "the machine description is not a macOS or Linux computer (os.Family = $FAMILY)" ;; esac

# ---------------------------------------------------------------------------------------------
# Content: the tool folder plus WINCOMPLIANCE_PATH and --checks-path folders (later folders add checks and
# override profiles and data files with the same name).

MANIFEST=$TMP/manifest
: > "$MANIFEST"
ROOTS=$ROOT
old_ifs=$IFS
IFS=':;,'
for r in ${WINCOMPLIANCE_PATH:-} $CHECKS_PATH; do
    [ -n "$r" ] || continue
    [ -d "$r" ] || die "content folder not found: $r"
    r=$(cd "$r" && pwd)
    ROOTS="$ROOTS
$r"
done
IFS=$old_ifs

add_check_file() {   # root file kind app
    rel=${2#"$1"/}
    case "$rel" in
        checks/linux/*) os=Linux ;;
        checks/macos/*) os=macOS ;;
        checks/tenant/*) os=Tenant ;;
        *) os=Windows ;;
    esac
    if [ "$os" != "$FAMILY" ]; then
        # Files for other systems are only read when they name this family in an "os" field.
        grep -q "\"$FAMILY\"" "$2" 2>/dev/null || return 0
    fi
    printf '%s\t%s\t%s\t%s\t%s\n' "$3" "$2" "$rel" "$os" "$4" >> "$MANIFEST"
}

SCRIPTS=$TMP/scripts
: > "$SCRIPTS"
nl='
'
IFS=$nl
for r in $ROOTS; do
    IFS=$old_ifs
    if [ -d "$r/checks" ]; then
        find "$r/checks" -type f -name '*.json' 2>/dev/null | LC_ALL=C sort > "$TMP/files"
        while IFS= read -r f; do add_check_file "$r" "$f" check ""; done < "$TMP/files"
        find "$r/checks" -type f -name '*.awk' 2>/dev/null | LC_ALL=C sort >> "$SCRIPTS"
    fi
    for d in "$r"/apps/*; do
        [ -f "$d/app.json" ] || continue
        app=$(basename "$d")
        printf 'app\t%s\t%s\t%s\n' "$d/app.json" "${d#"$r"/}/app.json" "$app" >> "$MANIFEST"
        if [ -d "$d/checks" ]; then
            find "$d/checks" -type f -name '*.json' 2>/dev/null | LC_ALL=C sort > "$TMP/files"
            while IFS= read -r f; do add_check_file "$r" "$f" appcheck "$app"; done < "$TMP/files"
            find "$d/checks" -type f -name '*.awk' 2>/dev/null | LC_ALL=C sort >> "$SCRIPTS"
        fi
    done
    for f in "$r"/profiles/*.json; do [ -f "$f" ] && printf 'profile\t%s\t%s\n' "$f" "${f#"$r"/}" >> "$MANIFEST"; done
    for f in "$r"/data/*.json; do [ -f "$f" ] && printf 'data\t%s\t%s\n' "$f" "$(basename "$f")" >> "$MANIFEST"; done
    IFS=$nl
done
IFS=$old_ifs
[ -f "$ROOT/src/Reporters/templates/report.html" ] && printf 'template\t%s\treport.html\n' "$ROOT/src/Reporters/templates/report.html" >> "$MANIFEST"

# Script checks are awk functions named script_<name>; awk cannot call a function by name, so a small
# dispatcher is generated from the function definitions.
{
    echo 'function run_script(name) {'
    while IFS= read -r f; do
        sed -n 's/^function script_\([A-Za-z0-9_]*\)(.*/\1/p' "$f"
    done < "$SCRIPTS" | while IFS= read -r fn; do
        echo "    if (name == \"$fn\") return script_$fn()"
    done
    echo '    ERR = "Unknown script function '"'"'" name "'"'"'"'
    echo '    return res("Error", "z", "z", ERR)'
    echo '}'
} > "$TMP/dispatch.awk"

set -- -f "$LIB/json.awk" -f "$LIB/core.awk" -f "$LIB/provider.awk" -f "$LIB/types.awk" -f "$LIB/api.awk" -f "$LIB/report.awk" -f "$LIB/sbom.awk"
while IFS= read -r f; do set -- "$@" -f "$f"; done < "$SCRIPTS"
set -- "$@" -f "$TMP/dispatch.awk" -f "$LIB/engine.awk"

# ---------------------------------------------------------------------------------------------
# Run.

COLOR=0
if [ "$NOCOLOR" -eq 0 ] && [ -t 1 ] && [ "${TERM:-dumb}" != dumb ] && [ -z "${NO_COLOR:-}" ]; then COLOR=1; fi
PROGRESS=0
if [ "$CMD" = scan ] && [ "$QUIET" -eq 0 ] && [ -t 2 ]; then PROGRESS=1; fi
if [ "$CMD" = scan ]; then
    case ",$FORMATS," in *,json,*|*,html,*|*,csv,*) mkdir -p "$OUTDIR" || die "cannot create $OUTDIR" ;; esac
fi
[ "$CMD" = sbom ] && { mkdir -p "$OUTDIR" || die "cannot create $OUTDIR"; }
SCANID=$(od -An -N16 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n')
case "$SCANID" in
    ????????????????????????????????) SCANID=$(echo "$SCANID" | sed 's/^\(........\)\(....\)\(....\)\(....\)\(............\)$/\1-\2-\3-\4-\5/') ;;
    *) SCANID=$($AWK 'BEGIN { srand(); for (i = 0; i < 32; i++) s = s sprintf("%x", int(rand() * 16)); print substr(s,1,8) "-" substr(s,9,4) "-" substr(s,13,4) "-" substr(s,17,4) "-" substr(s,21) }') ;;
esac

WC_CMD=$CMD WC_MANIFEST=$MANIFEST WC_LIB=$LIB WC_TMP=$TMP WC_SH=${WC_SH:-/bin/sh} WC_ROOT=$ROOT WC_DATA=$DATA WC_FAMILY=$FAMILY \
WC_PROFILE=$PROFILE WC_APPS=$APPS WC_CHECKS=$CHECKS WC_CONTROLS=$CONTROLS WC_CATEGORIES=$CATEGORIES WC_MINSEV=$MINSEV WC_TAGS=$TAGS \
WC_SKIPOS=$SKIPOS WC_NOMANUAL=$NOMANUAL WC_STARTED=$(date -u +%Y-%m-%dT%H:%M:%SZ) WC_START_EPOCH=$(date -u +%s) WC_SCANID=$SCANID \
WC_FORMATS=$FORMATS WC_OUTDIR=$OUTDIR WC_NAME=$NAME WC_FAILON=$FAILON WC_QUIET=$QUIET WC_COLOR=$COLOR WC_SHOWPASSED=$SHOWPASSED \
WC_PROGRESS=$PROGRESS WC_SILENT=$SILENT WC_NOW=$NOW WC_HOSTNAME=${WC_HOSTNAME:-} \
    $AWK "$@" </dev/null
rc=$?
[ -n "$SERVER" ] || exit $rc

# Send the report (and SBOM) to CCCP Server.
. "$LIB/upload.sh"
case "$CMD" in
    scan)
        [ -f "$OUTDIR/$NAME.json" ] || { echo "wincompliance: the scan wrote no JSON report to send" >&2; exit 2; }
        set -- "$OUTDIR/$NAME.json"
        if [ "$SBOM_TOO" -eq 1 ]; then
            if [ -n "$DATA" ]; then sh "$HERE/wincompliance.sh" sbom -f cyclonedx -o "$OUTDIR" --name "$NAME-sbom" --data "$DATA" -q >/dev/null
            else sh "$HERE/wincompliance.sh" sbom -f cyclonedx -o "$OUTDIR" --name "$NAME-sbom" -q >/dev/null; fi
            [ -f "$OUTDIR/$NAME-sbom.cdx.json" ] && set -- "$@" "$OUTDIR/$NAME-sbom.cdx.json"
        fi ;;
    sbom)
        set --
        for e in cdx.json spdx.json; do [ -f "$OUTDIR/$NAME.$e" ] && set -- "$@" "$OUTDIR/$NAME.$e"; done ;;
esac
wc_upload "$@"
up=$?
[ "$up" -eq 0 ] || exit "$up"
exit $rc
