#!/bin/sh
# Registers (or removes) a scheduled WinCompliance self-scan on macOS (launchd) or Linux (systemd timer or cron).
#
# For computers that are not reached by "wincompliance.ps1 remote --transport ssh" (laptops, other networks),
# the computer scans itself as root on a schedule and delivers <host>.json/.html/.status.json to a mounted
# folder/share (--result-path) and/or an Azure Blob container (--upload-url, SAS with create/write only).
# Collect the results with "wincompliance.ps1 merge".
#
# Needs nothing but the base system: the scan runs in POSIX sh and awk (unix/wincompliance.sh); curl is used for
# --upload-url. Run as root: by hand, from Jamf/Intune (macOS shell script), Ansible, Puppet, cloud-init or any
# other deployment tool. Read-only: the scan itself changes nothing on the computer.
#
# Examples:
#   sudo ./register-wincompliance-scan.sh --tool /mnt/share/wincompliance-tool.tar.gz --result-path /mnt/share/results
#   sudo ./register-wincompliance-scan.sh --tool ./wincompliance-tool.tar.gz \
#        --upload-url 'https://acct.blob.core.windows.net/wincompliance?sv=...' --scan-args '--profile baseline' --run-now
#   sudo ./register-wincompliance-scan.sh --unregister
set -eu

NAME=wincompliance
TOOL=
RESULT_PATH=
UPLOAD_URL=
SERVER=
ENROLL_TOKEN=
SCAN_ARGS=
FORMAT=json,html
SCHEDULE=weekly
DAY=1
AT=09:00
RANDOM_DELAY=240
TIMEOUT=3600
INSTALL_DIR=/opt/wincompliance
METHOD=
RUN_NOW=0
UNREGISTER=0
SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)

usage() {
    cat <<'EOF'
Usage: register-wincompliance-scan.sh [options]

  --tool PATH            Folder, .tar.gz or .zip with the tool (default: the folder above this script). Copied to the install folder.
  --result-path DIR      Folder or mounted share for the results (root must be able to write there).
  --upload-url URL       Azure Blob container URL with a SAS token (create/write permission only).
  --server URL           CCCP Server to send results to (needs curl).
  --enrollment-token T   The server's enrollment token, saved in /etc/wincompliance/enrollment-token (root only).
                         Prefer WINCOMPLIANCE_ENROLLMENT_TOKEN, which is not shown in process lists.
  --scan-args "ARGS"     Scan options, e.g. "--profile baseline" (see: sh unix/wincompliance.sh help).
  --format LIST          Report formats, comma separated (default json,html; json is always included).
                         Add cyclonedx and/or spdx to also deliver an SBOM of the computer.
  --schedule daily|weekly  (default weekly)
  --day N                Weekday for weekly scans, 1 = Monday ... 7 = Sunday (default 1).
  --at HH:MM             Start time (default 09:00).
  --random-delay MIN     Spread the start over this many minutes (default 240).
  --timeout SEC          Maximum scan time (default 3600).
  --install-dir DIR      Install folder (default /opt/wincompliance).
  --method M             launchd (macOS), systemd or cron (Linux). Default: launchd on macOS, systemd if running, else cron.
  --run-now              Also start one scan right away.
  --unregister           Remove the schedule and the install folder.
EOF
}

die() { echo "register-wincompliance-scan: $*" >&2; exit 2; }
need_value() { [ $# -ge 2 ] || die "$1 needs a value"; }

while [ $# -gt 0 ]; do
    case "$1" in
        --tool) need_value "$@"; TOOL=$2; shift 2 ;;
        --result-path) need_value "$@"; RESULT_PATH=$2; shift 2 ;;
        --upload-url) need_value "$@"; UPLOAD_URL=$2; shift 2 ;;
        --server) need_value "$@"; SERVER=$2; shift 2 ;;
        --enrollment-token) need_value "$@"; ENROLL_TOKEN=$2; shift 2 ;;
        --scan-args) need_value "$@"; SCAN_ARGS=$2; shift 2 ;;
        --format) need_value "$@"; FORMAT=$2; shift 2 ;;
        --schedule) need_value "$@"; SCHEDULE=$2; shift 2 ;;
        --day) need_value "$@"; DAY=$2; shift 2 ;;
        --at) need_value "$@"; AT=$2; shift 2 ;;
        --random-delay) need_value "$@"; RANDOM_DELAY=$2; shift 2 ;;
        --timeout) need_value "$@"; TIMEOUT=$2; shift 2 ;;
        --install-dir) need_value "$@"; INSTALL_DIR=$2; shift 2 ;;
        --pwsh) need_value "$@"; shift 2 ;;   # older versions needed PowerShell; ignored
        --method) need_value "$@"; METHOD=$2; shift 2 ;;
        --run-now) RUN_NOW=1; shift ;;
        --unregister) UNREGISTER=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; die "unknown option: $1" ;;
    esac
done

[ "$(id -u)" -eq 0 ] || die "run as root (sudo)."

OS=$(uname -s)
if [ -z "$METHOD" ]; then
    if [ "$OS" = Darwin ]; then METHOD=launchd
    elif [ -d /run/systemd/system ]; then METHOD=systemd
    else METHOD=cron
    fi
fi
case "$METHOD" in launchd|systemd|cron) ;; *) die "--method must be launchd, systemd or cron" ;; esac

PLIST=/Library/LaunchDaemons/se.wincompliance.scan.plist
UNIT_DIR=/etc/systemd/system
CRON_FILE=/etc/cron.d/wincompliance

remove_schedule() {
    if [ -f "$PLIST" ]; then launchctl bootout system "$PLIST" 2>/dev/null || true; rm -f "$PLIST"; fi
    if [ -f "$UNIT_DIR/$NAME-scan.timer" ]; then
        systemctl disable --now "$NAME-scan.timer" 2>/dev/null || true
        rm -f "$UNIT_DIR/$NAME-scan.timer" "$UNIT_DIR/$NAME-scan.service"
        systemctl daemon-reload 2>/dev/null || true
    fi
    rm -f "$CRON_FILE"
}

if [ "$UNREGISTER" -eq 1 ]; then
    remove_schedule
    case "$INSTALL_DIR" in /|"") die "refusing to remove install dir '$INSTALL_DIR'" ;; esac
    if [ -f "$INSTALL_DIR/run-scan.sh" ]; then rm -rf "$INSTALL_DIR"; fi
    echo "Removed the WinCompliance scan schedule and $INSTALL_DIR."
    exit 0
fi

[ -n "$RESULT_PATH" ] || [ -n "$UPLOAD_URL" ] || [ -n "$SERVER" ] || die "give --result-path, --upload-url and/or --server."
case "$SCHEDULE" in daily|weekly) ;; *) die "--schedule must be daily or weekly" ;; esac
case "$DAY" in [1-7]) ;; *) die "--day must be 1-7" ;; esac
echo "$AT" | grep -Eq '^([01][0-9]|2[0-3]):[0-5][0-9]$' || die "--at must be HH:MM"
case "$RANDOM_DELAY$TIMEOUT" in *[!0-9]*) die "--random-delay and --timeout must be whole numbers" ;; esac
case "$INSTALL_DIR" in /*) ;; *) die "--install-dir must be an absolute path" ;; esac
HOUR=$(echo "$AT" | cut -d: -f1 | sed 's/^0\(.\)/\1/')
MINUTE=$(echo "$AT" | cut -d: -f2 | sed 's/^0\(.\)/\1/')

[ -n "$TOOL" ] || TOOL=$(dirname "$SCRIPT_DIR")
[ -e "$TOOL" ] || die "tool not found: $TOOL"

umask 022
mkdir -p "$INSTALL_DIR"
chmod 755 "$INSTALL_DIR"
rm -rf "$INSTALL_DIR/tool.new"
mkdir -p "$INSTALL_DIR/tool.new"
if [ -d "$TOOL" ]; then
    [ -f "$TOOL/unix/wincompliance.sh" ] || die "$TOOL does not contain unix/wincompliance.sh"
    for item in unix checks apps profiles data content deploy src; do
        if [ -e "$TOOL/$item" ]; then cp -R "$TOOL/$item" "$INSTALL_DIR/tool.new/"; fi
    done
else
    case "$TOOL" in
        *.tar.gz|*.tgz) gzip -dc "$TOOL" | (cd "$INSTALL_DIR/tool.new" && tar -xf -) || die "could not unpack $TOOL" ;;
        *.zip)
            if command -v unzip >/dev/null 2>&1; then unzip -q -o "$TOOL" -d "$INSTALL_DIR/tool.new" || die "could not unpack $TOOL"
            elif command -v ditto >/dev/null 2>&1; then ditto -x -k "$TOOL" "$INSTALL_DIR/tool.new" || die "could not unpack $TOOL"
            else die "unzip is needed for a .zip; use a .tar.gz instead (wincompliance.ps1 package --output wincompliance-tool.tar.gz)"; fi ;;
        *) die "unknown tool package type: $TOOL (use a folder, .tar.gz or .zip)" ;;
    esac
    [ -f "$INSTALL_DIR/tool.new/unix/wincompliance.sh" ] || die "$TOOL does not contain unix/wincompliance.sh"
fi
if [ ! -f "$INSTALL_DIR/tool.new/deploy/wincompliance-host-scan.sh" ]; then
    mkdir -p "$INSTALL_DIR/tool.new/deploy"
    cp "$SCRIPT_DIR/wincompliance-host-scan.sh" "$INSTALL_DIR/tool.new/deploy/"
fi
rm -rf "$INSTALL_DIR/tool"
mv "$INSTALL_DIR/tool.new" "$INSTALL_DIR/tool"
chown -R 0:0 "$INSTALL_DIR/tool" 2>/dev/null || true
chmod -R go-w "$INSTALL_DIR/tool"

# Settings (the upload URL holds a SAS token, so only root may read this file).
CONF="$INSTALL_DIR/wincompliance.conf"
q() { printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"; }
(
    umask 077
    {
        echo "# Written by register-wincompliance-scan.sh"
        echo "RESULT_PATH=$(q "$RESULT_PATH")"
        echo "UPLOAD_URL=$(q "$UPLOAD_URL")"
        echo "SERVER=$(q "$SERVER")"
        echo "SCAN_ARGS=$(q "$SCAN_ARGS")"
        echo "FORMAT=$(q "$FORMAT")"
        echo "TIMEOUT=$(q "$TIMEOUT")"
        echo "RANDOM_DELAY=$(q "$RANDOM_DELAY")"
    } > "$CONF"
)
chmod 600 "$CONF"

[ -n "$ENROLL_TOKEN" ] || ENROLL_TOKEN=${WINCOMPLIANCE_ENROLLMENT_TOKEN:-}
if [ -n "$ENROLL_TOKEN" ]; then
    # The scan runs as root, whose upload keys live in /etc/wincompliance; the token is kept next to them.
    (umask 077; mkdir -p /etc/wincompliance && printf '%s\n' "$ENROLL_TOKEN" > /etc/wincompliance/enrollment-token)
    chmod 600 /etc/wincompliance/enrollment-token
fi

RUNNER="$INSTALL_DIR/run-scan.sh"
cat > "$RUNNER" <<'EOF'
#!/bin/sh
# Runs one WinCompliance self-scan (started by launchd, systemd or cron). Usage: run-scan.sh [--now]
DIR=$(cd "$(dirname "$0")" && pwd)
. "$DIR/wincompliance.conf"
if [ "${1:-}" != "--now" ] && [ "${RANDOM_DELAY:-0}" -gt 0 ] && [ -z "${INVOCATION_ID:-}" ]; then
    # launchd and cron have no random delay of their own (systemd uses RandomizedDelaySec).
    sleep $(( $(od -An -N2 -tu2 /dev/urandom | tr -d ' ') % (RANDOM_DELAY * 60) ))
fi
set -- --tool "$DIR/tool" --timeout "$TIMEOUT" --format "$FORMAT"
[ -n "$RESULT_PATH" ] && set -- "$@" --result-path "$RESULT_PATH"
[ -n "$UPLOAD_URL" ] && set -- "$@" --upload-url "$UPLOAD_URL"
[ -n "${SERVER:-}" ] && set -- "$@" --server "$SERVER"
[ -n "$SCAN_ARGS" ] && set -- "$@" --scan-args "$SCAN_ARGS"
/bin/sh "$DIR/tool/deploy/wincompliance-host-scan.sh" "$@" > "$DIR/last-run.log" 2>&1
code=$?
echo "exit code $code at $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$DIR/last-run.log"
exit $code
EOF
chmod 700 "$RUNNER"

remove_schedule
case "$METHOD" in
    launchd)
        if [ "$SCHEDULE" = daily ]; then
            CAL="<dict><key>Hour</key><integer>$HOUR</integer><key>Minute</key><integer>$MINUTE</integer></dict>"
        else
            # launchd: 0 and 7 are Sunday.
            CAL="<dict><key>Weekday</key><integer>$DAY</integer><key>Hour</key><integer>$HOUR</integer><key>Minute</key><integer>$MINUTE</integer></dict>"
        fi
        cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>se.wincompliance.scan</string>
  <key>ProgramArguments</key><array><string>/bin/sh</string><string>$RUNNER</string></array>
  <key>StartCalendarInterval</key>$CAL
  <key>LowPriorityIO</key><true/>
  <key>Nice</key><integer>10</integer>
  <key>StandardOutPath</key><string>/dev/null</string>
  <key>StandardErrorPath</key><string>/dev/null</string>
</dict>
</plist>
EOF
        chown root:wheel "$PLIST"; chmod 644 "$PLIST"
        launchctl bootstrap system "$PLIST"
        WHEN="launchd ($PLIST)"
        ;;
    systemd)
        DAYS="Mon Tue Wed Thu Fri Sat Sun"
        if [ "$SCHEDULE" = daily ]; then ONCAL="*-*-* $AT:00"; else ONCAL="$(echo $DAYS | cut -d' ' -f"$DAY") *-*-* $AT:00"; fi
        cat > "$UNIT_DIR/$NAME-scan.service" <<EOF
[Unit]
Description=WinCompliance read-only security compliance scan
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart=/bin/sh $RUNNER
Nice=10
IOSchedulingClass=idle
TimeoutStartSec=$((TIMEOUT + 900))
EOF
        cat > "$UNIT_DIR/$NAME-scan.timer" <<EOF
[Unit]
Description=Scheduled WinCompliance scan

[Timer]
OnCalendar=$ONCAL
RandomizedDelaySec=${RANDOM_DELAY}min
Persistent=true

[Install]
WantedBy=timers.target
EOF
        systemctl daemon-reload
        systemctl enable --now "$NAME-scan.timer"
        WHEN="systemd timer $NAME-scan.timer ($ONCAL)"
        ;;
    cron)
        if [ "$SCHEDULE" = daily ]; then DOW='*'; else DOW=$((DAY % 7)); fi
        if [ -d /etc/cron.d ]; then
            printf '# WinCompliance scan (register-wincompliance-scan.sh)\nSHELL=/bin/sh\n%s %s * * %s root /bin/sh %s\n' "$MINUTE" "$HOUR" "$DOW" "$RUNNER" > "$CRON_FILE"
            chmod 644 "$CRON_FILE"
            WHEN="cron ($CRON_FILE)"
        else
            die "/etc/cron.d is missing: use --method systemd or add '$MINUTE $HOUR * * $DOW /bin/sh $RUNNER' to root's crontab."
        fi
        ;;
esac

echo "Registered the WinCompliance scan: $SCHEDULE at $AT (random delay $RANDOM_DELAY min) via $WHEN. Tool: $INSTALL_DIR/tool"
if [ "$RUN_NOW" -eq 1 ]; then
    if /bin/sh "$RUNNER" --now; then echo "Scan finished: compliant. Log: $INSTALL_DIR/last-run.log"
    else echo "Scan finished (exit code $?). Log: $INSTALL_DIR/last-run.log"
    fi
fi
