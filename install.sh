#!/bin/sh
# Installs (or updates) WinCompliance on macOS and Linux with one line:
#
#   curl -fsSL https://raw.githubusercontent.com/clbi/ComplianceCheckerCrossPlatform-CCCP/main/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/clbi/ComplianceCheckerCrossPlatform-CCCP/main/install.sh | sudo sh   # for all users
#
# Downloads the latest release of WinCompliance from GitHub (or the main branch while there is no release),
# unpacks it and adds a "wincompliance" command that runs unix/wincompliance.sh. Only sh, awk, tar, gzip and
# curl or wget are used; nothing else is installed and nothing is scanned until you run "wincompliance scan".
#
#   as root:   /opt/wincompliance             + /usr/local/bin/wincompliance
#   otherwise: ~/.local/share/wincompliance   + ~/.local/bin/wincompliance
#
# Running it again updates the installation (a "reports" folder inside it is kept).
#
# Options (after "sh -s --" when piped, e.g. "curl ... | sh -s -- --dir /srv/wc"), or environment variables:
#   --dir <path>      WINCOMPLIANCE_DIR      install folder
#   --bin-dir <path>  WINCOMPLIANCE_BIN_DIR  where the wincompliance command goes
#   --ref <ref>       WINCOMPLIANCE_REF      branch, tag or commit (default: latest release, else main)
#   --source <x>      WINCOMPLIANCE_SOURCE   .tar.gz file or URL to install from instead of GitHub
#   --no-link         WINCOMPLIANCE_NO_LINK=1  do not create the wincompliance command
#   --uninstall       remove the folder and the command again

set -eu

REPO=clbi/ComplianceCheckerCrossPlatform-CCCP
DIR=${WINCOMPLIANCE_DIR:-}
BIN_DIR=${WINCOMPLIANCE_BIN_DIR:-}
REF=${WINCOMPLIANCE_REF:-}
SOURCE=${WINCOMPLIANCE_SOURCE:-}
NO_LINK=${WINCOMPLIANCE_NO_LINK:-}
UNINSTALL=

say() { printf 'WinCompliance: %s\n' "$*"; }
die() { printf 'WinCompliance: ERROR: %s\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
    case $1 in
        --dir) [ $# -ge 2 ] || die "--dir needs a value"; DIR=$2; shift 2 ;;
        --dir=*) DIR=${1#*=}; shift ;;
        --bin-dir) [ $# -ge 2 ] || die "--bin-dir needs a value"; BIN_DIR=$2; shift 2 ;;
        --bin-dir=*) BIN_DIR=${1#*=}; shift ;;
        --ref) [ $# -ge 2 ] || die "--ref needs a value"; REF=$2; shift 2 ;;
        --ref=*) REF=${1#*=}; shift ;;
        --source) [ $# -ge 2 ] || die "--source needs a value"; SOURCE=$2; shift 2 ;;
        --source=*) SOURCE=${1#*=}; shift ;;
        --no-link) NO_LINK=1; shift ;;
        --uninstall) UNINSTALL=1; shift ;;
        -h|--help) sed -n '2,24p' "$0" 2>/dev/null || true; exit 0 ;;
        *) die "unknown option: $1" ;;
    esac
done

if [ "$(id -u)" = 0 ]; then
    : "${DIR:=/opt/wincompliance}"
    : "${BIN_DIR:=/usr/local/bin}"
else
    [ -n "${HOME:-}" ] || die "HOME is not set; give --dir and --bin-dir"
    : "${DIR:=$HOME/.local/share/wincompliance}"
    : "${BIN_DIR:=$HOME/.local/bin}"
fi
case $NO_LINK in 1|true|yes) NO_LINK=1 ;; *) NO_LINK= ;; esac

# Only folders that hold a WinCompliance copy (or nothing) are ever replaced or removed.
safe_dir() {
    case $1 in /|"$HOME"|"$HOME"/|/usr|/usr/local|/opt|/bin|/etc|/var) return 1 ;; esac
    [ ! -e "$1" ] && return 0
    [ -f "$1/unix/wincompliance.sh" ] && return 0
    [ -d "$1" ] && [ -z "$(ls -A "$1" 2>/dev/null)" ] && return 0
    return 1
}

LINK=$BIN_DIR/wincompliance
is_our_link() { [ -f "$LINK" ] && grep -q 'Installed by the WinCompliance installer' "$LINK" 2>/dev/null; }

if [ -n "$UNINSTALL" ]; then
    safe_dir "$DIR" || die "$DIR does not look like a WinCompliance installation; nothing removed"
    if is_our_link; then rm -f "$LINK"; say "removed $LINK"; fi
    if [ -e "$DIR" ]; then rm -rf "$DIR"; say "removed $DIR"; else say "$DIR is not there"; fi
    exit 0
fi

safe_dir "$DIR" || die "$DIR already exists and is not a WinCompliance installation; choose another folder with --dir"
for tool in tar gzip awk; do command -v "$tool" >/dev/null 2>&1 || die "$tool is needed"; done

fetch() { # fetch <url> <file>
    if command -v curl >/dev/null 2>&1; then curl -fsSL -A wincompliance-installer -o "$2" "$1"
    elif command -v wget >/dev/null 2>&1; then wget -q -U wincompliance-installer -O "$2" "$1"
    else die "curl or wget is needed"; fi
}

WORK=$(mktemp -d 2>/dev/null || mktemp -d -t wincompliance)
trap 'rm -rf "$WORK"' EXIT INT TERM
ARCHIVE=$WORK/wincompliance.tar.gz

if [ -n "$SOURCE" ] && [ -f "$SOURCE" ]; then
    say "installing from $SOURCE"
    cp "$SOURCE" "$ARCHIVE"
    LABEL=$(basename "$SOURCE")
else
    if [ -z "$SOURCE" ]; then
        if [ -z "$REF" ]; then
            if fetch "https://api.github.com/repos/$REPO/releases/latest" "$WORK/release.json" 2>/dev/null; then
                REF=$(sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$WORK/release.json" | head -n 1)
            fi
            [ -n "$REF" ] || REF=main
        fi
        SOURCE=https://github.com/$REPO/archive/$REF.tar.gz
    fi
    LABEL=${REF:-$SOURCE}
    say "downloading $SOURCE"
    fetch "$SOURCE" "$ARCHIVE" || die "download failed: $SOURCE"
fi

mkdir "$WORK/x"
gzip -dc "$ARCHIVE" | (cd "$WORK/x" && tar -xf -) || die "could not unpack $SOURCE"
# GitHub archives have one top folder (ComplianceCheckerCrossPlatform-CCCP-main); a "package" .tar.gz has the files at the top.
if [ -f "$WORK/x/unix/wincompliance.sh" ]; then
    TOP=$WORK/x
else
    TOP=
    for d in "$WORK"/x/*/; do
        if [ -f "${d}unix/wincompliance.sh" ]; then TOP=${d%/}; break; fi
    done
    [ -n "$TOP" ] || die "the download does not contain WinCompliance (unix/wincompliance.sh not found): $SOURCE"
fi

if [ -d "$DIR" ]; then
    say "updating $DIR"
    for f in "$DIR"/* "$DIR"/.[!.]*; do
        [ -e "$f" ] || continue
        [ "$(basename "$f")" = reports ] && continue
        rm -rf "$f"
    done
else
    say "installing to $DIR"
    mkdir -p "$DIR"
fi
rm -rf "$TOP/.git" "$TOP/.github"
for f in "$TOP"/* "$TOP"/.[!.]*; do
    [ -e "$f" ] || continue
    [ "$(basename "$f")" = reports ] && [ -e "$DIR/reports" ] && continue
    mv "$f" "$DIR/"
done
chmod 755 "$DIR/unix/wincompliance.sh" "$DIR/unix/remote-scan.sh" 2>/dev/null || true
chmod 755 "$DIR"/deploy/*.sh 2>/dev/null || true
printf '{"ref":"%s","source":"%s","installed":"%s"}\n' "$LABEL" "$SOURCE" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$DIR/.install.json"

CMD="sh $DIR/unix/wincompliance.sh"
if [ -z "$NO_LINK" ]; then
    if [ -e "$LINK" ] && ! is_our_link; then
        say "$LINK already exists and was not made by this installer; leaving it alone"
    else
        mkdir -p "$BIN_DIR"
        cat > "$LINK" <<EOF
#!/bin/sh
# Installed by the WinCompliance installer; runs the POSIX sh engine in $DIR.
exec /bin/sh '$DIR/unix/wincompliance.sh' "\$@"
EOF
        chmod 755 "$LINK"
        CMD=wincompliance
        case ":${PATH:-}:" in
            *":$BIN_DIR:"*) ;;
            *) say "$BIN_DIR is not on your PATH; add it (e.g. in ~/.profile): export PATH=\"$BIN_DIR:\$PATH\""; CMD=$LINK ;;
        esac
    fi
fi

VERSION=$(sed -n "s/.*ModuleVersion[[:space:]]*=[[:space:]]*'\([^']*\)'.*/\1/p" "$DIR/WinCompliance.psd1" 2>/dev/null | head -n 1)
say "version ${VERSION:-?} ($LABEL) is installed."
echo
echo "  Next steps:"
SUDO_CMD=$CMD
[ "$CMD" = wincompliance ] && [ "$BIN_DIR" != /usr/local/bin ] && [ "$BIN_DIR" != /usr/bin ] && SUDO_CMD=$LINK
echo "    sudo $SUDO_CMD scan   # scan this computer (as root for full coverage), HTML report in ./reports"
echo "    sudo $SUDO_CMD sbom   # software bill of materials"
echo "    $CMD help"
echo
