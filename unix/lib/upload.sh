# upload.sh - send scan reports and SBOMs to CCCP Server (https://github.com/clbi/CCCP-Server).
# Sourced by wincompliance.sh. Needs curl (or GNU wget). Same protocol and key file layout as src/Fleet/Server.ps1:
# a computer registers once with the server's enrollment token, gets its own upload key, and the key is kept in
# a key file (server, machine, key, asset per line, tab separated) for every later upload.

wc_key_file() {
    if [ -n "${WINCOMPLIANCE_KEY_FILE:-}" ]; then echo "$WINCOMPLIANCE_KEY_FILE"
    elif [ "$(id -u 2>/dev/null)" = 0 ]; then echo /etc/wincompliance/server-keys
    else echo "${XDG_CONFIG_HOME:-$HOME/.config}/wincompliance/server-keys"
    fi
}

# Normalised server URL; plain http only to this computer (keys would travel in clear).
wc_server_url() {
    u=$(printf '%s' "$1" | sed 's:/*$::')
    case "$u" in
        https://?*) ;;
        http://?*) wc_is_local_http "$u" || [ "${WINCOMPLIANCE_ALLOW_HTTP:-}" = 1 ] || { echo "wincompliance: refusing to send keys over plain http to $u; use https (or WINCOMPLIANCE_ALLOW_HTTP=1 for a test server)" >&2; return 1; } ;;
        *) echo "wincompliance: the server must be a URL like https://cccp.example.com (got '$1')" >&2; return 1 ;;
    esac
    printf '%s\n' "$u"
}

# True when an http:// URL goes to this computer: the whole authority (up to the first /) is localhost,
# 127.0.0.1 or [::1] with an optional numeric port. Anything else, such as user info
# (http://localhost:x@other.example/) or a query right after the host, is not local.
wc_is_local_http() {
    hp=${1#http://}; hp=${hp%%/*}
    case "$hp" in
        localhost|127.0.0.1|'[::1]') return 0 ;;
        localhost:*|127.0.0.1:*|'[::1]':*) p=${hp##*:}; case "$p" in ''|*[!0-9]*) return 1 ;; esac; return 0 ;;
    esac
    return 1
}

# POST a file (trusting CA_FILE when set). Sets HTTP_STATUS (0 = no answer) and HTTP_BODY. $4 = 1 sends it gzip-compressed.
# The token goes in a header file, never on a command line other users could see.
wc_http_post() {
    url=$1; tok=$2; file=$3; gz=${4:-0}
    hdr=$TMP/upload-headers; body=$TMP/upload-body; out=$TMP/upload-out; send=$file
    (umask 077; printf 'Authorization: Bearer %s\nContent-Type: application/json\nUser-Agent: WinCompliance-sh\n' "$tok" > "$hdr")
    if [ "$gz" = 1 ] && command -v gzip >/dev/null 2>&1; then
        gzip -c "$file" > "$body" && send=$body && printf 'Content-Encoding: gzip\n' >> "$hdr"
    fi
    HTTP_STATUS=0; HTTP_BODY=
    if command -v curl >/dev/null 2>&1; then
        if [ -n "${CA_FILE:-}" ]; then set -- --cacert "$CA_FILE"; else set --; fi
        HTTP_STATUS=$(curl -sS --max-time 300 "$@" -o "$out" -w '%{http_code}' -H @"$hdr" --data-binary @"$send" "$url" 2>"$TMP/upload-err") || HTTP_STATUS=0
    elif command -v wget >/dev/null 2>&1 && wget --help 2>&1 | grep -q -- '--content-on-error'; then
        wrc="$TMP/wgetrc"
        (umask 077; sed 's/^/header = /' "$hdr" > "$wrc")
        if [ -n "${CA_FILE:-}" ]; then printf 'ca_certificate = %s\n' "$CA_FILE" >> "$wrc"; fi
        WGETRC=$wrc wget -q -S -T 300 --content-on-error -O "$out" --post-file="$send" "$url" 2>"$TMP/upload-err"
        HTTP_STATUS=$(sed -n 's/^ *HTTP\/[0-9.]* \([0-9][0-9][0-9]\).*/\1/p' "$TMP/upload-err" | tail -n 1)
        rm -f "$wrc"
    else
        echo "wincompliance: sending to the server needs curl (or GNU wget)" >&2
    fi
    rm -f "$hdr" "$body"
    [ -n "$HTTP_STATUS" ] || HTTP_STATUS=0
    [ "$HTTP_STATUS" = 000 ] && HTTP_STATUS=0
    if [ -f "$out" ]; then HTTP_BODY=$(cat "$out"); rm -f "$out"; fi
    [ "$HTTP_STATUS" != 0 ] || HTTP_BODY=$(cat "$TMP/upload-err" 2>/dev/null)
}

# A string or number member of a flat JSON answer ("" when absent). Two sed runs: BSD sed has no ";t;" in one script.
wc_json_field() {
    v=$(printf '%s' "$1" | sed -n "s/.*\"$2\"[ ]*:[ ]*\"\([^\"]*\)\".*/\1/p" | head -n 1)
    [ -n "$v" ] || v=$(printf '%s' "$1" | sed -n "s/.*\"$2\"[ ]*:[ ]*\([0-9a-z][0-9a-z]*\).*/\1/p" | head -n 1)
    printf '%s\n' "$v"
}

wc_key_lookup() {   # server identity -> key<TAB>asset
    [ -f "$KEYFILE" ] || return 0
    $AWK -F '\t' -v s="$1" -v i="$2" '$1 == s && $2 == i { print $3 "\t" $4; exit }' "$KEYFILE"
}

wc_key_forget() {   # server identity
    [ -f "$KEYFILE" ] || return 0
    (umask 077; $AWK -F '\t' -v s="$1" -v i="$2" '!($1 == s && $2 == i)' "$KEYFILE" > "$KEYFILE.new") && mv "$KEYFILE.new" "$KEYFILE"
}

wc_key_save() {     # server identity key asset
    d=$(dirname "$KEYFILE")
    [ -d "$d" ] || (umask 077; mkdir -p "$d") || { echo "wincompliance: cannot create $d" >&2; return 1; }
    if [ ! -f "$KEYFILE" ]; then
        (umask 077; printf '# WinCompliance: CCCP Server upload keys (server, machine, key, asset). Keep this file private.\n' > "$KEYFILE")
    fi
    chmod 600 "$KEYFILE" 2>/dev/null
    printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" >> "$KEYFILE"
}

# Sends one file. Prints a result line; returns 0 when the server stored it (or already had it).
wc_upload_one() {
    srv=$1; f=$2
    idline=$($AWK -f "$LIB/json.awk" -f "$LIB/core.awk" -f "$LIB/identity.awk" "$f" </dev/null)
    old_ifs=$IFS; IFS=$(printf '\037')   # not whitespace, so empty fields keep their place
    # shellcheck disable=SC2086
    set -- $idline
    IFS=$old_ifs
    if [ "${1:-error}" = error ]; then echo "NOT sent to server: $f: ${2:-unreadable}" >&2; return 1; fi
    mid=$2; cname=$3; cdom=${4:-}; ckind=${5:-host}
    if [ -n "$mid" ]; then ident=$mid
    else
        ident=$(printf '%s' "$cname" | tr 'A-Z' 'a-z')
        ld=$(printf '%s' "$cdom" | tr 'A-Z' 'a-z')
        case "$ident" in *.*) ;; *) [ -n "$ld" ] && [ "$ld" != workgroup ] && ident="$ident.$ld" ;; esac
        ident="name:$ident"
    fi
    attempt=1
    while :; do
        entry=$(wc_key_lookup "$srv" "$ident")
        key=$(printf '%s' "$entry" | cut -f1)
        if [ -z "$key" ]; then
            if [ -z "$ENROLL_TOKEN" ]; then
                echo "NOT sent to server: $f: no upload key for $cname on $srv yet; give the server's enrollment token once (--enrollment-token or WINCOMPLIANCE_ENROLLMENT_TOKEN)" >&2
                return 1
            fi
            (umask 077; WC_MID=$mid WC_NAME=$cname WC_DOMAIN=$cdom WC_KIND=$ckind \
                $AWK -f "$LIB/json.awk" -f "$LIB/core.awk" -f "$LIB/enroll.awk" </dev/null > "$TMP/enroll.json")
            wc_http_post "$srv/api/v1/enroll" "$ENROLL_TOKEN" "$TMP/enroll.json" 0
            key=$(wc_json_field "$HTTP_BODY" key); asset=$(wc_json_field "$HTTP_BODY" assetId)
            if [ "$HTTP_STATUS" != 201 ] || [ -z "$key" ]; then
                if [ "$HTTP_STATUS" = 0 ]; then echo "NOT sent to server: $f: could not reach $srv: $HTTP_BODY" >&2
                else echo "NOT sent to server: $f: registering $cname failed ($HTTP_STATUS): $(wc_json_field "$HTTP_BODY" error)" >&2; fi
                return 1
            fi
            wc_key_save "$srv" "$ident" "$key" "$asset" || return 1
        fi
        wc_http_post "$srv/api/v1/reports" "$key" "$f" 1
        if [ "$HTTP_STATUS" = 401 ] && [ -n "$ENROLL_TOKEN" ] && [ "$attempt" = 1 ]; then
            wc_key_forget "$srv" "$ident"   # revoked on the server: register again
            attempt=2
            continue
        fi
        break
    done
    case "$HTTP_STATUS" in
        200|201)
            what=stored
            [ "$(wc_json_field "$HTTP_BODY" duplicate)" = true ] && what="already on the server"
            [ "$(wc_json_field "$HTTP_BODY" historic)" = true ] && what="stored as history (older than the latest scan)"
            echo "Sent to server: $f ($what, asset $(wc_json_field "$HTTP_BODY" assetId))"
            return 0 ;;
        0) echo "NOT sent to server: $f: could not reach $srv: $HTTP_BODY" >&2; return 1 ;;
        *) echo "NOT sent to server: $f: $HTTP_STATUS $(wc_json_field "$HTTP_BODY" error)" >&2; return 1 ;;
    esac
}

# Sends files and folders (reports and SBOMs in them). Returns 0 when everything was stored, 2 when
# nothing could be tried (bad server URL, CA file or files) and 3 when the server did not store everything.
wc_upload() {
    srv=$(wc_server_url "$SERVER") || return 2
    CA_FILE=${CA_FILE:-${WINCOMPLIANCE_CA_FILE:-}}
    if [ -n "$CA_FILE" ] && [ ! -r "$CA_FILE" ]; then echo "wincompliance: cannot read the CA file $CA_FILE" >&2; return 2; fi
    KEYFILE=${KEY_FILE:-$(wc_key_file)}
    ENROLL_TOKEN=${ENROLL_TOKEN:-${WINCOMPLIANCE_ENROLLMENT_TOKEN:-}}
    # register-wincompliance-scan.sh --enrollment-token keeps the token next to the key file (root only).
    if [ -z "$ENROLL_TOKEN" ] && [ -r "$(dirname "$KEYFILE")/enrollment-token" ]; then
        ENROLL_TOKEN=$(tr -d ' \r\n' < "$(dirname "$KEYFILE")/enrollment-token")
    fi
    list=$TMP/upload-files; : > "$list"
    for p in "$@"; do
        if [ -d "$p" ]; then
            find "$p" -type f -name '*.json' ! -name 'fleet*' ! -name '*.status.json' ! -name '*.sarif.json' ! -name '*-summary.json' 2>/dev/null | LC_ALL=C sort >> "$list"
        elif [ -f "$p" ]; then printf '%s\n' "$p" >> "$list"
        else echo "wincompliance: file or folder not found: $p" >&2; return 2
        fi
    done
    [ -s "$list" ] || { echo "wincompliance: no report or SBOM files to send" >&2; return 2; }
    failed=0
    while IFS= read -r f; do
        wc_upload_one "$srv" "$f" || failed=3
    done < "$list"
    return $failed
}
