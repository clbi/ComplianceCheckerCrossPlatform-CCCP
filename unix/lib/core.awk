# core.awk - values, comparison operators, regular expressions and small helpers.
#
# Values are strings tagged with their type in the first character (the same tags json.awk uses):
#   "z" null   "s<text>" string   "n<text>" number   "b1"/"b0" boolean
#   "l<item>\036<item>..." list of tagged scalars   "o<text>" object (only shown, compared as text)
# Comparisons follow the PowerShell engine: numbers numerically, booleans as booleans, everything else as
# case-insensitive text. Regular expressions are matched case-insensitively.

function core_init() {
    if (CORE_READY) return
    CORE_READY = 1
    json_init()
    LS = "\036"            # list item separator
    # Explicit classes instead of [[:space:]] / [[:alnum:]]: old mawk (1.3.3) has no POSIX classes.
    # Patterns are lower-cased before matching, so a-z covers letters.
    SPACES = " \t\r\n\f\v"
    WORD = "[a-z0-9_]"
    NOWORD = "[^a-z0-9_]"
}

# ---------------------------------------------------------------------------------------------
# Strings

function trim(s) { sub(/^[ \t\r\n]+/, "", s); sub(/[ \t\r\n]+$/, "", s); return s }

function sh_quote(s) { return "'" str_replace(s, "'", "'\\''") "'" }

function join_arr(arr, n, sep,    i, out) {
    out = ""
    for (i = 1; i <= n; i++) out = out (i > 1 ? sep : "") arr[i]
    return out
}

function repeat_str(s, n,    out) { out = ""; while (n-- > 0) out = out s; return out }

# Integer formatting without exponent; other numbers with up to 15 significant digits like .NET.
function num_fmt(x,    s) {
    if (x == int(x) && x < 1e15 && x > -1e15) return sprintf("%d", x)
    s = sprintf("%.15g", x)
    return s
}

function round1(x) { return (x >= 0) ? int(x * 10 + 0.5) / 10 : -int(-x * 10 + 0.5) / 10 }

# ---------------------------------------------------------------------------------------------
# Regular expressions: the check definitions use the common Perl/.NET syntax (\s \d \w \b, {n,m},
# (?:...), (?i)). This turns them into POSIX extended expressions that every awk understands
# (old mawk has no {n,m}, so repetitions are expanded).

function re_conv(p,    out, i, n, c, d, prev, atom, stk, depth, m, a, b, inb, rep, k, cls, nx, nx2) {
    if (p in RE_CACHE) return RE_CACHE[p]
    core_init()
    out = ""; n = length(p); prev = ""; atom = 0; depth = 0; RE_ERR = ""
    for (i = 1; i <= n; i++) {
        c = substr(p, i, 1)
        if (c == "\\") {
            d = substr(p, ++i, 1)
            if (d == "s") { atom = length(out) + 1; out = out "[" SPACES "]" }
            else if (d == "S") { atom = length(out) + 1; out = out "[^" SPACES "]" }
            else if (d == "d") { atom = length(out) + 1; out = out "[0-9]" }
            else if (d == "D") { atom = length(out) + 1; out = out "[^0-9]" }
            else if (d == "w") { atom = length(out) + 1; out = out WORD }
            else if (d == "W") { atom = length(out) + 1; out = out NOWORD }
            else if (d == "b") {
                # POSIX regular expressions have no zero-width word boundary. Where the neighbouring atoms
                # already force the boundary it is dropped; otherwise it becomes "start or non-word char" /
                # "non-word char or end" (which consumes one character, so a preceding repetition may give
                # it back). After a repetition of unknown characters it is dropped (slightly looser).
                nx = substr(p, i + 1, 1); nx2 = substr(p, i + 1, 2)
                if (nx == "" || nx == ")" || nx == "|" || nx == "$") {
                    if (prev != "nonword" && prev != "open" && prev != "") out = out "(" NOWORD "|$)"
                }
                else if (nx ~ /[A-Za-z0-9_([]/ || nx2 == "\\w" || nx2 == "\\d") {
                    if (prev == "" || prev == "open" || prev == "word") out = out "(^|" NOWORD ")"
                }
                atom = 0; continue
            }
            else if (d == "B" || d == "A" || d == "Z" || d == "z" || d == "G") { atom = 0; continue }
            else if (d ~ /[0-9]/) { RE_ERR = "back references are not supported"; atom = length(out) + 1; out = out d }
            else if (d == "n" || d == "t" || d == "r") { atom = length(out) + 1; out = out (d == "n" ? "\n" : (d == "t" ? "\t" : "\r")) } # literal: busybox regcomp has no \t
            else if (d ~ /[A-Za-z0-9]/) { atom = length(out) + 1; out = out d }
            else { atom = length(out) + 1; out = out "\\" d }
            prev = (d == "d" || d == "w") ? "word" : ((d == "S" || d == "W" || d == "D") ? "class" : "nonword")
            continue
        }
        if (c == "[") {
            # Bracket expression: copy it, translating escapes.
            atom = length(out) + 1
            cls = "["; i++
            if (substr(p, i, 1) == "^") { cls = cls "^"; i++ }
            if (substr(p, i, 1) == "]") { cls = cls "]"; i++ }
            for (; i <= n; i++) {
                c = substr(p, i, 1)
                if (c == "]") break
                if (c == "[" && substr(p, i + 1, 1) == ":") {
                    k = index(substr(p, i + 2), ":]")
                    if (k > 0) { cls = cls substr(p, i, k + 3); i += k + 2; continue }
                }
                if (c == "\\") {
                    d = substr(p, ++i, 1)
                    if (d == "s") cls = cls SPACES
                    else if (d == "d") cls = cls "0-9"
                    else if (d == "w") cls = cls "A-Za-z0-9_"
                    else if (d == "n") cls = cls "\n"
                    else if (d == "t") cls = cls "\t"
                    else if (d == "\\") cls = cls "\\\\"
                    else if (d == "]" || d == "-" || d == "^") cls = cls "\\" d
                    else cls = cls d
                    continue
                }
                cls = cls c
            }
            out = out cls "]"; prev = "class"; continue
        }
        if (c == "(") {
            if (substr(p, i + 1, 1) == "?") {
                d = substr(p, i + 2, 1)
                if (d == ":") { i += 2 }
                else if (d == "i" && substr(p, i + 3, 1) == ")") { i += 3; continue }
                else if (d == "i" && substr(p, i + 3, 1) == ":") { i += 3 }
                else { RE_ERR = "look-around and named groups are not supported"; i += 2 }
            }
            stk[++depth] = length(out) + 1
            out = out "("; prev = "open"; atom = 0; continue
        }
        if (c == ")") {
            out = out ")"
            atom = (depth > 0) ? stk[depth--] : 0
            prev = "class"; continue
        }
        if (c == "{" && atom > 0 && match(substr(p, i), /^\{[0-9]+(,[0-9]*)?\}/)) {
            rep = substr(p, i + 1, RLENGTH - 2); i += RLENGTH - 1
            a = rep; b = rep
            if (index(rep, ",")) { a = substr(rep, 1, index(rep, ",") - 1); b = substr(rep, index(rep, ",") + 1) }
            m = substr(out, atom); out = substr(out, 1, atom - 1)
            if (substr(m, 1, 1) != "(" && length(m) > 1 && substr(m, 1, 1) != "[") m = "(" m ")"
            out = out repeat_str(m, a + 0)
            if (b == "") out = out m "*"
            else if (b + 0 > a + 0) out = out repeat_str(m "?", b - a)
            atom = 0; prev = "quant"
            if (substr(p, i + 1, 1) == "?") i++
            continue
        }
        if (c == "{") { out = out "\\{"; atom = length(out) - 1; prev = "nonword"; continue }
        if (c == "}") { out = out "\\}"; atom = length(out) - 1; prev = "nonword"; continue }
        if ((c == "*" || c == "+" || c == "?") && substr(p, i + 1, 1) == "?" ) { out = out c; i++; atom = 0; prev = "quant"; continue }
        if (c == "*" || c == "+" || c == "?") { out = out c; atom = 0; prev = "quant"; continue }
        if (c == "|" || c == "^") { out = out c; atom = 0; prev = "open"; continue }
        if (c == "$") { out = out c; atom = 0; prev = "class"; continue }
        if (c == "/") { atom = length(out) + 1; out = out "\\/"; prev = "nonword"; continue }
        atom = length(out) + 1; out = out c; prev = (c ~ /[A-Za-z0-9_]/) ? "word" : "nonword"
    }
    out = tolower(out)
    RE_CACHE[p] = out
    if (RE_ERR != "") RE_BAD[p] = RE_ERR
    return out
}

# Case-insensitive regular expression match (like PowerShell -match).
function re_match(s, p) { return tolower(s) ~ re_conv(p) }

# Wildcard match (* ? [..], case-insensitive, like PowerShell -like).
function glob_match(s, g,    r, i, n, c) {
    if (!(g in GLOB_CACHE)) {
        r = "^"; n = length(g)
        for (i = 1; i <= n; i++) {
            c = substr(g, i, 1)
            if (c == "*") r = r ".*"
            else if (c == "?") r = r "."
            else if (c == "[") { r = r "["; while (++i <= n && substr(g, i, 1) != "]") r = r substr(g, i, 1); r = r "]" }
            else if (c ~ /[.+(){}|^$\\\/]/) r = r "\\" c
            else r = r c
        }
        GLOB_CACHE[g] = tolower(r "$")
    }
    return tolower(s) ~ GLOB_CACHE[g]
}

# ---------------------------------------------------------------------------------------------
# Values

function tv_s(s) { return "s" s }
function tv_n(x) { return "n" num_fmt(x) }
function tv_b(x) { return x ? "b1" : "b0" }
function tv_isnull(v) { return v == "z" || v == "" }
function tv_islist(v) { return substr(v, 1, 1) == "l" }

# A list value from an awk array of tagged items.
function tv_list(arr, n,    i, out) {
    out = "l"
    for (i = 1; i <= n; i++) out = out (i > 1 ? LS : "") arr[i]
    return out
}

# A list of plain strings.
function tv_slist(arr, n,    i, out) {
    out = "l"
    for (i = 1; i <= n; i++) out = out (i > 1 ? LS : "") "s" arr[i]
    return out
}

# Splits a value into tagged items (a scalar is a list of one; null is an empty list).
function tv_items(v, arr) {
    if (v == "z" || v == "") return 0
    if (substr(v, 1, 1) == "l") { if (v == "l") return 0; return split(substr(v, 2), arr, LS) }
    arr[1] = v
    return 1
}

# The plain text of a scalar value (PowerShell [string] conversion).
function tv_text(v,    t, n, arr, i, out) {
    t = substr(v, 1, 1)
    if (v == "z" || v == "") return ""
    if (v == "b1") return "True"
    if (v == "b0") return "False"
    if (t == "l") {
        n = tv_items(v, arr); out = ""
        for (i = 1; i <= n; i++) out = out (i > 1 ? " " : "") tv_text(arr[i])
        return out
    }
    return substr(v, 2)
}

# Format-WCValue: how values are shown in results.
function tv_fmt(v,    t, n, arr, i, out) {
    t = substr(v, 1, 1)
    if (v == "z" || v == "") return "(not set)"
    if (v == "b1") return "True"
    if (v == "b0") return "False"
    if (t == "l") {
        n = tv_items(v, arr)
        if (n == 0) return "(empty)"
        out = ""
        for (i = 1; i <= n; i++) out = out (i > 1 ? ", " : "") tv_fmt(arr[i])
        return out
    }
    return substr(v, 2)
}

# The value of a JSON node as a tagged value.
function jtyped(path,    v, n, i, arr, out, sep) {
    if (path == "" || !(path in J)) return "z"
    v = J[path]
    if (v == "[") {
        n = JN[path]
        for (i = 1; i <= n; i++) {
            arr[i] = J[path SUBSEP i]
            if (arr[i] == "{" || arr[i] == "[") arr[i] = "s" jfmt_obj(path SUBSEP i)
        }
        return tv_list(arr, n)
    }
    if (v == "{") return "o" jfmt_obj(path)
    return v
}

# "k=v; k=v" text of an object (Format-WCValue of a dictionary).
function jfmt_obj(path,    n, i, out, k, c) {
    if (J[path] == "[") return tv_fmt(jtyped(path))
    n = JN[path]; out = ""
    for (i = 1; i <= n; i++) {
        k = JK[path, i]; c = path SUBSEP k
        out = out (i > 1 ? "; " : "") k "=" ((J[c] == "{") ? jfmt_obj(c) : tv_fmt(jtyped(c)))
    }
    return out
}

# ConvertTo-WCNumber: sets NUM_OK and returns the number.
function tv_num(v,    t, s) {
    NUM_OK = 0
    t = substr(v, 1, 1)
    if (t == "n") { NUM_OK = 1; return substr(v, 2) + 0 }
    if (t != "s") return 0
    s = trim(substr(v, 2))
    if (s ~ /^0[xX][0-9a-fA-F]+$/) { NUM_OK = 1; return hex_num(substr(s, 3)) }
    if (s ~ /^[-+]?([0-9]+\.?[0-9]*|\.[0-9]+)([eE][-+]?[0-9]+)?$/) { NUM_OK = 1; return s + 0 }
    return 0
}

function hex_num(h,    i, v) {
    h = tolower(h); v = 0
    for (i = 1; i <= length(h); i++) v = v * 16 + index("0123456789abcdef", substr(h, i, 1)) - 1
    return v
}

# ConvertTo-WCBool: sets BOOL_OK and returns 1/0.
function tv_bool(v,    t, s, x) {
    BOOL_OK = 1
    if (v == "b1") return 1
    if (v == "b0") return 0
    t = substr(v, 1, 1)
    if (t == "s") {
        s = tolower(trim(substr(v, 2)))
        if (s ~ /^(true|yes|on|enabled)$/) return 1
        if (s ~ /^(false|no|off|disabled)$/) return 0
    }
    x = tv_num(v)
    if (NUM_OK) return x != 0
    BOOL_OK = 0
    return 0
}

# Compare-WCScalar: <0, 0, >0.
function cmp_scalar(a, b,    ba, bb, na, nb, ok, sa, sb) {
    if (a == "b1" || a == "b0" || b == "b1" || b == "b0") {
        ba = tv_bool(a); ok = BOOL_OK
        bb = tv_bool(b)
        if (ok && BOOL_OK) return ba - bb
    }
    na = tv_num(a); ok = NUM_OK
    nb = tv_num(b)
    if (ok && NUM_OK) return (na < nb) ? -1 : (na > nb ? 1 : 0)
    sa = tolower(tv_text(a)); sb = tolower(tv_text(b))
    return (sa < sb) ? -1 : (sa > sb ? 1 : 0)
}

# Version comparison (ConvertTo-WCVersion: leading dotted numbers, at least two parts).
function ver_parse(v, parts,    s, n, i, k, raw) {
    s = trim(tv_text(v))
    sub(/[^0-9.].*$/, "", s)
    n = split(s, raw, ".")
    i = 0
    for (k = 1; k <= n; k++) if (raw[k] != "") parts[++i] = raw[k] + 0
    n = (i > 4) ? 4 : i
    if (n == 0) return 0
    while (n < 4) parts[++n] = -1
    if (parts[2] == -1) parts[2] = 0
    return n
}

function ver_cmp(a, b,    pa, pb, i) {
    VER_OK = 0
    if (!ver_parse(a, pa) || !ver_parse(b, pb)) return 0
    VER_OK = 1
    for (i = 1; i <= 4; i++) if (pa[i] != pb[i]) return (pa[i] < pb[i]) ? -1 : 1
    return 0
}

# ConvertTo-WCFileMode: "0644" / "644" / "-rw-r--r--" -> integer, -1 when not a mode.
function mode_num(v,    s, m, i, x, bits) {
    s = trim(tv_text(v))
    if (substr(v, 1, 1) == "n") return substr(v, 2) + 0
    if (s ~ /^[0-7][0-7][0-7][0-7]?$/) {
        x = 0
        for (i = 1; i <= length(s); i++) x = x * 8 + substr(s, i, 1)
        return x
    }
    if (s ~ /^[-dlcbps]?[-r][-w][-xsS][-r][-w][-xsS][-r][-w][-xtT]$/) {
        m = substr(s, length(s) - 8)
        split("256 128 64 32 16 8 4 2 1", bits, " ")
        x = 0
        for (i = 1; i <= 9; i++) if (substr(m, i, 1) !~ /[-ST]/) x += bits[i]
        if (substr(m, 3, 1) ~ /[sS]/) x += 2048
        if (substr(m, 6, 1) ~ /[sS]/) x += 1024
        if (substr(m, 9, 1) ~ /[tT]/) x += 512
        return x
    }
    return -1
}

# Bitwise "a has no bit outside b" for 12-bit modes (POSIX awk has no bit operators).
# No "^" here: busybox built without math support (Debian/Ubuntu package) cannot raise to a power.
function mode_within(a, b,    i) {
    a = int(a); b = int(b)
    for (i = 0; i < 12; i++) {
        if (a % 2 && !(b % 2)) return 0
        a = int(a / 2); b = int(b / 2)
    }
    return 1
}

function bit_set(x, bit,    i) { x = int(x); for (i = 0; i < bit; i++) x = int(x / 2); return x % 2 }

function oct_fmt(x,    s) {
    s = ""
    while (x > 0) { s = (x % 8) s; x = int(x / 8) }
    while (length(s) < 4) s = "0" s
    return s
}

# Test-WCOperator.
function op_test(act, op, ex,    lop, ea, en, aa, an, i, j, found, c) {
    OP_ERR = ""
    lop = tolower(op)
    if (lop == "eq") return cmp_scalar(act, ex) == 0
    if (lop == "ne") return cmp_scalar(act, ex) != 0
    if (lop == "gt") return cmp_scalar(act, ex) > 0
    if (lop == "ge") return cmp_scalar(act, ex) >= 0
    if (lop == "lt") return cmp_scalar(act, ex) < 0
    if (lop == "le") return cmp_scalar(act, ex) <= 0
    if (lop == "in") {
        en = tv_items(ex, ea)
        for (i = 1; i <= en; i++) if (cmp_scalar(act, ea[i]) == 0) return 1
        return 0
    }
    if (lop == "notin") return !op_test(act, "in", ex)
    if (lop == "between") {
        en = tv_items(ex, ea)
        if (en != 2) { OP_ERR = "Operator 'between' needs [min, max]."; return 0 }
        return cmp_scalar(act, ea[1]) >= 0 && cmp_scalar(act, ea[2]) <= 0
    }
    if (lop == "contains") {
        an = tv_items(act, aa); en = tv_items(ex, ea)
        for (j = 1; j <= en; j++) {
            found = 0
            for (i = 1; i <= an; i++) if (cmp_scalar(aa[i], ea[j]) == 0) { found = 1; break }
            if (!found) return 0
        }
        return 1
    }
    if (lop == "notcontains") {
        an = tv_items(act, aa); en = tv_items(ex, ea)
        for (j = 1; j <= en; j++) for (i = 1; i <= an; i++) if (cmp_scalar(aa[i], ea[j]) == 0) return 0
        return 1
    }
    if (lop == "subsetof") {
        an = tv_items(act, aa)
        for (i = 1; i <= an; i++) if (!op_test(aa[i], "in", ex)) return 0
        return 1
    }
    if (lop == "match") return re_match(tv_text(act), tv_text(ex))
    if (lop == "notmatch") return !re_match(tv_text(act), tv_text(ex))
    if (lop == "empty") {
        if (act == "z" || act == "" || act == "l") return 1
        an = tv_items(act, aa)
        if (an == 1 && substr(aa[1], 1, 1) == "s" && trim(substr(aa[1], 2)) == "") return 1
        return 0
    }
    if (lop == "notempty") return !op_test(act, "empty", ex)
    if (lop == "exists") return act != "z" && act != ""
    if (lop == "notexists") return act == "z" || act == ""
    if (lop ~ /^version(lt|le|gt|ge|eq)$/) {
        c = ver_cmp(act, ex)
        if (!VER_OK) return 0
        if (lop == "versionlt") return c < 0
        if (lop == "versionle") return c <= 0
        if (lop == "versiongt") return c > 0
        if (lop == "versionge") return c >= 0
        return c == 0
    }
    if (lop == "modemax") {
        i = mode_num(act); j = mode_num(ex)
        if (i < 0 || j < 0) return 0
        return mode_within(i, j)
    }
    OP_ERR = "Unknown operator '" op "'."
    return 0
}

# Format-WCExpected.
function fmt_expected(op, ex,    e, lop, arr, n) {
    e = tv_fmt(ex); lop = tolower(op)
    if (lop == "eq") return e
    if (lop == "ne") return "not " e
    if (lop == "ge") return ">= " e
    if (lop == "gt") return "> " e
    if (lop == "le") return "<= " e
    if (lop == "lt") return "< " e
    if (lop == "in") return "one of: " e
    if (lop == "notin") return "none of: " e
    if (lop == "between") { n = tv_items(ex, arr); return "between " tv_fmt(arr[1]) " and " tv_fmt(arr[2]) }
    if (lop == "contains") return "contains: " e
    if (lop == "notcontains") return "does not contain: " e
    if (lop == "subsetof") return "only: " e
    if (lop == "match") return "matches /" e "/"
    if (lop == "notmatch") return "does not match /" e "/"
    if (lop == "empty") return "(empty)"
    if (lop == "notempty") return "(any value)"
    if (lop == "exists") return "(present)"
    if (lop == "notexists") return "(absent)"
    if (lop == "modemax") return "mode " e " or stricter"
    return op " " e
}

# ---------------------------------------------------------------------------------------------
# Dates (UTC). Days since 1970-01-01 for a civil date (Howard Hinnant's algorithm).

function days_from_civil(y, m, d,    era, yoe, doy, doe) {
    y -= (m <= 2)
    era = int((y >= 0 ? y : y - 399) / 400)
    yoe = y - era * 400
    doy = int((153 * (m + (m > 2 ? -3 : 9)) + 2) / 5) + d - 1
    doe = yoe * 365 + int(yoe / 4) - int(yoe / 100) + doy
    return era * 146097 + doe - 719468
}

# "2026-09-15", "2026-09-15T12:00:00", "2026-09-15 12:00:00 +0000" -> seconds since the epoch (UTC), -1 if unreadable.
# A trailing UTC offset ("+0200", "-05:00") is applied; "Z" or no offset means UTC.
function parse_date(s,    y, mo, d, h, mi, se, off, t, sign) {
    s = trim(s)
    if (s !~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]/) return -1
    y = substr(s, 1, 4) + 0; mo = substr(s, 6, 2) + 0; d = substr(s, 9, 2) + 0
    h = 0; mi = 0; se = 0; off = 0
    if (substr(s, 11) ~ /^[T ][0-9][0-9]:[0-9][0-9]/) {
        h = substr(s, 12, 2) + 0; mi = substr(s, 15, 2) + 0
        if (substr(s, 17, 1) == ":") se = substr(s, 18, 2) + 0
        if (match(substr(s, 17), /[+-][0-9][0-9]:?[0-9][0-9]$/)) {
            t = substr(substr(s, 17), RSTART, RLENGTH); sign = (substr(t, 1, 1) == "-") ? -1 : 1
            gsub(/[^0-9]/, "", t)
            off = sign * (substr(t, 1, 2) * 3600 + substr(t, 3, 2) * 60)
        }
    }
    return days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + se - off
}

function date_fmt(t,    days, z, era, doe, yoe, y, doy, mp, d, m) {
    days = int(t / 86400); if (t < 0 && days * 86400 != t) days--
    z = days + 719468
    era = int((z >= 0 ? z : z - 146096) / 146097)
    doe = z - era * 146097
    yoe = int((doe - int(doe / 1460) + int(doe / 36524) - int(doe / 146096)) / 365)
    y = yoe + era * 400
    doy = doe - (365 * yoe + int(yoe / 4) - int(yoe / 100))
    mp = int((5 * doy + 2) / 153)
    d = doy - int((153 * mp + 2) / 5) + 1
    m = mp + (mp < 10 ? 3 : -9)
    y += (m <= 2)
    return sprintf("%04d-%02d-%02d", y, m, d)
}

# Whole days between two times, truncated toward zero (like [int]TimeSpan.TotalDays).
function days_between(from, to) { return int((to - from) / 86400) }

# Number of members of an awk array (length(arr) is not POSIX).
function arr_count(arr,    k, n) { n = 0; for (k in arr) n++; return n }

# Sorts arr[1..n] (insertion sort; the lists are short).
function sort_arr(arr, n,    i, j, t) {
    for (i = 2; i <= n; i++) {
        t = arr[i]
        for (j = i - 1; j >= 1 && arr[j] > t; j--) arr[j + 1] = arr[j]
        arr[j + 1] = t
    }
}
