# json.awk - a small JSON reader and writer for POSIX awk (mawk, gawk, BWK awk on macOS, busybox awk).
#
# Parsed documents are stored flat in global arrays:
#   J[path]           "{" (object), "[" (array) or a scalar tagged with its type:
#                     "s<text>" string (unescaped), "n<text>" number, "b1" / "b0" boolean, "z" null
#   JN[path]          number of members of an object or array
#   JK[path, i]       name of the i-th member (array members are named 1, 2, 3 ...)
#   JL[path, lower]   member name by its lower-case name (keys are matched case-insensitively)
# A path is the root name followed by member names, joined with SUBSEP.
# Strings never span lines in JSON, so the input is tokenised one line at a time.

function json_init(    i, oct) {
    if (JSON_READY) return
    JSON_READY = 1
    # Bytes 128..255 from octal escapes: sprintf("%c", n) is not a single byte in every awk.
    oct = "\200\201\202\203\204\205\206\207\210\211\212\213\214\215\216\217\220\221\222\223\224\225\226\227\230\231\232\233\234\235\236\237\240\241\242\243\244\245\246\247\250\251\252\253\254\255\256\257\260\261\262\263\264\265\266\267\270\271\272\273\274\275\276\277\300\301\302\303\304\305\306\307\310\311\312\313\314\315\316\317\320\321\322\323\324\325\326\327\330\331\332\333\334\335\336\337\340\341\342\343\344\345\346\347\350\351\352\353\354\355\356\357\360\361\362\363\364\365\366\367\370\371\372\373\374\375\376\377"
    for (i = 1; i < 128; i++) JSON_BYTE[i] = sprintf("%c", i)
    for (i = 128; i < 256; i++) JSON_BYTE[i] = substr(oct, i - 127, 1)
    JSON_HEX["0"] = 0; JSON_HEX["1"] = 1; JSON_HEX["2"] = 2; JSON_HEX["3"] = 3; JSON_HEX["4"] = 4
    JSON_HEX["5"] = 5; JSON_HEX["6"] = 6; JSON_HEX["7"] = 7; JSON_HEX["8"] = 8; JSON_HEX["9"] = 9
    JSON_HEX["a"] = 10; JSON_HEX["b"] = 11; JSON_HEX["c"] = 12; JSON_HEX["d"] = 13; JSON_HEX["e"] = 14; JSON_HEX["f"] = 15
    JSON_CTRL = "[" JSON_BYTE[1] "-" JSON_BYTE[31] "]"
}

# ---------------------------------------------------------------------------------------------
# Reading

function json_begin(root) {
    json_init()
    JP_ROOT = root; JP_DEPTH = 0; JP_STATE = "value"; JP_ERR = ""; JP_KEY = ""; JP_LINE = 0
    json_clear(root)
}

# Removes a previously parsed value (and everything below it).
function json_clear(path,    i, n) {
    if (!(path in J)) return
    if (J[path] == "{" || J[path] == "[") {
        n = JN[path]
        for (i = 1; i <= n; i++) {
            json_clear(path SUBSEP JK[path, i])
            if (J[path] == "{") delete JL[path, tolower(JK[path, i])]
            delete JK[path, i]
        }
        delete JN[path]
    }
    delete J[path]
}

function json_load_file(file, root,    line, rc) {
    json_begin(root)
    while ((rc = (getline line < file)) > 0) {
        jp_feed(line)
        if (JP_ERR != "") break
    }
    close(file)
    if (rc < 0 && JP_ERR == "") JP_ERR = "cannot read the file"
    return jp_end(file)
}

function json_load_text(text, root,    n, i, lines) {
    json_begin(root)
    n = split(text, lines, "\n")
    for (i = 1; i <= n && JP_ERR == ""; i++) jp_feed(lines[i])
    return jp_end("")
}

function jp_end(name) {
    if (JP_ERR == "" && JP_STATE != "done") JP_ERR = "unexpected end of the document"
    if (JP_ERR != "") {
        JSON_ERROR = (name != "" ? name ": " : "") JP_ERR (JP_LINE ? " (line " JP_LINE ")" : "")
        json_clear(JP_ROOT)
        return 0
    }
    JSON_ERROR = ""
    return 1
}

# Where the next value goes (creates the member entry).
function jp_slot(    top, idx, k) {
    if (JP_DEPTH == 0) return JP_ROOT
    top = JP_STK[JP_DEPTH]
    if (J[top] == "[") {
        idx = ++JN[top]
        JK[top, idx] = idx
        return top SUBSEP idx
    }
    k = JP_KEY
    if (!((top, tolower(k)) in JL)) {
        idx = ++JN[top]
        JK[top, idx] = k
        JL[top, tolower(k)] = k
    }
    else {
        # Duplicate key: the last one wins, keep the first spelling.
        k = JL[top, tolower(k)]
        json_clear(top SUBSEP k)
    }
    return top SUBSEP k
}

function jp_value(tagged,    p) {
    if (JP_STATE != "value" && JP_STATE != "value1") { JP_ERR = "unexpected value"; return }
    p = jp_slot()
    J[p] = tagged
    jp_after()
}

function jp_open(kind,    p) {
    if (JP_STATE != "value" && JP_STATE != "value1") { JP_ERR = "unexpected " kind; return }
    p = jp_slot()
    J[p] = kind
    JN[p] = 0
    JP_STK[++JP_DEPTH] = p
    JP_STATE = (kind == "{") ? "key1" : "value1"
}

function jp_close(kind,    p) {
    if (JP_DEPTH == 0) { JP_ERR = "unexpected " kind; return }
    p = JP_STK[JP_DEPTH]
    if ((kind == "}" && J[p] != "{") || (kind == "]" && J[p] != "[")) { JP_ERR = "mismatched " kind; return }
    if (!(JP_STATE == "after" || (kind == "}" && JP_STATE == "key1") || (kind == "]" && JP_STATE == "value1"))) { JP_ERR = "unexpected " kind; return }
    JP_DEPTH--
    jp_after()
}

function jp_after() {
    JP_STATE = (JP_DEPTH == 0) ? "done" : "after"
}

function jp_feed(s,    c, t) {
    JP_LINE++
    while (s != "" && JP_ERR == "") {
        sub(/^[ \t\r\n]+/, "", s)
        if (s == "") break
        c = substr(s, 1, 1)
        if (c == "\"") {
            if (!match(s, /^"([^"\\]|\\.)*"/)) { JP_ERR = "unterminated string"; return }
            t = json_unescape(substr(s, 2, RLENGTH - 2))
            s = substr(s, RLENGTH + 1)
            if (JP_STATE == "key" || JP_STATE == "key1") { JP_KEY = t; JP_STATE = "colon" }
            else jp_value("s" t)
        }
        else if (c == ":") {
            if (JP_STATE != "colon") { JP_ERR = "unexpected :"; return }
            JP_STATE = "value"; s = substr(s, 2)
        }
        else if (c == ",") {
            if (JP_STATE != "after") { JP_ERR = "unexpected ,"; return }
            JP_STATE = (J[JP_STK[JP_DEPTH]] == "{") ? "key" : "value"
            s = substr(s, 2)
        }
        else if (c == "{" || c == "[") { jp_open(c); s = substr(s, 2) }
        else if (c == "}" || c == "]") { jp_close(c); s = substr(s, 2) }
        else if (match(s, /^-?[0-9]+(\.[0-9]+)?([eE][-+]?[0-9]+)?/)) { jp_value("n" substr(s, 1, RLENGTH)); s = substr(s, RLENGTH + 1) }
        else if (substr(s, 1, 4) == "true") { jp_value("b1"); s = substr(s, 5) }
        else if (substr(s, 1, 5) == "false") { jp_value("b0"); s = substr(s, 6) }
        else if (substr(s, 1, 4) == "null") { jp_value("z"); s = substr(s, 5) }
        else { JP_ERR = "unexpected character '" c "'"; return }
    }
}

function json_unescape(t,    out, i, c, cp, lo) {
    if (index(t, "\\") == 0) return t
    out = ""
    while ((i = index(t, "\\")) > 0) {
        out = out substr(t, 1, i - 1)
        c = substr(t, i + 1, 1)
        if (c == "n") out = out "\n"
        else if (c == "t") out = out "\t"
        else if (c == "r") out = out "\r"
        else if (c == "b") out = out JSON_BYTE[8]
        else if (c == "f") out = out JSON_BYTE[12]
        else if (c == "u") {
            cp = json_hex4(substr(t, i + 2, 4))
            if (cp >= 55296 && cp <= 56319 && substr(t, i + 6, 2) == "\\u") {
                lo = json_hex4(substr(t, i + 8, 4))
                if (lo >= 56320 && lo <= 57343) { cp = 65536 + (cp - 55296) * 1024 + (lo - 56320); t = substr(t, 7) }
            }
            out = out json_utf8(cp)
            t = substr(t, i + 6)
            continue
        }
        else out = out c
        t = substr(t, i + 2)
    }
    return out t
}

function json_hex4(h,    i, v) {
    h = tolower(h); v = 0
    for (i = 1; i <= 4; i++) v = v * 16 + JSON_HEX[substr(h, i, 1)]
    return v
}

function json_utf8(cp) {
    if (cp < 1) return ""
    if (cp < 128) return JSON_BYTE[cp]
    if (cp < 2048) return JSON_BYTE[192 + int(cp / 64)] JSON_BYTE[128 + cp % 64]
    if (cp < 65536) return JSON_BYTE[224 + int(cp / 4096)] JSON_BYTE[128 + int(cp / 64) % 64] JSON_BYTE[128 + cp % 64]
    return JSON_BYTE[240 + int(cp / 262144)] JSON_BYTE[128 + int(cp / 4096) % 64] JSON_BYTE[128 + int(cp / 64) % 64] JSON_BYTE[128 + cp % 64]
}

# ---------------------------------------------------------------------------------------------
# Navigation helpers

# The path of member "name" of the object/array at "path" (case-insensitive), or "" when absent.
function jchild(path, name,    k) {
    if (!(path in J)) return ""
    if (J[path] == "[") return ((path SUBSEP name) in J) ? path SUBSEP name : ""
    if (J[path] != "{") return ""
    if ((path SUBSEP name) in J) return path SUBSEP name
    if ((path, tolower(name)) in JL) return path SUBSEP JL[path, tolower(name)]
    return ""
}

# Follows a "/"-separated member path ("EnableTrackingProtection/Value"), "" when absent.
function jwalk(path, rel,    n, i, seg) {
    n = split(rel, seg, "/")
    for (i = 1; i <= n && path != ""; i++) path = jchild(path, seg[i])
    return path
}

# The tagged value at a path ("z" when absent; containers come back as "{" / "[").
function jval(path) { return (path != "" && (path in J)) ? J[path] : "z" }

# A member's scalar as plain text ("" for null/absent/containers; booleans as true/false).
function jstr(path, name,    p, v) {
    p = (name == "") ? path : jchild(path, name)
    if (p == "") return ""
    v = J[p]
    if (v == "b1") return "true"
    if (v == "b0") return "false"
    if (v == "z" || v == "{" || v == "[") return ""
    return substr(v, 2)
}

function jhas(path, name) { return jchild(path, name) != "" }

# Is the value at the path "true" (boolean true, or a non-zero number / "true" string)?
function jtrue(path, name,    p, v) {
    p = (name == "") ? path : jchild(path, name)
    if (p == "") return 0
    v = J[p]
    if (v == "b1") return 1
    if (v ~ /^n/) return (substr(v, 2) + 0) != 0
    if (v ~ /^s/) return tolower(substr(v, 2)) ~ /^(true|yes|on|enabled|1)$/
    return 0
}

# Copies a JSON subtree to another path.
function jcopy(from, to,    i, n, k) {
    json_clear(to)
    J[to] = J[from]
    if (J[from] == "{" || J[from] == "[") {
        n = JN[from]; JN[to] = n
        for (i = 1; i <= n; i++) {
            k = JK[from, i]; JK[to, i] = k
            if (J[from] == "{") JL[to, tolower(k)] = k
            jcopy(from SUBSEP k, to SUBSEP k)
        }
    }
}

# Sets member "name" of object "obj" (creating the object if needed) by copying a subtree.
function jset_copy(obj, name, from,    k, idx) {
    if (!(obj in J)) { J[obj] = "{"; JN[obj] = 0 }
    if ((obj, tolower(name)) in JL) k = JL[obj, tolower(name)]
    else { k = name; idx = ++JN[obj]; JK[obj, idx] = k; JL[obj, tolower(k)] = k }
    jcopy(from, obj SUBSEP k)
}

# ---------------------------------------------------------------------------------------------
# Writing

function json_str(s) {
    json_init()
    if (s ~ /["\\]/) { s = str_replace(s, "\\", "\\\\"); s = str_replace(s, "\"", "\\\"") }
    if (s ~ JSON_CTRL) s = json_esc_ctrl(s)
    return "\"" s "\""
}

function json_esc_ctrl(s,    out, i, n, c, b) {
    s = str_replace(s, "\n", "\\n"); s = str_replace(s, "\r", "\\r"); s = str_replace(s, "\t", "\\t")
    if (s !~ JSON_CTRL) return s
    out = ""; n = length(s)
    for (i = 1; i <= n; i++) {
        c = substr(s, i, 1)
        if (c ~ JSON_CTRL) { for (b = 1; b < 32; b++) if (JSON_BYTE[b] == c) break; out = out sprintf("\\u%04x", b) }
        else out = out c
    }
    return out
}

# Serialises the value at a path back to (compact) JSON.
function json_dump(path,    v, i, n, out, sep) {
    if (!(path in J)) return "null"
    v = J[path]
    if (v == "{" || v == "[") {
        n = JN[path]; out = ""; sep = ""
        for (i = 1; i <= n; i++) {
            out = out sep (v == "{" ? json_str(JK[path, i]) ":" : "") json_dump(path SUBSEP JK[path, i])
            sep = ","
        }
        return (v == "{") ? "{" out "}" : "[" out "]"
    }
    if (v == "b1") return "true"
    if (v == "b0") return "false"
    if (v == "z") return "null"
    if (v ~ /^n/) return substr(v, 2)
    return json_str(substr(v, 2))
}

function str_replace(s, from, to,    out, i, fl) {
    if (from == "" || index(s, from) == 0) return s
    out = ""; fl = length(from)
    while ((i = index(s, from)) > 0) { out = out substr(s, 1, i - 1) to; s = substr(s, i + fl) }
    return out s
}
