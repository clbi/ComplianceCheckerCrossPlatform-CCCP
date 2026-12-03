# Unit tests for unix/lib/core.awk and json.awk: awk -f unix/lib/json.awk -f unix/lib/core.awk -f tests/unix/unit.awk

function ok(cond, name) {
    T_N++
    if (cond) return
    T_FAIL++
    print "FAIL " name
}
function is(got, want, name) { ok(got == want, name " (got '" got "', want '" want "')") }
function re(s, p, want) { is(re_match(s, p) ? 1 : 0, want, "re_match(\"" s "\", /" p "/)") }

BEGIN {
    core_init()
    # Regular expressions written for .NET / PowerShell -match, translated to POSIX ERE (case-insensitive).
    re("Ubuntu 24.04", "^ubuntu", 1)
    re("  PermitRootLogin no", "^\\s*PermitRootLogin\\s+no\\b", 1)
    re("PermitRootLogin nope", "^\\s*PermitRootLogin\\s+no\\b", 0)
    re("Defaults timestamp_timeout=20", "timestamp_timeout\\s*=\\s*(-1|1[6-9]|[2-9][0-9]|[0-9]{3,})", 1)
    re("Defaults timestamp_timeout=5", "timestamp_timeout\\s*=\\s*(-1|1[6-9]|[2-9][0-9]|[0-9]{3,})", 0)
    re("Java(TM) 7 Update 80", "^Java(\\(TM\\))? (6|7)\\b", 1)
    re("Java 17", "^Java(\\(TM\\))? (6|7)\\b", 0)
    re("OpenSSL 1.1.1w", "^OpenSSL.*\\b1\\.[01]\\.", 1)
    re("OpenSSL 3.0.13", "^OpenSSL.*\\b1\\.[01]\\.", 0)
    re("postgresql-9.6", "^postgresql-(9\\.\\d|1[0-2])$", 1)
    re("postgresql-13", "^postgresql-(9\\.\\d|1[0-2])$", 0)
    re("a.b", "a\\.b", 1)
    re("axb", "a\\.b", 0)
    re("foo", "(?i)FOO", 1)
    re("x  y", "x\\s{2}y", 1)
    re("x y", "x\\s{2}y", 0)
    re("a word here", "\\bword\\b", 1)
    re("swordfish", "\\bword\\b", 0)
    re("php7.2-fpm", "^php(5|7\\.[0-3])(-|$)", 1)
    re("abc123", "^(?:abc)\\d+$", 1)
    re("auth required pam_faillock.so", "^\\s*auth\\s+\\S+.*\\bpam_(faillock|tally2)\\.so", 1)
    re("tab\there", "tab\\there", 1)
    re("notepad++ 8.6", "^Notepad\\+\\+", 1)
    ok(glob_match("10-a.conf", "*.conf"), "glob *.conf")
    ok(!glob_match("a.conf.bak", "*.conf"), "glob *.conf does not match a.conf.bak")
    ok(glob_match("sda1", "sd?1"), "glob ?")

    # Operators (Test-WCOperator).
    ok(op_test(tv_s("1.2.3"), "versionLt", tv_s("1.2.10")), "versionLt")
    ok(!op_test(tv_s("1.10"), "versionLt", tv_s("1.9")), "versionLt 1.10 vs 1.9")
    ok(op_test(tv_n(5), "le", tv_n(5)), "le")
    ok(!op_test(tv_n(6), "le", tv_s("5")), "le with a string number")
    ok(op_test(tv_s("No"), "eq", tv_s("no")), "eq is case-insensitive")
    ok(op_test(tv_s("SecureBoot enabled"), "match", tv_s("secureboot\\s+enabled")), "match")
    L[1] = "n1"; L[2] = "n900"
    ok(op_test(tv_n(600), "between", tv_list(L, 2)), "between")
    ok(!op_test(tv_n(901), "between", tv_list(L, 2)), "between upper bound")
    M[1] = "sroot"; M[2] = "sshadow"
    ok(op_test(tv_s("shadow"), "in", tv_list(M, 2)), "in")
    ok(op_test(tv_s("0600"), "modeMax", tv_s("0640")), "modeMax stricter")
    ok(op_test(tv_s("0640"), "modeMax", tv_s("0640")), "modeMax equal")
    ok(!op_test(tv_s("0644"), "modeMax", tv_s("0640")), "modeMax looser")
    ok(!op_test(tv_s("4755"), "modeMax", tv_s("0755")), "modeMax setuid")
    is(mode_num(tv_s("0644")), 420, "mode 0644")
    is(mode_num(tv_s("644")), 420, "mode 644")
    is(mode_num(tv_s("-rw-r-----")), 416, "mode -rw-r-----")
    is(mode_num(tv_s("drwxrwxrwt")), 1023, "mode drwxrwxrwt")
    is(mode_num(tv_s("-rwsr-xr-x")), 2541, "mode -rwsr-xr-x")
    is(mode_num(tv_s("abc")), -1, "mode abc")
    is(tv_fmt(tv_list(M, 2)), "root, shadow", "Format-WCValue list")
    is(tv_fmt("z"), "(not set)", "Format-WCValue null")
    ok(tv_bool(tv_s(" Yes ")) && !tv_bool(tv_s("off")) && tv_bool(tv_n(2)), "ConvertTo-WCBool")

    # Dates (UTC; offsets are applied).
    is(parse_date("2026-12-01T12:00:00") - parse_date("2026-12-01"), 43200, "parse_date time of day")
    is(parse_date("2026-11-20 08:00:00 +0200"), parse_date("2026-11-20T06:00:00Z"), "parse_date offset")
    is(date_fmt(parse_date("2029-04-30")), "2029-04-30", "date_fmt")
    is(date_fmt(parse_date("2000-02-29T23:59:59")), "2000-02-29", "date_fmt leap day")

    # JSON.
    ok(json_load_text("{\"a\": [1, \"x\\u00e9\\n\", true, null], \"B\": {\"c\": 2.5}}", "T"), "json parses")
    is(JN["T" SUBSEP "a"], 4, "json array length")
    is(jstr(jchild("T", "b"), "C"), "2.5", "json keys are case-insensitive")
    is(jstr("T" SUBSEP "a" SUBSEP 2), "x\303\251\n", "json unicode escape")
    is(J["T" SUBSEP "a" SUBSEP 3], "b1", "json true")
    is(J["T" SUBSEP "a" SUBSEP 4], "z", "json null")
    ok(!json_load_text("{\"a\": [1, 2}", "BAD"), "json rejects broken documents")
    is(json_str("a\"b\\c\td"), "\"a\\\"b\\\\c\\td\"", "json_str escapes")

    print (T_FAIL ? T_FAIL " of " T_N " unit tests FAILED" : "ok   " T_N " unit tests")
    exit (T_FAIL ? 1 : 0)
}
