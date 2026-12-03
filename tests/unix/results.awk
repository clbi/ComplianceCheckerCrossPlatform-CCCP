# Prints "Id<TAB>Status" for every automated result of a WinCompliance JSON result file (sorted by the caller).
# Usage: awk -f unix/lib/json.awk -f unix/lib/core.awk -f tests/unix/results.awk result.json
BEGIN {
    core_init()
    if (!json_load_file(ARGV[1], "R")) { print "invalid JSON: " JSON_ERROR > "/dev/stderr"; exit 2 }
    p = jchild("R", "Results")
    for (i = 1; i <= JN[p]; i++) if (jstr(p SUBSEP i, "Kind") == "Automated") print jstr(p SUBSEP i, "Id") "\t" jstr(p SUBSEP i, "Status")
    exit 0
}
