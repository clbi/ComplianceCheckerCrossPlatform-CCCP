# osfamily.awk - prints os.Family of a machine description (used for --data). Usage: awk -f json.awk -f core.awk -f osfamily.awk FILE
BEGIN {
    if (!json_load_file(ARGV[1], "M")) { print "?"; exit }
    f = jstr(jchild("M", "os"), "Family")
    print (f == "" ? "Windows" : f)   # descriptions without a family are Windows computers, as in the PowerShell engine
    exit
}
