# enroll.awk - the JSON body of a CCCP Server enrollment, from the WC_MID, WC_NAME, WC_DOMAIN and WC_KIND
# environment variables. Usage: awk -f json.awk -f core.awk -f enroll.awk
BEGIN {
    printf "{\"machineId\":%s,\"computerName\":%s,\"domain\":%s,\"kind\":%s}\n", json_str(ENVIRON["WC_MID"]), \
        json_str(ENVIRON["WC_NAME"]), json_str(ENVIRON["WC_DOMAIN"]), json_str(ENVIRON["WC_KIND"])
    exit
}
