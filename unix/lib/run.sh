#!/bin/sh
# run.sh ERRFILE COMMAND [ARGS...]
# Runs one read-only command for the scan engine without a shell in between: finds the program (PATH and the
# usual system folders), runs it with LC_ALL=C, prints its output, then "__WC_EXIT__<code>". Standard error goes
# to ERRFILE. Prints "__WC_MISSING__" when the program does not exist.
err=$1; shift
cmd=$1; shift
LC_ALL=C; export LC_ALL
case "$cmd" in
    */*) [ -x "$cmd" ] && exe=$cmd ;;
    *)
        exe=$(command -v "$cmd" 2>/dev/null)
        case "$exe" in /*) ;; *) exe= ;; esac
        if [ -z "$exe" ]; then
            for d in /usr/sbin /sbin /usr/bin /bin /usr/libexec /usr/local/sbin /usr/local/bin /opt/homebrew/bin; do
                if [ -x "$d/$cmd" ] && [ ! -d "$d/$cmd" ]; then exe=$d/$cmd; break; fi
            done
        fi ;;
esac
if [ -z "${exe:-}" ]; then echo "__WC_MISSING__"; exit 0; fi
"$exe" "$@" 2>"$err" </dev/null
rc=$?
echo
echo "__WC_EXIT__$rc"
