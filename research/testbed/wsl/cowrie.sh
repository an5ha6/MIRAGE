#!/usr/bin/env bash
# Run one Cowrie instance (one hardening level) from a shared Cowrie install.
# Usage: cowrie.sh up <name> <config> [honeyfs dir] [twin dir] | down <name> | status <name>
# A twin dir (H4) is a recording made by cowrie/h4/record.py; its commands load through cowrie/h4/pyhook.
# COWRIE_HOME (default ~/mirage-lab/cowrie) must hold a Cowrie checkout with cowrie-env/.
set -euo pipefail

action=${1:?action}; name=${2:?name}
here=$(cd "$(dirname "$0")/.." && pwd)
cowrie_home=${COWRIE_HOME:-$HOME/mirage-lab/cowrie}
bin="$cowrie_home/cowrie-env/bin/cowrie"
inst="$HOME/mirage-lab/testbed/$name"

case "$action" in
up)
    cfg=${3:?config}; honeyfs=${4:-}; twin=${5:-}
    [ -x "$bin" ] || { echo "no Cowrie at $cowrie_home (set COWRIE_HOME)" >&2; exit 1; }
    mkdir -p "$inst/etc" "$inst/var/log/cowrie" "$inst/var/lib/cowrie/downloads" "$inst/var/lib/cowrie/tty" "$inst/var/run"
    cp "$here/$cfg" "$inst/etc/cowrie.cfg"
    # H0 keeps Cowrie's stock user database; every other level uses the lab one.
    if [ "$name" = cowrie-h0 ]; then rm -f "$inst/etc/userdb.txt"; else cp "$here/cowrie/userdb.txt" "$inst/etc/userdb.txt"; fi
    rm -rf "$inst/honeyfs"
    [ -n "$honeyfs" ] && cp -r "$here/$honeyfs" "$inst/honeyfs"
    if [ -n "$twin" ]; then
        [ -f "$here/$twin/replay.json" ] || { echo "$name skipped: no recording in $twin (run cowrie/h4/record.py)"; exit 0; }
        boot=$(python3 -c 'import json,sys,time; print(max(0, int(time.time() - json.load(open(sys.argv[1]))["boot_epoch"])))' "$here/$twin/identity.json")
        sed -i "s|@TWIN@|$here/$twin|; s|@BOOT_OFFSET@|$boot|" "$inst/etc/cowrie.cfg"
        export MIRAGE_TWIN="$here/$twin" PYTHONPATH="$here/cowrie/h4/pyhook${PYTHONPATH:+:$PYTHONPATH}"
    fi
    if grep -q '^backend = llm' "$inst/etc/cowrie.cfg"; then
        if [ -z "${MIRAGE_LLM_API_KEY:-}" ]; then echo "$name skipped: MIRAGE_LLM_API_KEY not set"; exit 0; fi
        {
            echo "api_key = $MIRAGE_LLM_API_KEY"
            [ -n "${MIRAGE_LLM_MODEL:-}" ] && echo "model = $MIRAGE_LLM_MODEL"
            [ -n "${MIRAGE_LLM_HOST:-}" ] && echo "host = $MIRAGE_LLM_HOST"
        } >> "$inst/etc/cowrie.cfg"
        chmod 600 "$inst/etc/cowrie.cfg"
    fi
    cd "$inst"
    if [ -f var/run/cowrie.pid ] && kill -0 "$(cat var/run/cowrie.pid)" 2>/dev/null; then
        echo "$name already running"; exit 0
    fi
    PATH="$cowrie_home/cowrie-env/bin:$PATH" "$bin" start >/dev/null
    echo "$name up ($(grep -m1 '^listen_endpoints' etc/cowrie.cfg | sed 's/.*= //'))"
    ;;
down)
    if [ -d "$inst" ]; then (cd "$inst" && PATH="$cowrie_home/cowrie-env/bin:$PATH" "$bin" stop >/dev/null 2>&1 || true); fi
    echo "$name down"
    ;;
status)
    if [ -f "$inst/var/run/cowrie.pid" ] && kill -0 "$(cat "$inst/var/run/cowrie.pid")" 2>/dev/null; then echo "$name running"; else echo "$name stopped"; fi
    ;;
*) echo "unknown action $action" >&2; exit 2 ;;
esac
