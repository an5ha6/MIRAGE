#!/usr/bin/env bash
# Run a real OpenSSH server unprivileged on 127.0.0.1, as a ground-truth "real host".
# Usage: sshd.sh up <name> <port> <authorized_keys file> | down <name> | status <name>
set -euo pipefail

action=${1:?action}; name=${2:?name}
state="$HOME/mirage-lab/testbed/$name"

find_sshd() {
    if [ -x /usr/sbin/sshd ]; then
        echo /usr/sbin/sshd; return
    fi
    # No openssh-server installed and no root: unpack the distro's own package locally.
    local x="$HOME/mirage-lab/openssh-extract"
    if [ ! -x "$x/root/usr/sbin/sshd" ]; then
        rm -rf "$x"; mkdir -p "$x"
        (cd "$x" && apt-get download openssh-server openssh-sftp-server libwrap0 >/dev/null \
            && for f in *.deb; do dpkg-deb -x "$f" root; done)
    fi
    echo "$x/root/usr/sbin/sshd"
}

extract="$HOME/mirage-lab/openssh-extract/root"
if [ ! -x /usr/sbin/sshd ]; then
    # The unpacked sshd loads libwrap from the same local package tree.
    export LD_LIBRARY_PATH="$extract/usr/lib/x86_64-linux-gnu:$extract/lib/x86_64-linux-gnu"
fi

case "$action" in
up)
    port=${3:?port}; keys=${4:?authorized_keys}
    mkdir -p "$state"; chmod 700 "$state"
    for t in ed25519 ecdsa rsa; do
        [ -f "$state/ssh_host_${t}_key" ] || ssh-keygen -q -t "$t" -N "" -f "$state/ssh_host_${t}_key"
    done
    install -m 600 "$keys" "$state/authorized_keys"
    sftp=/usr/lib/openssh/sftp-server
    [ -x "$sftp" ] || sftp="$HOME/mirage-lab/openssh-extract/root/usr/lib/openssh/sftp-server"
    cat > "$state/sshd_config" <<EOF
Port $port
ListenAddress 127.0.0.1
HostKey $state/ssh_host_ed25519_key
HostKey $state/ssh_host_ecdsa_key
HostKey $state/ssh_host_rsa_key
PidFile $state/sshd.pid
AuthorizedKeysFile $state/authorized_keys
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
Subsystem sftp $sftp
EOF
    if [ -f "$state/sshd.pid" ] && kill -0 "$(cat "$state/sshd.pid")" 2>/dev/null; then
        echo "$name already running"; exit 0
    fi
    sshd=$(find_sshd)
    "$sshd" -f "$state/sshd_config" -E "$state/sshd.log"
    echo "$name up on 127.0.0.1:$port as $(whoami)"
    ;;
down)
    if [ -f "$state/sshd.pid" ]; then kill "$(cat "$state/sshd.pid")" 2>/dev/null || true; rm -f "$state/sshd.pid"; fi
    echo "$name down"
    ;;
status)
    if [ -f "$state/sshd.pid" ] && kill -0 "$(cat "$state/sshd.pid")" 2>/dev/null; then echo "$name running"; else echo "$name stopped"; fi
    ;;
*) echo "unknown action $action" >&2; exit 2 ;;
esac
