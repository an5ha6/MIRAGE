"""Record a real host so the H4 decoy can replay it.

H4 is a Cowrie decoy built as a twin of one real lab host. This script logs in to
that host (a lab VM you own) and saves, under ``twin/``:

- ``fs.pickle``: the host's file tree, made with Cowrie's own ``createfs.py``,
  with the contents of password files dropped;
- ``honeyfs/``: the contents of small text files Cowrie serves for ``cat``;
- ``replay.json``: the output of every command in ``commands.txt``, keyed by the
  argument vector after shell expansion;
- ``identity.json``: banner, kernel and hostname, for ``h4.cfg``.

Only read-only commands run on the host, except one temporary file for the tree.
Usage (from research/testbed):

    python cowrie/h4/record.py --host 172.26.48.53 --user root --key %USERPROFILE%\\.mirage-lab\\labkey \
        --cowrie-src \\\\wsl$\\Ubuntu\\home\\<you>\\mirage-lab\\cowrie\\src
"""

from __future__ import annotations

import argparse
import json
import pickle
import shlex
import socket
import sys
from pathlib import Path

import paramiko

HERE = Path(__file__).resolve().parent
MAX_OUTPUT = 256 * 1024

# The tree keeps names, sizes, modes and times only, except for the few files createfs
# embeds. Of those, these hold secrets: their contents are dropped, the entries stay.
SCRUB = ["/etc/shadow", "/etc/gshadow", "/etc/shadow-", "/etc/gshadow-"]

# Small text files whose contents Cowrie serves from honeyfs.
HONEYFS = ["/etc/os-release", "/usr/lib/os-release", "/etc/issue", "/etc/issue.net", "/etc/hostname",
           "/etc/hosts", "/etc/passwd", "/etc/group", "/etc/shells", "/etc/fstab", "/etc/debian_version",
           "/etc/timezone", "/etc/resolv.conf", "/etc/crontab", "/etc/machine-id", "/etc/motd",
           "/etc/ssh/sshd_config", "/etc/ssh/ssh_config", "/etc/login.defs", "/etc/nsswitch.conf",
           "/etc/apt/sources.list", "/etc/profile", "/etc/bash.bashrc", "/etc/adduser.conf",
           "/proc/version", "/proc/cpuinfo", "/proc/meminfo", "/proc/mounts", "/proc/cmdline",
           "/proc/filesystems", "/proc/swaps", "/proc/partitions", "/proc/modules"]


class Host:
    def __init__(self, host: str, port: int, user: str, key: str):
        self.client = paramiko.SSHClient()
        self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        self.client.connect(host, port, user, key_filename=key, timeout=10,
                            allow_agent=False, look_for_keys=False)

    def run(self, command: str, timeout: float = 30) -> tuple[bytes, bytes, int]:
        _, out, err = self.client.exec_command(command, timeout=timeout)
        try:
            o, e = out.read(), err.read()
        except socket.timeout:
            return b"", b"", -1
        return o, e, out.channel.recv_exit_status()

    def argv(self, stage: str) -> list[str] | None:
        """The argument vector bash builds for ``stage`` (globs and ~ expanded)."""
        o, _, code = self.run("set -- " + stage + "; printf '%s\\n' \"$@\"")
        return o.decode(errors="replace").splitlines() if code == 0 else None


def record_commands(h: Host, commands: list[str], rename: dict[str, str]) -> dict:
    replay = {}
    for stage in commands:
        argv = h.argv(stage)
        if not argv:
            print(f"  skip (no argv): {stage}")
            continue
        argv[0] = argv[0].rsplit("/", 1)[-1]
        out, err, code = h.run(stage)
        if code < 0 or len(out) + len(err) > MAX_OUTPUT:
            print(f"  skip (timeout or too long): {stage}")
            continue
        key = "\x1f".join(argv)
        replay[key] = {"stdout": swap(out.decode(errors="replace"), rename),
                       "stderr": swap(err.decode(errors="replace"), rename), "exit": code}
    return replay


def swap(text: str, rename: dict[str, str]) -> str:
    for old, new in rename.items():
        text = text.replace(old, new)
    return text


def record_tree(h: Host, createfs: Path, out: Path) -> None:
    sftp = h.client.open_sftp()
    sftp.put(str(createfs), "/tmp/mirage-createfs.py")
    o, e, code = h.run("python3 /tmp/mirage-createfs.py -l / -o /tmp/mirage-fs.pickle; "
                       "rc=$?; rm -f /tmp/mirage-createfs.py; exit $rc", timeout=600)
    if code != 0:
        sys.exit(f"createfs failed: {e.decode(errors='replace')[-500:]}")
    sftp.get("/tmp/mirage-fs.pickle", str(out))
    h.run("rm -f /tmp/mirage-fs.pickle")
    tree = pickle.loads(out.read_bytes())
    for path in SCRUB:
        _scrub(tree, path)
    out.write_bytes(pickle.dumps(tree))


def _scrub(tree: list, path: str) -> None:
    """Drop the embedded contents of the file at ``path``; keep its entry."""
    node = tree
    for part in [p for p in path.split("/") if p]:
        node = next((c for c in node[7] if c[0] == part), None) if isinstance(node[7], list) else None
        if node is None:
            return
    if node[1] == 2:
        node[7] = []


def shadow_from(passwd: str, days: int) -> str:
    """Shadow entries for every account, locked: "!" for people, "*" for system accounts."""
    lines = []
    for entry in passwd.splitlines():
        f = entry.split(":")
        if len(f) >= 7:
            lock = "!" if f[2].isdigit() and 1000 <= int(f[2]) < 65534 else "*"
            lines.append(f"{f[0]}:{lock}:{days}:0:99999:7:::\n")
    return "".join(lines)


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--host", required=True)
    p.add_argument("--port", type=int, default=22)
    p.add_argument("--user", default="root")
    p.add_argument("--key", required=True)
    p.add_argument("--cowrie-src", required=True, help="Cowrie checkout's src/ directory")
    p.add_argument("--hostname", default="db-03", help="Hostname the decoy uses instead of the twin's")
    p.add_argument("--out", default=str(HERE / "twin"))
    args = p.parse_args()

    out = Path(args.out)
    (out / "honeyfs").mkdir(parents=True, exist_ok=True)
    h = Host(args.host, args.port, args.user, args.key)

    real_name = h.run("hostname")[0].decode().strip()
    # The decoy accepts a password, so its sshd_config must say so.
    rename = {real_name: args.hostname, "PasswordAuthentication no": "PasswordAuthentication yes"}
    identity = {
        "hostname": args.hostname,
        "kernel_version": h.run("uname -r")[0].decode().strip(),
        "kernel_build_string": h.run("uname -v")[0].decode().strip(),
        "hardware_platform": h.run("uname -m")[0].decode().strip(),
        "ssh_version": socket.create_connection((args.host, args.port), 5).recv(256).decode().strip(),
        # The decoy's uptime counts from the twin's boot, so it agrees with the file dates.
        "boot_epoch": int(h.run("echo $(( $(date +%s) - $(cut -d. -f1 /proc/uptime) ))")[0].decode()),
    }
    (out / "identity.json").write_text(json.dumps(identity, indent=2), encoding="utf-8")
    print("identity:", identity)

    for path in HONEYFS:
        data, _, code = h.run(f"cat {shlex.quote(path)}")
        if code == 0:
            dest = out / "honeyfs" / path.lstrip("/")
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(swap(data.decode(errors="replace"), rename).encode())
    print("honeyfs: done")

    # Root can read /etc/shadow on a real host; serve entries with no password hashes in them.
    days = int(h.run("echo $(( $(date +%s) / 86400 ))")[0].decode())
    passwd = (out / "honeyfs" / "etc" / "passwd").read_text(encoding="utf-8")
    (out / "honeyfs" / "etc" / "shadow").write_text(shadow_from(passwd, days), encoding="utf-8")

    commands = [line.strip() for line in (HERE / "commands.txt").read_text(encoding="utf-8").splitlines()
                if line.strip() and not line.startswith("#")]
    replay = record_commands(h, commands, rename)
    (out / "replay.json").write_text(json.dumps(replay, indent=1), encoding="utf-8")
    print(f"replay: {len(replay)} of {len(commands)} commands")

    record_tree(h, Path(args.cowrie_src) / "cowrie" / "scripts" / "createfs.py", out / "fs.pickle")
    print("fs.pickle: done")


if __name__ == "__main__":
    main()
