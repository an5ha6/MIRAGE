"""H4 decoy: Cowrie commands that answer like the real twin host.

Loaded into Cowrie by ``sitecustomize.py`` when ``MIRAGE_TWIN`` names a directory
made by ``record.py``. Three layers, tried in order for each command:

1. Replay: the twin's recorded output for the same argument vector.
2. Emulation: getconf, the checksum tools, stat and file, computed from the
   decoy's own file tree so answers stay consistent with ``ls`` and ``cat``.
3. Cowrie's own command, if it has one.

It also makes ``ls -l`` print dates the way coreutils does in the C locale,
expands ``~`` for echo, and lets other system programs run silently instead of
failing with "Exec format error". Every change is in this file; Cowrie itself is untouched.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat as st
import time
import zlib
from pathlib import Path

from cowrie.shell import fs
from cowrie.shell.command import HoneyPotCommand

PATH_DIRS = ("/usr/bin", "/bin", "/usr/sbin", "/sbin")
SUMS = {"md5sum": "md5", "sha1sum": "sha1", "sha256sum": "sha256", "sha512sum": "sha512"}
EMULATED = set(SUMS) | {"getconf", "stat", "file"}
SIX_MONTHS = 182 * 24 * 3600


def load(twin: Path) -> dict:
    return json.loads((twin / "replay.json").read_text(encoding="utf-8"))


# Inode numbers the twin printed (ls -i, stat), so emulated answers repeat them.
KNOWN_INODES: dict[str, int] = {}


def inode(path: str) -> int:
    """The twin's inode for ``path`` if it was recorded, else a stable, plausible one."""
    return KNOWN_INODES.get(path) or 131072 + zlib.crc32(path.encode()) % 3_900_000


def _learn_inodes(replay: dict) -> None:
    for key, hit in replay.items():
        argv = key.split("\x1f")
        if argv[0] == "ls" and any(a.startswith("-") and "i" in a and "l" not in a for a in argv[1:]):
            for m in re.finditer(r"^\s*(\d+) (/\S+)$", hit["stdout"], re.M):
                KNOWN_INODES[m.group(2)] = int(m.group(1))
        elif argv[0] == "stat":
            for m in re.finditer(r"File: (/\S+)\n.*?Inode: (\d+)", hit["stdout"], re.S):
                KNOWN_INODES[m.group(1)] = int(m.group(2))


def ls_date(mtime: float, now: float | None = None) -> str:
    """coreutils ls -l date in the C locale: time for recent files, year for old ones."""
    now = time.time() if now is None else now
    t = time.localtime(mtime)
    day = f"{time.strftime('%b', t)} {t.tm_mday:>2}"
    return f"{day} {time.strftime('%H:%M', t)}" if abs(now - mtime) < SIX_MONTHS else f"{day}  {t.tm_year}"


def make_commands(replay: dict, original: dict) -> dict:
    """Command classes for every replayed or emulated program, keyed as Cowrie keys them."""
    getconf_table = _getconf_table(replay)
    _learn_inodes(replay)
    programs = {key.split("\x1f", 1)[0] for key in replay} | EMULATED
    out: dict = {}
    for prog in sorted(programs):
        base = original.get(prog, HoneyPotCommand)
        name = "Command_h4_" + re.sub(r"\W", "_", prog)
        cls = type(name, (_Twin, base),
                   {"prog": prog, "replay": replay, "getconf_table": getconf_table,
                    "has_original": prog in original})
        out[prog] = cls
        for d in PATH_DIRS:
            out[f"{d}/{prog}"] = cls
    out["ls"] = out["/bin/ls"] = out["/usr/bin/ls"] = type(
        "Command_h4_ls", (_LsDates, out.get("ls", original["ls"])), {})
    return out


class _Twin(HoneyPotCommand):
    prog: str
    replay: dict
    getconf_table: dict
    has_original: bool

    def start(self):
        args = [self._tilde(a) for a in self.args]
        hit = self.replay.get("\x1f".join([self.prog, *args]))
        if hit is not None and self.prog in SUMS and self._all_have_contents(args):
            # The decoy holds these files' bytes (some differ from the twin's, like the
            # hostname), so hash what cat would show rather than the recording.
            hit = None
        if hit is not None:
            self.write(hit["stdout"])
            if hit["stderr"]:
                self.errorWrite(hit["stderr"])
            self.exit(hit["exit"])
            return
        emulate = self.emulate_sum if self.prog in SUMS else getattr(self, f"emulate_{self.prog}", None)
        if emulate is not None:
            self.exit(emulate(args))
            return
        if self.has_original:
            self.args = args
            return super().start()
        # Recorded program, unrecorded arguments, nothing to fall back on: answer as a
        # program that ran and found nothing to say, not as an unrunnable binary.
        self.exit(0)

    def _all_have_contents(self, args: list[str]) -> bool:
        files = [a for a in args if not a.startswith("-")]
        nodes = [self.fs.getfile(self._path(a)) for a in files]
        return bool(files) and all(n is not None and (n[fs.A_REALFILE] or isinstance(n[fs.A_CONTENTS], bytes))
                                   for n in nodes)

    def _tilde(self, arg: str) -> str:
        home = self.user.get("home") or ("/root" if self.user.get("uid") == 0 else "/")
        return home + arg[1:] if arg == "~" or arg.startswith("~/") else arg

    def _path(self, arg: str) -> str:
        return self.fs.resolve_path(arg, self.cwd)

    # --- emulators: each returns an exit status ---

    def emulate_getconf(self, args: list[str]) -> int:
        if not args:
            self.errorWrite("Usage: getconf [-v specification] variable_name [pathname]\n")
            return 1
        if args[0] == "-a":
            self.write("".join(f"{k:<35}{v}\n" for k, v in self.getconf_table.items()))
            return 0
        if args[0] in self.getconf_table:
            self.write(self.getconf_table[args[0]] + "\n")
            return 0
        self.errorWrite(f"getconf: Unrecognized variable '{args[0]}'\n")
        return 1

    def emulate_sum(self, args: list[str]) -> int:
        algo, status = SUMS[self.prog], 0
        for arg in [a for a in args if not a.startswith("-")] or ["-"]:
            if arg == "-":
                data = self.input_data or b""
            else:
                node = self.fs.getfile(self._path(arg))
                if node is None:
                    self.errorWrite(f"{self.prog}: {arg}: No such file or directory\n")
                    status = 1
                    continue
                if node[fs.A_TYPE] == fs.T_DIR:
                    self.errorWrite(f"{self.prog}: {arg}: Is a directory\n")
                    status = 1
                    continue
                data = self._bytes(self._path(arg), node)
            self.write(f"{hashlib.new(algo, data).hexdigest()}  {arg}\n")
        return status

    def emulate_stat(self, args: list[str]) -> int:
        fmt, paths, follow, status = None, [], False, 0
        it = iter(args)
        for a in it:
            if a in ("-c", "--format"):
                fmt = next(it, "")
            elif a.startswith("--format="):
                fmt = a.split("=", 1)[1]
            elif a.startswith("-c") and len(a) > 2:
                fmt = a[2:]
            elif a in ("-L", "--dereference"):
                follow = True
            elif not a.startswith("-"):
                paths.append(a)
        if not paths:
            self.errorWrite("stat: missing operand\nTry 'stat --help' for more information.\n")
            return 1
        for arg in paths:
            path = self._path(arg)
            node = self.fs.getfile(path, follow_symlinks=follow)
            if node is None:
                self.errorWrite(f"stat: cannot statx '{arg}': No such file or directory\n")
                status = 1
                continue
            self.write(self._stat_line(arg, path, node, fmt))
        return status

    def emulate_file(self, args: list[str]) -> int:
        for arg in [a for a in args if not a.startswith("-")]:
            path = self._path(arg)
            node = self.fs.getfile(path, follow_symlinks=False)
            self.write(f"{arg}: {self._file_kind(path, node)}\n")
        return 0

    # --- helpers ---

    def _bytes(self, path: str, node: list) -> bytes:
        if node[fs.A_REALFILE] or isinstance(node[fs.A_CONTENTS], bytes):
            try:
                return self.fs.file_contents(path)
            except Exception:
                pass
        # No contents in the decoy: derive stable bytes so the same file always hashes alike.
        return hashlib.sha512(f"{path}:{node[fs.A_SIZE]}".encode()).digest() * 4

    def _file_kind(self, path: str, node: list | None) -> str:
        if node is None:
            return f"cannot open `{path}' (No such file or directory)"
        kind = node[fs.A_TYPE]
        if kind == fs.T_DIR:
            return "directory"
        if kind == fs.T_LINK:
            return f"symbolic link to {node[fs.A_TARGET]}"
        if node[fs.A_SIZE] == 0:
            return "empty"
        build = hashlib.sha1(path.encode()).hexdigest()
        if re.search(r"/lib[^/]*/.*\.so(\.|$)", path):
            return (f"ELF 64-bit LSB shared object, x86-64, version 1 (SYSV), dynamically linked, "
                    f"BuildID[sha1]={build}, stripped")
        if node[fs.A_MODE] & 0o111 and path.rsplit("/", 1)[0] in PATH_DIRS:
            return (f"ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, "
                    f"interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]={build}, for GNU/Linux "
                    f"3.2.0, stripped")
        data = self._bytes(path, node)[:4096]
        if data and all(32 <= b < 127 or b in (9, 10, 13) for b in data):
            return "ASCII text"
        return "data"

    def _stat_line(self, arg: str, path: str, node: list, fmt: str | None) -> str:
        mode, size = node[fs.A_MODE], node[fs.A_SIZE]
        kind = {fs.T_DIR: "directory", fs.T_LINK: "symbolic link"}.get(
            node[fs.A_TYPE], "regular empty file" if size == 0 else "regular file")
        uid, gid = node[fs.A_UID], node[fs.A_GID]
        user, group = self._name("/etc/passwd", uid), self._name("/etc/group", gid)
        stamp = time.strftime("%Y-%m-%d %H:%M:%S.000000000 %z", time.localtime(node[fs.A_CTIME]))
        perms = st.filemode(mode if node[fs.A_TYPE] != fs.T_LINK else (mode & 0o7777) | st.S_IFLNK)
        ino, blocks = inode(path), (size + 511) // 512 // 8 * 8
        if fmt is not None:
            table = {"n": arg, "N": f"'{arg}'", "s": str(size), "i": str(ino), "u": str(uid), "g": str(gid),
                     "U": user, "G": group, "a": f"{mode & 0o7777:o}", "A": perms, "F": kind,
                     "y": stamp, "Y": str(int(node[fs.A_CTIME])), "h": "2" if kind == "directory" else "1",
                     "b": str(blocks), "B": "512", "o": "4096", "%": "%"}
            return re.sub(r"%(.)", lambda m: table.get(m.group(1), m.group(0)), fmt) + "\n"
        return (f"  File: {arg}\n  Size: {size:<15} Blocks: {blocks:<10} IO Block: 4096   {kind}\n"
                f"Device: 8,1\tInode: {ino:<11} Links: {2 if kind == 'directory' else 1}\n"
                f"Access: ({mode & 0o7777:04o}/{perms})  Uid: ({uid:>5}/{user:>8})   Gid: ({gid:>5}/{group:>8})\n"
                f"Access: {stamp}\nModify: {stamp}\nChange: {stamp}\n Birth: {stamp}\n")

    def _name(self, table: str, ident: int) -> str:
        try:
            for line in self.fs.file_contents(table).decode(errors="replace").splitlines():
                parts = line.split(":")
                if len(parts) > 2 and parts[2] == str(ident):
                    return parts[0]
        except Exception:
            pass
        return str(ident)


class _LsDates(HoneyPotCommand):
    """Make Cowrie's ls look like coreutils ls for listings the twin recording lacks.

    Cowrie prints ``2026-05-04 14:44``, a link count of 1 for directories, no
    ``total`` line, and ignores ``-i``. coreutils (C locale) prints ``May  4 14:44``,
    real link counts, a ``total`` of 1K blocks, and inode numbers.
    """

    _ISO = re.compile(r"(\d{4})-(\d\d)-(\d\d) (\d\d):(\d\d)")
    _buf: list | None = None

    def write(self, data: str) -> None:
        def fix(m: re.Match) -> str:
            return ls_date(time.mktime(time.strptime(m.group(0), "%Y-%m-%d %H:%M")))
        data = self._ISO.sub(fix, data)
        if self._buf is not None:
            self._buf.append(data)
        else:
            super().write(data)

    def call(self) -> None:
        flags = "".join(a[1:] for a in self.args if a.startswith("-") and not a.startswith("--"))
        paths = [a for a in self.args if not a.startswith("-")]
        if flags and set(flags) <= {"i", "1"}:
            self._inodes(paths or ["."])
            return
        if "l" not in flags:
            super().call()
            return
        self._buf = []
        try:
            super().call()
        finally:
            text, self._buf = "".join(self._buf), None
        single = len(paths) <= 1 and self.fs.isdir(self.fs.resolve_path((paths or ["."])[0], self.cwd))
        base = self.fs.resolve_path((paths or ["."])[0], self.cwd)
        rows, total = [], 0
        for line in text.splitlines():
            parts = line.split(None, 8)
            if len(parts) >= 9 and parts[0][:1] in "-dlcbps" and parts[1] == "1":
                perms, links, rest = line.split(" ", 2)
                size = int(parts[4]) if parts[4].isdigit() else 0
                total += -(-size // 4096) * 4 if perms[0] in "-d" else 0
                if perms[0] == "d":
                    name = parts[8]
                    target = base if name == "." else base.rsplit("/", 1)[0] or "/" if name == ".." else \
                        (f"{base.rstrip('/')}/{name}" if single else self.fs.resolve_path(name, self.cwd))
                    links = str(self._links(target))
                rows.append((perms, links, rest))
            else:
                rows.append((line, None, None))
        width = max((len(r[1]) for r in rows if r[1] is not None), default=1)
        lines = [r[0] if r[1] is None else f"{r[0]} {r[1].rjust(width)} {r[2]}" for r in rows]
        if single and lines:
            lines.insert(0, f"total {total}")
        super().write("".join(f"{line}\n" for line in lines))

    def _links(self, path: str) -> int:
        node = self.fs.getfile(path)
        if node is None or not isinstance(node[fs.A_CONTENTS], list):
            return 2
        return 2 + sum(1 for c in node[fs.A_CONTENTS] if c[fs.A_TYPE] == fs.T_DIR)

    def _inodes(self, paths: list[str]) -> None:
        for arg in paths:
            path = self.fs.resolve_path(arg, self.cwd)
            node = self.fs.getfile(path)
            if node is None:
                self.errorWrite(f"ls: cannot access '{arg}': No such file or directory\n")
                self.exit_code = 2
            elif node[fs.A_TYPE] == fs.T_DIR:
                names = sorted(c[fs.A_NAME] for c in node[fs.A_CONTENTS] if not c[fs.A_NAME].startswith("."))
                super().write("".join(f"{inode(f'{path.rstrip(chr(47))}/{n}')} {n}\n" for n in names))
            else:
                super().write(f"{inode(path)} {arg}\n")


def _getconf_table(replay: dict) -> dict:
    """The twin's ``getconf -a`` output as name -> value."""
    hit = replay.get("getconf\x1f-a")
    table: dict = {}
    for line in (hit or {}).get("stdout", "").splitlines():
        parts = line.split(None, 1)
        if parts:
            table[parts[0]] = parts[1].strip() if len(parts) > 1 else ""
    return table


class _QuietBinary(HoneyPotCommand):
    """A system program with no recording or emulation: it runs and prints nothing."""

    def call(self) -> None:
        pass


def install(protocol_module) -> int:
    """Add the H4 commands to Cowrie's command table. Returns how many names were added."""
    twin = Path(os.environ["MIRAGE_TWIN"])
    base = protocol_module.HoneyPotBaseProtocol
    commands = base.commands
    added = make_commands(load(twin), dict(commands))
    commands.update(added)

    # Cowrie runs any other file found on PATH as a script and answers "Exec format error"
    # for a binary, which no real system prints for its own programs.
    script = base.scriptcmd

    def scriptcmd(self, path: str, name: str):
        if path.rsplit("/", 1)[0] in PATH_DIRS:
            return _QuietBinary
        return script(self, path, name)

    base.scriptcmd = scriptcmd
    patch_session_layer()
    return len(added)


def patch_session_layer() -> None:
    """Fix tells below the shell: SSH host key algorithms, exec replies, $PPID, TMOUT."""
    from twisted.internet import reactor

    from cowrie.shell import honeypot, session
    from cowrie.ssh import factory

    # OpenSSH 9.2 signs host keys with rsa-sha2-512/256 and no longer offers SHA-1 ssh-rsa.
    build = factory.CowrieSSHFactory.buildProtocol

    def buildProtocol(self, addr):
        t = build(self, addr)
        keys = []
        for k in t.supportedPublicKeys:
            keys += [b"rsa-sha2-512", b"rsa-sha2-256"] if k == b"ssh-rsa" else [k]
        t.supportedPublicKeys = keys
        return t

    factory.CowrieSSHFactory.buildProtocol = buildProtocol

    # Cowrie ran an exec request inside the request handler and closed the channel before
    # the reply went out, so clients never saw CHANNEL_SUCCESS. Start it one tick later.
    exec_command = session.SSHSessionForCowrieUser.execCommand

    def execCommand(self, processprotocol, cmd):
        reactor.callLater(0, exec_command, self, processprotocol, cmd)

    session.SSHSessionForCowrieUser.execCommand = execCommand

    # bash sets PPID; Cowrie tracks the parent pid but never exposed it.
    get_variable = honeypot.HoneyPotShell.get_variable

    def get_variable_ppid(self, name: str):
        value = get_variable(self, name)
        return str(self.ppid) if value is None and name == "PPID" else value

    honeypot.HoneyPotShell.get_variable = get_variable_ppid

    # The environment sshd and PAM give a Debian 12 login: no TMOUT or exported UID,
    # but LANG, MAIL and the SSH_* variables.
    init = session.SSHSessionForCowrieUser.__init__

    def __init__(self, *args, **kwargs):
        init(self, *args, **kwargs)
        env = self.environ
        env.pop("TMOUT", None)
        env.pop("UID", None)
        env["LANG"] = "C.UTF-8"
        env["MAIL"] = f"/var/mail/{self.username}"
        try:
            t = self.avatar.conn.transport.transport
            peer, here = t.getPeer(), t.getHost()
            env["SSH_CLIENT"] = f"{peer.host} {peer.port} {here.port}"
            env["SSH_CONNECTION"] = f"{peer.host} {peer.port} {here.host} {here.port}"
        except AttributeError:
            pass

    session.SSHSessionForCowrieUser.__init__ = __init__
