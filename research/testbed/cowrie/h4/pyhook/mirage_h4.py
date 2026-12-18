"""H4 decoy: Cowrie commands that answer like the real twin host.

Loaded into Cowrie by ``sitecustomize.py`` when ``MIRAGE_TWIN`` names a directory
made by ``record.py``. Three layers, tried in order for each command:

1. Replay: the twin's recorded output for the same argument vector.
1. Replay: the twin's recorded output for the same argument vector. A recorded
   ``ps`` listing is re-dated for the decoy's clock and the visitor's login.
2. Emulation: getconf, the checksum tools, stat and file, computed from the
   decoy's own file tree so answers stay consistent with ``ls`` and ``cat``;
   ``who -b``/``-r`` and ``uptime -s``/``-p`` from the decoy's boot time.
3. Cowrie's own command, if it has one.

It also makes ``ls`` lay out names as coreutils does (columns down then across on
a terminal, one per line into a pipe), prints ``ls -l`` dates the way coreutils does in the C locale,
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
EMULATED = set(SUMS) | {"getconf", "stat", "file", "who", "uptime", "timedatectl", "w", "cat"}
# Programs whose arguments are patterns, not paths: bash would expand an unquoted glob,
# but these are almost always given quoted ones, and Cowrie has lost the quotes.
PATTERN_PROGS = {"find", "grep", "egrep", "fgrep", "awk", "sed", "locate", "expr", "test", "["}
GLOB_CHARS = re.compile(r"[*?\[]")
SIX_MONTHS = 182 * 24 * 3600
DAY = 24 * 3600
# Processes of the recorder's own login in a recorded ps listing; on the decoy they
# belong to the visitor's session, so they started when it logged in.
SESSION_PROCESS = re.compile(r"(sshd: \S+@|-?bash\b|ps\b|(/bin/)?sh -c|sudo\b)")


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


def ps_stamp(start: float, now: float) -> str:
    """procps START/STIME: the time for the last 24 hours, else month and day, else year."""
    t = time.localtime(start)
    if now - start < DAY:
        return time.strftime("%H:%M", t)
    if time.localtime(now).tm_year == t.tm_year:
        return time.strftime("%b%d", t)
    return f"{t.tm_year:>5}"


def ps_restamp(text: str, boot: float, login: float, now: float | None = None) -> str:
    """Re-date a recorded ps listing for the decoy's clock.

    The recording printed ``15:01`` for processes started on the day it was made. Days
    later a real ps prints ``Dec12`` for those, and the visitor's own session processes
    started at login. Both are worked out from the boot time, since every recorded
    process started on or after it.
    """
    now = time.time() if now is None else now
    lines = text.split("\n")
    if not lines:
        return text
    header = lines[0].split()
    col = next((i for i, h in enumerate(header) if h in ("START", "STIME")), None)
    cmd_at = max(lines[0].find("COMMAND"), lines[0].find("CMD"))
    if col is None:
        return text
    b = time.localtime(boot)
    out = [lines[0]]
    for line in lines[1:]:
        fields = list(re.finditer(r"\S+", line))
        if len(fields) <= col or not re.fullmatch(r"\d\d:\d\d", fields[col].group()):
            out.append(line)
            continue
        hh, mm = map(int, fields[col].group().split(":"))
        start = time.mktime((b.tm_year, b.tm_mon, b.tm_mday, hh, mm, 0, 0, 0, -1))
        if start < boot - 60:
            start += DAY
        command = line[cmd_at:] if cmd_at >= 0 else ""
        if start > boot + 300 and SESSION_PROCESS.match(command):
            start = login
        f = fields[col]
        out.append(line[:f.start()] + ps_stamp(start, now) + line[f.end():])
    return "\n".join(out)


def ls_columns(names: list[str], width: int) -> str:
    """coreutils ls -C: names down then across, as many columns as fit the width."""
    if not names:
        return ""
    n = len(names)
    best = (n, [max(map(len, names))])
    for cols in range(min(n, max(1, width // 3)), 1, -1):
        rows = -(-n // cols)
        used = -(-n // rows)
        widths = [max(len(names[c * rows + r]) for r in range(rows) if c * rows + r < n) for c in range(used)]
        if sum(widths) + 2 * (used - 1) < width:
            best = (rows, widths)
            break
    rows, widths = best
    lines = []
    for r in range(rows):
        cells = [(names[c * rows + r], widths[c]) for c in range(len(widths)) if c * rows + r < n]
        lines.append("".join(name.ljust(w + 2) for name, w in cells[:-1]) + cells[-1][0])
    return "".join(f"{line}\n" for line in lines)


def expand_glob(pattern: str, listdir, cwd: str) -> list[str]:
    """bash pathname expansion of one word, sorted, with the word kept when nothing matches.

    ``listdir(path)`` returns the names in an absolute directory, or None if it is not one.
    A leading dot is matched only by a pattern that starts with one, as in bash.
    """
    import fnmatch
    import posixpath

    if not GLOB_CHARS.search(pattern):
        return [pattern]
    absolute = pattern.startswith("/")
    parts = [p for p in pattern.split("/") if p]
    found = [("/" if absolute else "", "/" if absolute else cwd)]  # (shown prefix, real dir)
    for i, part in enumerate(parts):
        last = i == len(parts) - 1
        nxt = []
        for shown, real in found:
            if not GLOB_CHARS.search(part):
                exists = part in (listdir(real) or []) if last else listdir(posixpath.join(real, part)) is not None
                names = [part] if exists else []
            else:
                names = sorted(n for n in (listdir(real) or [])
                               if fnmatch.fnmatchcase(n, part) and (part.startswith(".") or not n.startswith(".")))
            for n in names:
                nxt.append((shown + n if not shown or shown.endswith("/") else f"{shown}/{n}",
                            posixpath.join(real, n)))
        found = nxt
    return [shown for shown, _ in found] or [pattern]


def timedatectl_status(now: float, zone: str) -> str:
    """systemd 252 ``timedatectl`` for a host on UTC with NTP in sync."""
    utc = time.strftime("%a %Y-%m-%d %H:%M:%S", time.gmtime(now))
    return (f"               Local time: {utc} UTC\n"
            f"           Universal time: {utc} UTC\n"
            f"                 RTC time: {utc}\n"
            f"                Time zone: {zone} (UTC, +0000)\n"
            "System clock synchronized: yes\n"
            "              NTP service: active\n"
            "          RTC in local TZ: no\n")


def uptime_pretty(seconds: float) -> str:
    """procps ``uptime -p``."""
    minutes = int(seconds // 60)
    parts = [(minutes // 1440, "day"), (minutes // 60 % 24, "hour"), (minutes % 60, "minute")]
    words = [f"{v} {u}{'' if v == 1 else 's'}" for v, u in parts if v]
    return "up " + (", ".join(words) if words else "0 minutes")


def load_averages(now: float) -> tuple[float, float, float]:
    """1, 5 and 15 minute load of a quiet two-core database host at ``now``.

    Cowrie prints 0.00 for all three, which an auditor reads as a machine that runs nothing.
    A slow daily wave, a busier stretch each hour and a short-term wobble give values that
    change between calls, stay a little apart from each other and never sit at zero.
    """
    import math

    day = 0.14 + 0.06 * math.sin(2 * math.pi * now / 86400)
    hourly = 0.12 * max(0.0, math.sin(2 * math.pi * now / 3600)) ** 4
    wobble = 0.05 * math.sin(now / 47.0) + 0.03 * math.sin(now / 13.0 + 1.3)
    l15 = day + hourly * 0.4
    l5 = day + hourly * 0.8 + wobble * 0.4
    l1 = day + hourly + wobble
    return tuple(round(max(v, 0.01), 2) for v in (l1, l5, l15))


def uptime_line(now: float, up: float, users: int = 1) -> str:
    """procps-ng 4.0 ``uptime`` (the first line of ``w``), in local time."""
    minutes = int(up // 60)
    days, hours, mins = minutes // 1440, minutes // 60 % 24, minutes % 60
    out = time.strftime(" %H:%M:%S up ", time.localtime(now))
    if days:
        out += f"{days} day{'' if days == 1 else 's'}, "
    out += f"{hours:2d}:{mins:02d}, " if hours else f"{mins} min, "
    l1, l5, l15 = load_averages(now)
    return out + f"{users:2d} user{'' if users == 1 else 's'},  load average: {l1:.2f}, {l5:.2f}, {l15:.2f}"


def proc_loadavg(now: float, last_pid: int) -> str:
    l1, l5, l15 = load_averages(now)
    return f"{l1:.2f} {l5:.2f} {l15:.2f} 1/{118 + int(now) % 7} {last_pid}\n"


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
            out = hit["stdout"]
            if self.prog == "ps":
                out = ps_restamp(out, self._boot(), self.protocol.logintime)
            elif self.prog == "ls" and out and stdout_is_tty(self) and not _ls_listing(args):
                # Recorded without a terminal (one name per line); a terminal gets columns.
                out = ls_columns(out.splitlines(), _width(self))
            self.write(out)
            if hit["stderr"]:
                self.errorWrite(hit["stderr"])
            self.exit(hit["exit"])
            return
        emulate = self.emulate_sum if self.prog in SUMS else getattr(self, f"emulate_{self.prog}", None)
        if emulate is not None:
            status = emulate(args)
            if status is not None:
                self.exit(status)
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

    def emulate_who(self, args: list[str]) -> int | None:
        """who -b and -r from the decoy's boot time; anything else is Cowrie's who."""
        flags = "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("--"))
        flags += "b" if "--boot" in args else ""
        flags += "r" if "--runlevel" in args else ""
        if not flags or set(flags) - {"b", "r"}:
            return None
        stamp = time.strftime("%Y-%m-%d %H:%M", time.localtime(self._boot()))
        if "b" in flags:
            self.write(f"         system boot  {stamp}\n")
        if "r" in flags:
            self.write(f"         run-level 5  {stamp}\n")
        return 0

    def emulate_uptime(self, args: list[str]) -> int | None:
        """uptime -s and -p; plain uptime is Cowrie's, which already uses the boot offset."""
        if any(a in ("-s", "--since") for a in args):
            self.write(time.strftime("%Y-%m-%d %H:%M:%S\n", time.localtime(self._boot())))
            return 0
        if any(a in ("-p", "--pretty") for a in args):
            self.write(uptime_pretty(time.time() - self._boot()) + "\n")
            return 0
        if args:
            return None
        self.write(uptime_line(time.time(), self.protocol.uptime()) + "\n")
        return 0

    def emulate_w(self, args: list[str]) -> int | None:
        """procps-ng ``w`` with this session as the only user."""
        flags = "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("--"))
        if set(flags) - {"h", "i", "f"} or any(not a.startswith("-") for a in args):
            return None
        now = time.time()
        if "h" not in flags:
            self.write(uptime_line(now, self.protocol.uptime()) + "\n")
            self.write("USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU  WHAT\n")
        login = time.strftime("%H:%M", time.localtime(getattr(self.protocol, "logintime", now)))
        host = str(getattr(self.protocol, "clientIP", "") or "-")
        name = getattr(getattr(self.protocol, "user", None), "username", None) or "root"
        name = name.decode() if isinstance(name, bytes) else name
        self.write(f"{name:<8} pts/0    {host:<16} {login}    "
                   "0.00s  0.02s  0.00s w\n")
        return 0

    def emulate_cat(self, args: list[str]) -> int | None:
        """/proc/loadavg, which the recording lacks; any other cat is Cowrie's."""
        if args != ["/proc/loadavg"]:
            return None
        self.write(proc_loadavg(time.time(), 4000 + int(time.time() - self._boot()) // 90))
        return 0

    def emulate_timedatectl(self, args: list[str]) -> int | None:
        if args and args != ["status"]:
            return None
        try:
            zone = self.fs.file_contents("/etc/timezone").decode().strip() or "Etc/UTC"
        except Exception:
            zone = "Etc/UTC"
        self.write(timedatectl_status(time.time(), zone))
        return 0

    def _boot(self) -> float:
        return time.time() - self.protocol.uptime()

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

    def do_ls_normal(self, path: str, name: str) -> None:
        """Columns down then across on a terminal; one name per line into a pipe or file."""
        files = self.get_dir_files(path, name)
        if not files:
            return
        names = [x[fs.A_NAME] for x in files]
        if stdout_is_tty(self):
            self.write(ls_columns(names, _width(self)))
        else:
            self.write("".join(f"{n}\n" for n in names))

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


def stdout_is_tty(cmd) -> bool:
    """True when the command's stdout is the visitor's terminal: not a pipe, a file or an exec channel."""
    from cowrie.shell.pipe import FD_TERMINAL
    from cowrie.shell.protocol import HoneyPotExecProtocol

    if isinstance(cmd.protocol, HoneyPotExecProtocol):
        return False
    targets = getattr(cmd.pp, "targets", None)
    if targets is None:
        return True
    target = targets.get(1)
    return bool(target) and target[0] == FD_TERMINAL


def _width(cmd) -> int:
    try:
        return int(cmd.protocol.user.windowSize[1]) or 80
    except (AttributeError, IndexError, TypeError, ValueError):
        return 80


def _ls_listing(args: list[str]) -> bool:
    """ls flags that print one entry per line whatever stdout is."""
    flags = "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("--"))
    return bool(set(flags) & set("l1gno"))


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
    patch_globbing()
    patch_session_layer()
    return len(added)


def patch_globbing() -> None:
    """Expand unquoted globs as bash does. Cowrie's parser leaves this to each command,
    and most (ls, cat, head ...) never do it, so ``ls /etc/ssh/ssh_host_*`` found nothing."""
    import posixpath

    init = HoneyPotCommand.__init__

    def __init__(self, protocol, *args):
        init(self, protocol, *args)
        prog = posixpath.basename(getattr(getattr(self, "pp", None), "argv0", None) or "")
        if prog in PATTERN_PROGS or not any(GLOB_CHARS.search(a) for a in self.args):
            return

        def listdir(path: str):
            try:
                return self.fs.listdir(path) if self.fs.isdir(path) else None
            except Exception:
                return None

        cwd = getattr(self, "cwd", "/")
        self.args = [w for a in self.args for w in
                     (expand_glob(a, listdir, cwd) if not a.startswith("-") else [a])]

    HoneyPotCommand.__init__ = __init__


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
