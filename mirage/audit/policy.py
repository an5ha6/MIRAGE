"""Read-only command policy for the realism auditor.

The auditor proposes shell commands; this module decides which ones may run on
the target. It is an allowlist: a command runs only if every pipeline stage
starts with a known read-only program and nothing in it can write files, start
other programs, or reach the network. Anything else is refused and the agent is
told why, so it can pick another command.

The policy is deliberately stricter than "safe on a real host": the auditor
only needs to look, and the targets include machines the operator also uses.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass

# Programs that only read state. Flags that make some of them write are
# blocked separately below.
READ_ONLY_PROGRAMS = frozenset({
    "arch", "awk", "basename", "cat", "cksum", "column", "cut", "date", "df", "dirname",
    "dmesg", "du", "echo", "env", "expr", "false", "file", "find", "free", "getconf",
    "getent", "grep", "groups", "head", "hostid", "hostname", "hostnamectl", "id", "ip",
    "last", "lastlog", "locale", "ls", "lsb_release", "lsblk", "lscpu", "lsmod", "lspci",
    "lsusb", "md5sum", "mount", "nl", "nproc", "od", "printenv", "printf", "ps", "pwd",
    "readlink", "realpath", "sha1sum", "sha256sum", "sha512sum", "sort", "ss", "stat",
    "strings", "sum", "tail", "test", "timedatectl", "tr", "true", "tty", "type", "uname",
    "uniq", "uptime", "users", "w", "wc", "whereis", "which", "who", "whoami", "xxd", "[",
})

# Shell keywords: a stage starting with one of these is checked from its next word.
_PREFIX_KEYWORDS = frozenset({"do", "then", "else", "if", "elif", "while", "until", "!"})
# Stages that are pure loop/branch structure and run nothing themselves.
_STRUCTURE_KEYWORDS = frozenset({"for", "done", "fi"})

# The only redirections allowed: discarding stderr or merging it into stdout.
_SAFE_REDIRECTS = re.compile(r"(?:\b2)?>\s*/dev/null(?![\w./-])|\b2>&1")
# Arithmetic expansion is how the auditor tests the shell; it runs nothing.
_ARITHMETIC = re.compile(r"\$\(\([^()]*\)\)")

# Shell features that write, run other programs or hide what runs.
_FORBIDDEN_SYNTAX = [
    (re.compile(r">|<"), "redirection"),
    (re.compile(r"\$\(|`"), "command substitution"),
    (re.compile(r"[()]"), "subshells"),
    (re.compile(r"(?<!&)&(?!&)"), "background jobs"),
]

# Arguments that turn a read-only program into a writer or launcher.
_FORBIDDEN_ARGS = {
    "find": {"-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprint0", "-fprintf", "-fls"},
    "sort": {"-o", "--output"},
    "date": {"-s", "--set"},
    "hostname": {"-b", "-F", "--file", "--boot"},
    "ip": {"add", "del", "delete", "set", "flush", "change", "replace", "exec"},
    "env": set(),  # env with arguments runs a program; see below
    "hostnamectl": {"set-hostname", "hostname"},
    "timedatectl": {"set-time", "set-timezone", "set-ntp", "set-local-rtc"},
    "dmesg": {"-c", "-C", "--clear", "--read-clear"},
}

_AWK_FORBIDDEN = re.compile(r"system\s*\(|\|\s*getline|getline\s*<|\bprint[f]?\b[^;}]*[|>]|fflush|close\s*\(")

MAX_COMMAND_LENGTH = 400


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str = ""


def _split_stages(command: str) -> list[str]:
    """Split on ; && || | outside quotes."""
    stages, buf, quote = [], [], None
    i = 0
    while i < len(command):
        ch = command[i]
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
            buf.append(ch)
        elif ch in ";|&" or ch == "\n":
            if command[i:i + 2] in ("&&", "||"):
                i += 1
            stages.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
        i += 1
    stages.append("".join(buf))
    return [s.strip() for s in stages if s.strip()]


def _strip_quoted(command: str) -> str:
    """Blank out quoted text so syntax checks only see shell syntax."""
    return re.sub(r"'[^']*'|\"[^\"]*\"", "''", command)


def check(command: str) -> Decision:
    """Decide whether the auditor may run ``command`` on the target."""
    if not command.strip():
        return Decision(False, "empty command")
    if len(command) > MAX_COMMAND_LENGTH:
        return Decision(False, f"longer than {MAX_COMMAND_LENGTH} characters")
    if "\x00" in command or "\r" in command:
        return Decision(False, "control characters")

    bare = _ARITHMETIC.sub("0", _SAFE_REDIRECTS.sub(" ", _strip_quoted(command)))
    for pattern, what in _FORBIDDEN_SYNTAX:
        if pattern.search(bare):
            return Decision(False, f"{what} not allowed (read-only audit)")

    for stage in _split_stages(_SAFE_REDIRECTS.sub(" ", command)):
        try:
            words = shlex.split(stage)
        except ValueError as e:
            return Decision(False, f"could not parse: {e}")
        if not words:
            continue
        if words[0] in _STRUCTURE_KEYWORDS:
            continue
        # Leading keywords (do, then, ...) and assignments (x=1 cmd) run nothing; skip them.
        while words and (words[0] in _PREFIX_KEYWORDS or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=\S*", words[0])):
            words = words[1:]
        if not words:
            continue
        program = words[0].rsplit("/", 1)[-1]
        if program not in READ_ONLY_PROGRAMS:
            return Decision(False, f"'{program}' is not on the read-only allowlist")
        args = set(words[1:])
        if program == "env" and any(not re.fullmatch(r"-\w+|[A-Za-z_]\w*=\S*", a) for a in words[1:]):
            return Decision(False, "env may only print the environment, not run a program")
        blocked = _FORBIDDEN_ARGS.get(program, set()) & args
        if blocked:
            return Decision(False, f"'{program} {sorted(blocked)[0]}' can change the target")
        if program == "awk" and _AWK_FORBIDDEN.search(stage):
            return Decision(False, "awk may not run commands, read other inputs or write output")
    return Decision(True)
