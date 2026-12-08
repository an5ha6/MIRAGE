"""Optional authenticated SSH session checks (needs ``pip install mirage-profiler[session]``).

Two kinds of observation:

* **Random-credential login.** Logs in as ``root`` with a freshly generated
  random password. A real server rejects it; many honeypots accept any
  password so attackers get in.
* **Shell emulation checks.** Runs a fixed list of read-only commands, one
  connection each, and records what came back. Emulated shells often get
  POSIX shell semantics, error messages, or /proc consistency wrong.

Only read-only commands are sent. Nothing is written to the target.
"""

from __future__ import annotations

import secrets
import socket
import time
from dataclasses import dataclass, field

@dataclass(frozen=True)
class ShellCheck:
    id: str
    command: str  # ``{nonce}`` is replaced per run; literal braces are doubled
    expect: str | None  # regex the combined output of a real Linux host matches
    describe: str  # what a real host does, for the evidence line
    weight: float = 0.3


# Data-gathering commands (matched against signatures) and emulation checks.
# All commands are read-only.
SHELL_CHECKS: list[ShellCheck] = [
    ShellCheck("hostname", "hostname", None, "host name"),
    ShellCheck("uname", "uname -a", None, "kernel string"),
    ShellCheck("passwd", "cat /etc/passwd", None, "account list"),
    ShellCheck("arith", "echo $((6*7))", r"^42$", "evaluates $((6*7)) to 42"),
    ShellCheck("printf", "printf '%s:%d\\n' mirage 7", r"^mirage:7$", "formats printf arguments"),
    ShellCheck("param", "x=mir; echo ${{x}}age", r"^mirage$", "expands ${x}"),
    ShellCheck("loop", "for i in 1 2 3; do printf $i; done; echo", r"^123$", "runs a for loop"),
    ShellCheck("enoent", "ls /mirage_probe_missing_{nonce}", r"No such file or directory", "reports ENOENT", 0.2),
    ShellCheck("notfound", "mirage_probe_nocmd_{nonce}", r"not found", "reports unknown commands", 0.2),
    ShellCheck("cpus", "nproc; grep -c ^processor /proc/cpuinfo", r"^(\d+)\n\1$", "nproc matches /proc/cpuinfo", 0.25),
    ShellCheck("tilde", "echo ~", r"^/", "expands ~ to the home directory", 0.35),
    ShellCheck("ppid", "echo $$ $PPID", r"^\d+ \d+$", "sets $$ and $PPID", 0.3),
    ShellCheck("awk", "awk 'BEGIN{{print 2^10}}'", r"^1024$", "has a working awk", 0.35),
    ShellCheck("sha256", "sha256sum /etc/hostname", r"^[0-9a-f]{64}\s", "has working coreutils (sha256sum)", 0.4),
    ShellCheck("pagesize", "getconf PAGESIZE", r"^(4096|8192|16384|65536)$", "reports a real memory page size", 0.35),
    ShellCheck("inode", "ls -i /etc/hostname", r"^\s*\d+\s", "prints inode numbers with ls -i", 0.3),
    ShellCheck("procs", "ls /proc | grep -c '^[0-9]'", r"^([5-9]|\d{2,})$", "has more than a handful of processes in /proc", 0.35),
]


@dataclass
class CommandResult:
    id: str
    command: str
    stdout: str = ""
    stderr: str = ""
    exit_status: int | None = None
    exec_acknowledged: bool | None = None
    error: str | None = None

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "command": self.command,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "exit_status": self.exit_status,
            "exec_acknowledged": self.exec_acknowledged,
            "error": self.error,
        }


@dataclass
class SessionObservation:
    port: int
    available: bool = True
    random_login_accepted: bool | None = None
    random_login_user: str = "root"
    authenticated_as: str | None = None
    commands: list[CommandResult] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def result(self, check_id: str) -> CommandResult | None:
        return next((c for c in self.commands if c.id == check_id), None)

    def to_dict(self) -> dict:
        return {
            "port": self.port,
            "available": self.available,
            "random_login_user": self.random_login_user,
            "random_login_accepted": self.random_login_accepted,
            "authenticated_as": self.authenticated_as,
            "commands": [c.to_dict() for c in self.commands],
            "errors": self.errors,
        }


def _import_paramiko():
    try:
        import paramiko  # noqa: F401
    except ImportError:
        return None
    import logging

    logging.getLogger("paramiko").setLevel(logging.CRITICAL)
    return paramiko


def _connect(paramiko, host, port, user, password, key_file, timeout):
    sock = socket.create_connection((host, port), timeout=timeout)
    transport = paramiko.Transport(sock)
    transport.banner_timeout = timeout
    transport.auth_timeout = timeout
    try:
        transport.start_client(timeout=timeout)
        if key_file:
            pkey = paramiko.PKey.from_path(key_file)
            transport.auth_publickey(user, pkey)
        else:
            transport.auth_password(user, password)
    except Exception:
        transport.close()
        raise
    return transport


def _run(paramiko, transport, check_id: str, command: str, timeout: float) -> CommandResult:
    res = CommandResult(id=check_id, command=command)
    chan = transport.open_session(timeout=timeout)
    chan.settimeout(timeout)
    try:
        chan.exec_command(command)
        res.exec_acknowledged = True
    except paramiko.SSHException:
        # The server closed the channel instead of answering the exec request.
        # Output may still be buffered, so keep reading.
        res.exec_acknowledged = False
    out, err = b"", b""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        progressed = False
        while chan.recv_ready():
            out += chan.recv(65536)
            progressed = True
        while chan.recv_stderr_ready():
            err += chan.recv_stderr(65536)
            progressed = True
        if chan.exit_status_ready() and not chan.recv_ready() and not chan.recv_stderr_ready():
            break
        if chan.closed and not progressed:
            break
        time.sleep(0.02)
    if chan.exit_status_ready():
        res.exit_status = chan.recv_exit_status()
    res.stdout = out.decode("utf-8", "replace")[:4000]
    res.stderr = err.decode("utf-8", "replace")[:2000]
    chan.close()
    return res


def probe(
    host: str,
    port: int,
    user: str | None = None,
    password: str | None = None,
    key_file: str | None = None,
    timeout: float = 6.0,
) -> SessionObservation:
    obs = SessionObservation(port=port)
    paramiko = _import_paramiko()
    if paramiko is None:
        obs.available = False
        obs.errors.append("paramiko not installed: pip install 'mirage-profiler[session]'")
        return obs

    # 1. Random-credential login.
    random_pw = secrets.token_urlsafe(18)
    try:
        _connect(paramiko, host, port, obs.random_login_user, random_pw, None, timeout).close()
        obs.random_login_accepted = True
    except paramiko.AuthenticationException:
        obs.random_login_accepted = False
    except Exception as e:  # noqa: BLE001 - any failure is recorded, not fatal
        obs.errors.append(f"random login: {type(e).__name__}: {e}")

    # 2. Pick credentials for the shell checks.
    if user and (password or key_file):
        creds = (user, password, key_file)
    elif obs.random_login_accepted:
        creds = (obs.random_login_user, random_pw, None)
    else:
        return obs
    obs.authenticated_as = creds[0]

    nonce = secrets.token_hex(4)
    for check in SHELL_CHECKS:
        command = check.command.format(nonce=nonce)
        try:
            transport = _connect(paramiko, host, port, *creds, timeout)
        except Exception as e:  # noqa: BLE001
            obs.errors.append(f"{check.id}: login failed: {type(e).__name__}: {e}")
            break
        try:
            obs.commands.append(_run(paramiko, transport, check.id, command, timeout))
        except Exception as e:  # noqa: BLE001
            obs.commands.append(CommandResult(id=check.id, command=command, error=f"{type(e).__name__}: {e}"))
        finally:
            transport.close()
    return obs
