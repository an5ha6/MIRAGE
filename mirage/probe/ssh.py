"""SSH fingerprinting with the standard library only.

Three passive-to-the-protocol observations, none of which authenticate:

* the identification string the server announces (RFC 4253 section 4.2),
* the server's SSH_MSG_KEXINIT algorithm lists (sent in clear text before
  any key exchange), summarised as a HASSH-style hash,
* how the server reacts to a client that sends a non-SSH greeting.
"""

from __future__ import annotations

import hashlib
import re
import socket
import struct
import time
from dataclasses import dataclass, field

CLIENT_ID = b"SSH-2.0-MIRAGE_probe\r\n"
SSH_MSG_KEXINIT = 20

KEXINIT_FIELDS = (
    "kex_algorithms",
    "server_host_key_algorithms",
    "encryption_algorithms_c2s",
    "encryption_algorithms_s2c",
    "mac_algorithms_c2s",
    "mac_algorithms_s2c",
    "compression_algorithms_c2s",
    "compression_algorithms_s2c",
    "languages_c2s",
    "languages_s2c",
)


@dataclass
class SSHObservation:
    port: int
    reachable: bool = False
    banner: str | None = None
    banner_latency_ms: float | None = None
    kexinit: dict[str, list[str]] = field(default_factory=dict)
    hassh_server: str | None = None
    bad_greeting_reply: str | None = None
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "port": self.port,
            "reachable": self.reachable,
            "banner": self.banner,
            "banner_latency_ms": self.banner_latency_ms,
            "kexinit": self.kexinit,
            "hassh_server": self.hassh_server,
            "bad_greeting_reply": self.bad_greeting_reply,
            "errors": self.errors,
        }


def _recv_line(sock: socket.socket, limit: int = 4096) -> tuple[bytes, bytes]:
    """Read until the first line starting with ``SSH-``; return (line, rest)."""
    buf = b""
    while len(buf) < limit:
        chunk = sock.recv(1024)
        if not chunk:
            break
        buf += chunk
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            if line.startswith(b"SSH-"):
                return line.rstrip(b"\r"), buf
    raise ConnectionError("no SSH identification string")


def _recv_exact(sock: socket.socket, n: int, buf: bytes) -> tuple[bytes, bytes]:
    while len(buf) < n:
        chunk = sock.recv(max(4096, n - len(buf)))
        if not chunk:
            raise ConnectionError("connection closed during KEXINIT")
        buf += chunk
    return buf[:n], buf[n:]


def parse_kexinit(payload: bytes) -> dict[str, list[str]]:
    """Parse an SSH_MSG_KEXINIT payload (message byte included)."""
    if not payload or payload[0] != SSH_MSG_KEXINIT:
        raise ValueError("not a KEXINIT message")
    offset = 1 + 16  # message number + cookie
    result: dict[str, list[str]] = {}
    for name in KEXINIT_FIELDS:
        (length,) = struct.unpack(">I", payload[offset:offset + 4])
        offset += 4
        raw = payload[offset:offset + length].decode("ascii", "replace")
        offset += length
        result[name] = [a for a in raw.split(",") if a]
    return result


def hassh_server(kex: dict[str, list[str]]) -> str:
    """HASSH-server: md5 of kex;ciphers;macs;compression (server to client)."""
    parts = [
        ",".join(kex.get("kex_algorithms", [])),
        ",".join(kex.get("encryption_algorithms_s2c", [])),
        ",".join(kex.get("mac_algorithms_s2c", [])),
        ",".join(kex.get("compression_algorithms_s2c", [])),
    ]
    return hashlib.md5(";".join(parts).encode()).hexdigest()


def grab(host: str, port: int, timeout: float = 4.0) -> SSHObservation:
    obs = SSHObservation(port=port)
    try:
        start = time.perf_counter()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            obs.reachable = True
            line, rest = _recv_line(sock)
            obs.banner_latency_ms = round((time.perf_counter() - start) * 1000, 1)
            obs.banner = line.decode("ascii", "replace")
            sock.sendall(CLIENT_ID)
            header, rest = _recv_exact(sock, 5, rest)
            packet_len, pad_len = struct.unpack(">IB", header)
            if not 0 < packet_len < 35000:
                raise ValueError(f"implausible packet length {packet_len}")
            body, _ = _recv_exact(sock, packet_len - 1, rest)
            payload = body[: packet_len - 1 - pad_len]
            obs.kexinit = parse_kexinit(payload)
            obs.hassh_server = hassh_server(obs.kexinit)
    except (OSError, ConnectionError, ValueError, struct.error) as e:
        obs.errors.append(f"handshake: {type(e).__name__}: {e}")

    if obs.reachable:
        obs.bad_greeting_reply = bad_greeting(host, port, timeout)
    return obs


def bad_greeting(host: str, port: int, timeout: float = 4.0) -> str | None:
    """Send an HTTP request instead of an SSH identification; return the reply text."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            _recv_line(sock)
            sock.sendall(b"GET / HTTP/1.0\r\n\r\n")
            data = b""
            sock.settimeout(timeout)
            while len(data) < 512:
                try:
                    chunk = sock.recv(512)
                except socket.timeout:
                    break
                if not chunk:
                    break
                data += chunk
            return data.decode("ascii", "replace").strip() or "<closed silently>"
    except (OSError, ConnectionError) as e:
        return f"<error: {type(e).__name__}>"


_OPENSSH_RE = re.compile(r"^SSH-2\.0-OpenSSH_(\d+)\.(\d+)")


def claimed_openssh_version(banner: str | None) -> tuple[int, int] | None:
    if not banner:
        return None
    m = _OPENSSH_RE.match(banner)
    return (int(m.group(1)), int(m.group(2))) if m else None
