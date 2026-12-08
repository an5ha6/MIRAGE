"""TCP connect port profile and service banner collection.

Connect-only (no SYN tricks, no fragmentation, no decoy sources), sequential,
with a fixed delay between attempts.
"""

from __future__ import annotations

import socket
import ssl
import time
from dataclasses import dataclass, field

HTTP_FAMILIES = {"http", "http-alt"}
TLS_FAMILIES = {"https"}
# Families where the server speaks first; we only listen.
SERVER_FIRST = {"ftp", "ftp-alt", "smtp", "ssh", "ssh-alt", "telnet", "telnet-alt", "mysql", "vnc"}


@dataclass
class PortResult:
    port: int
    family: str
    open: bool
    banner: str | None = None
    tls_subject: str | None = None
    tls_issuer: str | None = None

    def to_dict(self) -> dict:
        d = {"port": self.port, "family": self.family, "open": self.open}
        if self.banner is not None:
            d["banner"] = self.banner
        if self.tls_subject is not None:
            d["tls_subject"] = self.tls_subject
            d["tls_issuer"] = self.tls_issuer
        return d


@dataclass
class PortProfile:
    results: list[PortResult] = field(default_factory=list)

    @property
    def open_ports(self) -> list[PortResult]:
        return [r for r in self.results if r.open]

    def to_dict(self) -> dict:
        return {
            "scanned": len(self.results),
            "open": [r.to_dict() for r in self.open_ports],
        }


def _read(sock: socket.socket, limit: int = 2048, timeout: float = 1.5) -> bytes:
    sock.settimeout(timeout)
    data = b""
    try:
        while len(data) < limit:
            chunk = sock.recv(limit - len(data))
            if not chunk:
                break
            data += chunk
    except (socket.timeout, OSError):
        pass
    return data


def _clean(data: bytes) -> str:
    text = data.decode("latin-1", "replace")
    return "".join(ch if ch.isprintable() or ch in "\r\n" else "." for ch in text).strip()


def _name_str(name: tuple) -> str:
    return ", ".join(f"{k}={v}" for rdn in name for k, v in rdn)


def _tls_cert(host: str, port: int, timeout: float) -> tuple[str | None, str | None]:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
    if not der:
        return None, None
    # getpeercert() returns {} without verification, so decode the DER ourselves
    # via the stdlib's test helper; fall back to "unparsed" if unavailable.
    import os
    import tempfile

    decode = getattr(ssl._ssl, "_test_decode_cert", None)  # type: ignore[attr-defined]
    if decode is None:
        return "<unparsed>", "<unparsed>"
    fd, path = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(ssl.DER_cert_to_PEM_cert(der))
        info = decode(path)
    finally:
        os.unlink(path)
    return _name_str(info.get("subject", ())), _name_str(info.get("issuer", ()))


def probe_port(host: str, port: int, family: str, timeout: float) -> PortResult:
    res = PortResult(port=port, family=family, open=False)
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except OSError:
        return res
    res.open = True
    with sock:
        if family in HTTP_FAMILIES:
            sock.sendall(f"GET / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: mirage-probe\r\n\r\n".encode())
            res.banner = _clean(_read(sock)) or None
        elif family in SERVER_FIRST or family not in TLS_FAMILIES:
            res.banner = _clean(_read(sock, limit=512)) or None
    if family in TLS_FAMILIES:
        try:
            res.tls_subject, res.tls_issuer = _tls_cert(host, port, timeout)
        except (OSError, ssl.SSLError, ValueError):
            pass
    return res


def profile(
    host: str,
    ports: dict[int, str],
    timeout: float = 1.0,
    delay: float = 0.05,
    on_result=None,
) -> PortProfile:
    prof = PortProfile()
    for port, family in sorted(ports.items()):
        r = probe_port(host, port, family, timeout)
        prof.results.append(r)
        if on_result:
            on_result(r)
        time.sleep(delay)
    return prof
