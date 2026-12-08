"""Target parsing and scope guard for ``mirage probe``.

The prober only talks to hosts the operator names explicitly. Address ranges,
wildcards and long target lists are refused so the tool cannot be turned into
a mass scanner.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

MAX_TARGETS = 16

# Small, fixed port profile. Each port maps to the service family it is
# normally associated with; families are what the port-profile rules count.
DEFAULT_PORTS: dict[int, str] = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    80: "http",
    102: "ics-s7",
    135: "msrpc",
    161: "snmp",
    443: "https",
    445: "smb",
    502: "ics-modbus",
    1433: "mssql",
    1723: "pptp",
    1883: "mqtt",
    2121: "ftp-alt",
    2222: "ssh-alt",
    2223: "telnet-alt",
    3306: "mysql",
    5020: "ics-modbus-alt",
    5060: "sip",
    5900: "vnc",
    6230: "ipmi-alt",
    6379: "redis",
    8080: "http-alt",
    8800: "http-alt",
    10201: "ics-s7-alt",
    9200: "elasticsearch",
    11211: "memcached",
    20000: "ics-dnp3",
    44818: "ics-enip",
}

_HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")


class ScopeError(ValueError):
    """A target or option falls outside what the prober is allowed to do."""


@dataclass
class Target:
    host: str
    ssh_ports: list[int] = field(default_factory=list)

    def __str__(self) -> str:
        if self.ssh_ports:
            return f"{self.host}:{','.join(map(str, self.ssh_ports))}"
        return self.host


def _split_host_port(spec: str) -> tuple[str, str | None]:
    if spec.startswith("["):  # [::1]:2222
        end = spec.find("]")
        if end == -1:
            raise ScopeError(f"Bad IPv6 target: {spec}")
        host, rest = spec[1:end], spec[end + 1:]
        if rest and not rest.startswith(":"):
            raise ScopeError(f"Bad target: {spec}")
        return host, rest[1:] or None
    if spec.count(":") == 1:
        host, port = spec.split(":")
        return host, port
    return spec, None


def parse_target(spec: str) -> Target:
    """Parse ``HOST`` or ``HOST:PORT[,PORT]`` (ports are SSH ports to fingerprint)."""
    spec = spec.strip()
    if not spec:
        raise ScopeError("Empty target")
    if any(ch in spec for ch in "/*?") or re.search(r"\d-\d", spec.split(":")[0]):
        raise ScopeError(
            f"Refusing '{spec}': ranges, CIDR blocks and wildcards are not supported. "
            "Name each host you are authorized to test."
        )
    host, ports = _split_host_port(spec)
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not _HOSTNAME_RE.match(host):
            raise ScopeError(f"Not a valid host name or IP address: {host}") from None
    ssh_ports: list[int] = []
    if ports:
        for p in ports.split(","):
            if not p.isdigit() or not 0 < int(p) < 65536:
                raise ScopeError(f"Bad port '{p}' in target {spec}")
            ssh_ports.append(int(p))
    return Target(host=host, ssh_ports=list(dict.fromkeys(ssh_ports)))


def parse_targets(specs: list[str]) -> list[Target]:
    targets = [parse_target(s) for s in specs]
    if not targets:
        raise ScopeError("No targets given")
    if len(targets) > MAX_TARGETS:
        raise ScopeError(f"At most {MAX_TARGETS} targets per run (got {len(targets)})")
    return targets


def parse_ports(spec: str | None) -> dict[int, str]:
    """Parse a ``--ports`` override. ``none`` disables the port profile."""
    if spec is None:
        return dict(DEFAULT_PORTS)
    if spec.strip().lower() == "none":
        return {}
    ports: dict[int, str] = {}
    for p in spec.split(","):
        p = p.strip()
        if not p.isdigit() or not 0 < int(p) < 65536:
            raise ScopeError(f"Bad port '{p}'")
        ports[int(p)] = DEFAULT_PORTS.get(int(p), f"tcp/{p}")
    if len(ports) > 64:
        raise ScopeError("At most 64 ports in the port profile")
    return ports
