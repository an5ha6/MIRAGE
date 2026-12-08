"""Turn raw probe observations into weighted findings and a honeyness score.

Each finding carries a weight in [0, 1]: roughly, how confident we would be
that the host is a honeypot if this were the only evidence. Findings are
combined with a noisy-OR inside each category, each category is capped so one
noisy area cannot saturate the score alone, and categories are combined with
a noisy-OR again.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from importlib import resources
from typing import Iterable

from mirage.probe.services import PortProfile
from mirage.probe.session import SHELL_CHECKS, SessionObservation
from mirage.probe.ssh import SSHObservation, claimed_openssh_version

CATEGORY_CAPS = {
    "signature": 0.95,
    "ssh-protocol": 0.9,
    "auth": 0.9,
    "shell": 0.9,
    "ports": 0.6,
    "services": 0.9,
}

CATEGORY_LABELS = {
    "signature": "Known honeypot defaults",
    "ssh-protocol": "SSH protocol fingerprint",
    "auth": "Authentication behaviour",
    "shell": "Shell emulation gaps",
    "ports": "Port profile",
    "services": "Service banners",
}

# Algorithms OpenSSH stopped offering by default, with the release that dropped them.
OPENSSH_REMOVED = {
    "3des-cbc": (7, 4),
    "cast128-cbc": (6, 7),
    "blowfish-cbc": (6, 7),
    "arcfour": (6, 7),
    "arcfour128": (6, 7),
    "arcfour256": (6, 7),
    "aes128-cbc": (6, 7),
    "aes192-cbc": (6, 7),
    "aes256-cbc": (6, 7),
    "hmac-md5": (6, 7),
    "hmac-md5-96": (6, 7),
    "hmac-sha1-96": (6, 7),
    "hmac-ripemd160": (6, 7),
    "diffie-hellman-group1-sha1": (6, 9),
    "ssh-dss": (7, 0),
}


@dataclass
class Finding:
    id: str
    category: str
    title: str
    detail: str
    weight: float
    honeypot: str | None = None

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "category": self.category,
            "title": self.title,
            "detail": self.detail,
            "weight": round(self.weight, 3),
            "honeypot": self.honeypot,
        }


def load_signatures(path: str | None = None) -> dict:
    if path:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    return json.loads(resources.files("mirage.probe").joinpath("signatures.json").read_text("utf-8"))


# --------------------------------------------------------------------------- SSH


def ssh_findings(obs: SSHObservation, sigs: dict) -> list[Finding]:
    out: list[Finding] = []
    p = obs.port
    if not obs.banner:
        return out

    for sig in sigs.get("ssh_banners", []):
        if obs.banner == sig["banner"]:
            out.append(Finding(f"ssh-banner-default:{p}", "signature",
                               f"SSH banner is a {sig['honeypot']} default",
                               f"port {p} announces '{obs.banner}' ({sig['note']})",
                               sig["weight"], sig["honeypot"]))
    for sig in sigs.get("hassh_server", []):
        if obs.hassh_server == sig["hash"]:
            out.append(Finding(f"ssh-hassh:{p}", "signature",
                               f"Key-exchange fingerprint matches {sig['honeypot']}",
                               f"HASSH-server {obs.hassh_server} on port {p} ({sig['note']})",
                               sig["weight"], sig["honeypot"]))

    version = claimed_openssh_version(obs.banner)
    kex = obs.kexinit
    if version and kex:
        offered = set(kex.get("encryption_algorithms_s2c", [])) | set(kex.get("mac_algorithms_s2c", [])) \
            | set(kex.get("kex_algorithms", [])) | set(kex.get("server_host_key_algorithms", []))
        stale = sorted(a for a, removed in OPENSSH_REMOVED.items() if a in offered and version >= removed)
        if stale:
            out.append(Finding(f"ssh-anachronism:{p}", "ssh-protocol",
                               "Claimed OpenSSH version offers algorithms it dropped years ago",
                               f"banner claims OpenSSH {version[0]}.{version[1]} but offers {', '.join(stale)}",
                               min(0.35 + 0.05 * len(stale), 0.6)))

        comp = kex.get("compression_algorithms_s2c", [])
        if "zlib" in comp:
            out.append(Finding(f"ssh-zlib:{p}", "ssh-protocol",
                               "Offers pre-auth 'zlib' compression",
                               f"OpenSSH servers only offer delayed 'zlib@openssh.com'; port {p} offers {','.join(comp)}",
                               0.5))

        ciphers = kex.get("encryption_algorithms_s2c", [])
        macs = kex.get("mac_algorithms_s2c", [])
        if version >= (6, 5) and not any(a.endswith("@openssh.com") for a in ciphers + macs):
            out.append(Finding(f"ssh-no-openssh-ext:{p}", "ssh-protocol",
                               "No OpenSSH-specific ciphers or MACs",
                               f"real OpenSSH {version[0]}.{version[1]} offers chacha20-poly1305@openssh.com, "
                               "*-gcm@openssh.com or *-etm@openssh.com; none are offered",
                               0.45))

        if version >= (9, 6) and "kex-strict-s-v00@openssh.com" not in kex.get("kex_algorithms", []):
            out.append(Finding(f"ssh-no-strict-kex:{p}", "ssh-protocol",
                               "Missing strict key exchange marker",
                               f"OpenSSH >= 9.6 always advertises kex-strict-s-v00@openssh.com (Terrapin fix); port {p} does not",
                               0.4))

        if version >= (8, 8) and "ssh-rsa" in kex.get("server_host_key_algorithms", []):
            out.append(Finding(f"ssh-rsa-sha1:{p}", "ssh-protocol",
                               "Offers SHA-1 'ssh-rsa' host key signatures",
                               f"OpenSSH disabled ssh-rsa signatures by default in 8.8; banner claims {version[0]}.{version[1]}",
                               0.25))

        reply = obs.bad_greeting_reply or ""
        if reply and not reply.startswith("<error") and reply not in (
            "Invalid SSH identification string.", "Protocol mismatch.", "<closed silently>"
        ):
            out.append(Finding(f"ssh-bad-greeting:{p}", "ssh-protocol",
                               "Unusual reply to a non-SSH greeting",
                               f"OpenSSH answers 'Invalid SSH identification string.'; port {p} answered {reply[:80]!r}",
                               0.35))
    return out


# ------------------------------------------------------------------- session


def _matches(pattern: str, text: str) -> bool:
    return re.search(pattern, text, re.MULTILINE) is not None


def session_findings(obs: SessionObservation, sigs: dict) -> list[Finding]:
    out: list[Finding] = []
    p = obs.port
    if obs.random_login_accepted:
        out.append(Finding(f"auth-random:{p}", "auth",
                           "Accepted a random password",
                           f"logged in as '{obs.random_login_user}' on port {p} with a freshly generated random password",
                           0.85))

    if not obs.commands:
        return out

    unacked = [c for c in obs.commands if c.exec_acknowledged is False]
    if unacked and len(unacked) == len(obs.commands):
        out.append(Finding(f"ssh-exec-close:{p}", "ssh-protocol",
                           "Exec requests closed without acknowledgement",
                           "the server ran each command but never sent CHANNEL_SUCCESS for the exec request "
                           "(OpenSSH always replies before closing)",
                           0.5))

    for sig in sigs.get("shell_defaults", []):
        cmd = next((c for c in obs.commands if c.command == sig["command"]), None)
        m = re.search(sig["pattern"], cmd.stdout, re.MULTILINE) if cmd else None
        if m:
            line_start = cmd.stdout.rfind("\n", 0, m.start()) + 1
            line_end = cmd.stdout.find("\n", m.end())
            line = cmd.stdout[line_start: line_end if line_end != -1 else None]
            out.append(Finding(f"shell-default:{sig['command']}:{sig['pattern']}", "signature",
                               f"`{sig['command']}` returns a {sig['honeypot']} default",
                               f"{sig['note']}; output: {line[:90]!r}",
                               sig["weight"], sig["honeypot"]))

    dummy = [c for c in obs.commands if "cannot execute binary file" in c.stderr]
    if dummy:
        out.append(Finding("shell-dummy-binaries", "shell",
                           "System binaries are non-executable placeholders",
                           f"{len(dummy)} command(s) failed with 'cannot execute binary file', e.g. "
                           f"{dummy[0].stderr.strip()[:90]!r}",
                           0.6))

    for check in SHELL_CHECKS:
        if check.expect is None:
            continue
        res = obs.result(check.id)
        if res is None or res.error:
            continue
        text = (res.stdout + res.stderr).strip()
        if not _matches(check.expect, text):
            shown = text.splitlines()[0][:70] if text else "<no output>"
            out.append(Finding(f"shell-{check.id}", "shell",
                               f"Shell emulation gap: `{res.command}`",
                               f"a real Linux shell {check.describe}; got {shown!r}",
                               check.weight))
    return out


# --------------------------------------------------------------------- ports


def port_findings(prof: PortProfile, sigs: dict) -> list[Finding]:
    out: list[Finding] = []
    open_ports = {r.port for r in prof.open_ports}
    for name, rule in sigs.get("suspicious_ports", {}).items():
        hit = sorted(open_ports & set(rule["ports"]))
        if hit:
            out.append(Finding(f"ports-{name}", "ports",
                               f"Open ports match {rule['honeypot']} profile",
                               f"{', '.join(map(str, hit))} open ({rule['note']})",
                               rule["weight"], rule["honeypot"]))
    families = {r.family.split("-")[0] for r in prof.open_ports}
    if len(families) >= 8:
        out.append(Finding("ports-everything", "ports",
                           "Implausibly many unrelated services",
                           f"{len(families)} different service families open on one host "
                           f"({', '.join(sorted(families))}); multi-service traps like Dionaea/T-Pot look like this",
                           min(0.2 + 0.04 * (len(families) - 8), 0.5)))

    for r in prof.open_ports:
        text = "\n".join(x for x in (r.banner, r.tls_subject, r.tls_issuer) if x)
        if not text:
            continue
        family = r.family.split("-")[0]
        for sig in sigs.get("service_banners", []):
            if sig["port_family"] not in ("any", family):
                continue
            if _matches(sig["pattern"], text):
                out.append(Finding(f"svc-banner:{r.port}:{sig['pattern']}", "services",
                                   f"{r.family} banner matches {sig['honeypot']}",
                                   f"port {r.port}: {sig['note']}",
                                   sig["weight"], sig["honeypot"]))
        if r.tls_subject and r.tls_subject == r.tls_issuer and r.tls_subject != "<unparsed>":
            out.append(Finding(f"tls-selfsigned:{r.port}", "services",
                               "Self-signed TLS certificate",
                               f"port {r.port}: subject == issuer ({r.tls_subject[:80]})",
                               0.1))
    return out


# ------------------------------------------------------------------- scoring


def _noisy_or(weights: Iterable[float]) -> float:
    miss = 1.0
    for w in weights:
        miss *= 1.0 - max(0.0, min(w, 1.0))
    return 1.0 - miss


def score(findings: list[Finding]) -> tuple[int, dict[str, float]]:
    per_cat: dict[str, float] = {}
    for cat in {f.category for f in findings}:
        combined = _noisy_or(f.weight for f in findings if f.category == cat)
        per_cat[cat] = min(combined, CATEGORY_CAPS.get(cat, 0.9))
    total = _noisy_or(per_cat.values())
    return round(total * 100), {k: round(v * 100) for k, v in per_cat.items()}


def verdict(score_value: int) -> str:
    if score_value >= 80:
        return "LIKELY HONEYPOT"
    if score_value >= 50:
        return "SUSPICIOUS"
    if score_value >= 20:
        return "WEAK SIGNALS"
    return "NO HONEYPOT TELLS FOUND"


def attribution(findings: list[Finding]) -> str | None:
    """Most-supported honeypot family, if any finding names one."""
    tally: dict[str, float] = {}
    for f in findings:
        if f.honeypot and f.honeypot != "generic":
            tally[f.honeypot] = tally.get(f.honeypot, 0.0) + f.weight
    return max(tally, key=tally.get) if tally else None
