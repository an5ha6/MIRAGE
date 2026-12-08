"""Tests for ``mirage probe``. All network traffic stays on 127.0.0.1."""

import json
import os
import socket
import struct
import threading

import pytest

from mirage.probe import cli as probe_cli
from mirage.probe import rules, services, ssh
from mirage.probe.services import PortProfile, PortResult
from mirage.probe.session import CommandResult, SessionObservation
from mirage.probe.targets import MAX_TARGETS, ScopeError, parse_ports, parse_target, parse_targets

SIGS = rules.load_signatures()

# Algorithm lists observed from a stock Cowrie install and from OpenSSH 10.2.
COWRIE_KEX = {
    "kex_algorithms": ["mlkem768x25519-sha256", "curve25519-sha256", "curve25519-sha256@libssh.org",
                       "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
                       "diffie-hellman-group14-sha1", "ext-info-s"],
    "server_host_key_algorithms": ["ssh-rsa", "ecdsa-sha2-nistp256", "ssh-ed25519"],
    "encryption_algorithms_c2s": ["aes128-ctr", "aes192-ctr", "aes256-ctr", "aes256-cbc", "aes192-cbc",
                                  "aes128-cbc", "3des-cbc", "cast128-cbc"],
    "mac_algorithms_c2s": ["hmac-sha2-512", "hmac-sha2-384", "hmac-sha2-256", "hmac-sha1", "hmac-md5"],
    "compression_algorithms_c2s": ["zlib@openssh.com", "zlib", "none"],
    "languages_c2s": [],
}
OPENSSH_KEX = {
    "kex_algorithms": ["mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256",
                       "ecdh-sha2-nistp256", "ext-info-s", "kex-strict-s-v00@openssh.com"],
    "server_host_key_algorithms": ["ssh-ed25519"],
    "encryption_algorithms_c2s": ["chacha20-poly1305@openssh.com", "aes128-gcm@openssh.com", "aes128-ctr"],
    "mac_algorithms_c2s": ["umac-64-etm@openssh.com", "hmac-sha2-256-etm@openssh.com", "hmac-sha2-256"],
    "compression_algorithms_c2s": ["none", "zlib@openssh.com"],
    "languages_c2s": [],
}


def _full(kex):
    """Mirror c2s lists into s2c, as KEXINIT carries both directions."""
    d = dict(kex)
    for name in ("encryption_algorithms", "mac_algorithms", "compression_algorithms", "languages"):
        d[f"{name}_s2c"] = kex[f"{name}_c2s"]
    return d


def build_kexinit_packet(kex: dict) -> bytes:
    payload = bytes([ssh.SSH_MSG_KEXINIT]) + b"\x00" * 16
    for name in ssh.KEXINIT_FIELDS:
        raw = ",".join(kex.get(name, [])).encode()
        payload += struct.pack(">I", len(raw)) + raw
    payload += b"\x00" + b"\x00\x00\x00\x00"
    pad = 8 - (len(payload) + 5) % 8
    pad = pad + 8 if pad < 4 else pad
    return struct.pack(">IB", len(payload) + pad + 1, pad) + payload + b"\x00" * pad


class FakeSSHServer:
    """Serves an SSH identification string and a KEXINIT, then hangs up."""

    def __init__(self, banner: str, kex: dict, bad_greeting_reply: bytes = b"Invalid SSH identification string.\n"):
        self.banner = banner.encode() + b"\r\n"
        self.packet = build_kexinit_packet(_full(kex))
        self.reply = bad_greeting_reply
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self._stop = False
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while not self._stop:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                conn.settimeout(2)
                try:
                    conn.sendall(self.banner)
                    data = conn.recv(256)
                    if data.startswith(b"SSH-"):
                        conn.sendall(self.packet)
                        conn.recv(16)
                    else:
                        conn.sendall(self.reply)
                except OSError:
                    pass

    def close(self):
        self._stop = True
        self.sock.close()


@pytest.fixture
def cowrie_like():
    srv = FakeSSHServer("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3", COWRIE_KEX)
    yield srv
    srv.close()


@pytest.fixture
def openssh_like():
    srv = FakeSSHServer("SSH-2.0-OpenSSH_10.2p1 Debian-5", OPENSSH_KEX)
    yield srv
    srv.close()


# --------------------------------------------------------------- scope guard


@pytest.mark.parametrize("spec", ["10.0.0.0/24", "10.0.0.1-50", "*.example.com", "host?", "192.168.1.*"])
def test_refuses_ranges_and_wildcards(spec):
    with pytest.raises(ScopeError):
        parse_target(spec)


def test_refuses_too_many_targets():
    with pytest.raises(ScopeError):
        parse_targets([f"10.0.0.{i}" for i in range(MAX_TARGETS + 1)])


def test_parses_hosts_and_ports():
    assert parse_target("127.0.0.1:2222,22").ssh_ports == [2222, 22]
    t = parse_target("[::1]:2200")
    assert (t.host, t.ssh_ports) == ("::1", [2200])
    assert parse_target("decoy-01.lab.internal").host == "decoy-01.lab.internal"
    with pytest.raises(ScopeError):
        parse_target("127.0.0.1:70000")
    assert parse_ports("none") == {}
    assert parse_ports("22,2222") == {22: "ssh", 2222: "ssh-alt"}


def test_cli_requires_authorized_flag(capsys):
    assert probe_cli.main(["127.0.0.1"]) == 2
    assert "--authorized" in capsys.readouterr().err


def test_cli_rejects_cidr(capsys):
    assert probe_cli.main(["10.0.0.0/8", "--authorized"]) == 2


# ---------------------------------------------------------------------- SSH


def test_parse_kexinit_roundtrip():
    packet = build_kexinit_packet(_full(COWRIE_KEX))
    pad = packet[4]
    payload = packet[5: 4 + struct.unpack(">I", packet[:4])[0] - pad]
    parsed = ssh.parse_kexinit(payload)
    assert parsed["encryption_algorithms_s2c"] == COWRIE_KEX["encryption_algorithms_c2s"]
    assert ssh.hassh_server(parsed) == "6fa2f18e2061da02d6c8a9009674fa4e"


def test_grab_cowrie_like(cowrie_like):
    obs = ssh.grab("127.0.0.1", cowrie_like.port, timeout=2)
    assert obs.errors == []
    assert obs.banner == "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3"
    assert obs.bad_greeting_reply == "Invalid SSH identification string."
    ids = {f.id.split(":")[0] for f in rules.ssh_findings(obs, SIGS)}
    assert {"ssh-hassh", "ssh-banner-default", "ssh-anachronism", "ssh-zlib", "ssh-no-openssh-ext",
            "ssh-rsa-sha1"} <= ids


def test_grab_openssh_like_is_clean(openssh_like):
    obs = ssh.grab("127.0.0.1", openssh_like.port, timeout=2)
    assert obs.errors == []
    assert rules.ssh_findings(obs, SIGS) == []


def test_strict_kex_rule():
    obs = ssh.SSHObservation(port=22, reachable=True, banner="SSH-2.0-OpenSSH_9.8p1",
                             kexinit=_full({**OPENSSH_KEX, "kex_algorithms": ["curve25519-sha256"]}))
    assert "ssh-no-strict-kex" in {f.id.split(":")[0] for f in rules.ssh_findings(obs, SIGS)}


def test_unusual_bad_greeting_reply():
    obs = ssh.SSHObservation(port=22, reachable=True, banner="SSH-2.0-OpenSSH_10.2p1",
                             kexinit=_full(OPENSSH_KEX), bad_greeting_reply="Protocol error, doh")
    assert [f.id for f in rules.ssh_findings(obs, SIGS)] == ["ssh-bad-greeting:22"]


def test_unreachable_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    obs = ssh.grab("127.0.0.1", port, timeout=1)
    assert not obs.reachable and obs.errors


# ------------------------------------------------------------------ session


def _cmd(check_id, command, stdout="", stderr="", acked=True):
    return CommandResult(id=check_id, command=command, stdout=stdout, stderr=stderr,
                         exit_status=0, exec_acknowledged=acked)


COWRIE_SESSION = [
    _cmd("hostname", "hostname", "svr04\n", acked=False),
    _cmd("uname", "uname -a", "Linux svr04 3.2.0-4-amd64 #1 SMP Debian 3.2.68-1+deb7u1 x86_64 GNU/Linux\n", acked=False),
    _cmd("passwd", "cat /etc/passwd", "root:x:0:0:root:/root:/bin/bash\nphil:x:1000:1000:Phil California,,,:/home/phil:/bin/bash\n", acked=False),
    _cmd("arith", "echo $((6*7))", "42\n", acked=False),
    _cmd("tilde", "echo ~", "~\n", acked=False),
    _cmd("awk", "awk 'BEGIN{print 2^10}'", "", acked=False),
    _cmd("sha256", "sha256sum /etc/hostname", "", "bash: line 1: /usr/bin/sha256sum: cannot execute binary file: Exec format error\n", acked=False),
    _cmd("pagesize", "getconf PAGESIZE", "32\n", acked=False),
    _cmd("cpus", "nproc; grep -c ^processor /proc/cpuinfo", "2\n2\n", acked=False),
]

REAL_SESSION = [
    _cmd("hostname", "hostname", "web-01\n"),
    _cmd("uname", "uname -a", "Linux web-01 6.12.0-1-amd64 #1 SMP x86_64 GNU/Linux\n"),
    _cmd("passwd", "cat /etc/passwd", "root:x:0:0:root:/root:/bin/bash\n"),
    _cmd("arith", "echo $((6*7))", "42\n"),
    _cmd("tilde", "echo ~", "/root\n"),
    _cmd("awk", "awk 'BEGIN{print 2^10}'", "1024\n"),
    _cmd("sha256", "sha256sum /etc/hostname", "1eb734074dfd98dd2614388b5df99a80f6018c248c234a693cf1df30922f264a  /etc/hostname\n"),
    _cmd("pagesize", "getconf PAGESIZE", "4096\n"),
    _cmd("cpus", "nproc; grep -c ^processor /proc/cpuinfo", "8\n8\n"),
    _cmd("enoent", "ls /x", "", "ls: cannot access '/x': No such file or directory\n"),
]


def test_session_findings_cowrie():
    obs = SessionObservation(port=2222, random_login_accepted=True, authenticated_as="root",
                             commands=COWRIE_SESSION)
    findings = rules.session_findings(obs, SIGS)
    ids = {f.id for f in findings}
    assert "auth-random:2222" in ids
    assert "ssh-exec-close:2222" in ids
    assert "shell-dummy-binaries" in ids
    assert {"shell-tilde", "shell-awk", "shell-sha256", "shell-pagesize"} <= ids
    assert "shell-arith" not in ids and "shell-cpus" not in ids
    assert sum(f.id.startswith("shell-default:") for f in findings) == 3
    phil = next(f for f in findings if "passwd" in f.id)
    assert "phil:x:1000" in phil.detail
    total, _ = rules.score(findings)
    assert total >= 95 and rules.attribution(findings) == "Cowrie"


def test_session_findings_real_host():
    obs = SessionObservation(port=22, random_login_accepted=False, authenticated_as="ops",
                             commands=REAL_SESSION)
    assert rules.session_findings(obs, SIGS) == []


# -------------------------------------------------------------- ports/services


def test_port_profile_rules():
    prof = PortProfile(results=[
        PortResult(21, "ftp", True, banner="220 DiskStation FTP server ready."),
        PortResult(8800, "http-alt", True, banner="HTTP/1.1 200 OK\r\nLast-Modified: Tue, 19 May 1993 09:00:00 GMT"),
        PortResult(502, "ics-modbus", True),
        PortResult(10201, "ics-s7-alt", True),
        PortResult(22, "ssh", False),
    ])
    findings = rules.port_findings(prof, SIGS)
    honeypots = {f.honeypot for f in findings}
    assert {"Dionaea", "Conpot"} <= honeypots
    assert any(f.id == "ports-ics" for f in findings)
    assert any(f.id == "ports-conpot_defaults" for f in findings)


def test_many_services_rule():
    fams = ["ftp", "ssh", "telnet", "smtp", "http", "smb", "mssql", "mysql", "sip"]
    prof = PortProfile(results=[PortResult(i, f, True) for i, f in enumerate(fams, start=1)])
    assert any(f.id == "ports-everything" for f in rules.port_findings(prof, SIGS))


def test_service_banner_live_socket():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def serve():
        conn, _ = srv.accept()
        with conn:
            conn.sendall(b"220 DiskStation FTP server ready.\r\n")

    threading.Thread(target=serve, daemon=True).start()
    prof = services.profile("127.0.0.1", {port: "ftp"}, timeout=2, delay=0.01)
    srv.close()
    assert prof.open_ports[0].banner.startswith("220 DiskStation")
    assert any(f.honeypot == "Dionaea" for f in rules.port_findings(prof, SIGS))


# ------------------------------------------------------------------ scoring


def test_scoring_bounds_and_caps():
    assert rules.score([]) == (0, {})
    weak = [rules.Finding(f"p{i}", "ports", "t", "d", 0.5) for i in range(10)]
    total, per_cat = rules.score(weak)
    assert per_cat["ports"] == round(rules.CATEGORY_CAPS["ports"] * 100)
    assert total == per_cat["ports"]
    assert rules.verdict(0) == "NO HONEYPOT TELLS FOUND"
    assert rules.verdict(55) == "SUSPICIOUS"
    assert rules.verdict(95) == "LIKELY HONEYPOT"


def test_signatures_are_valid():
    import re

    for group in ("ssh_banners", "hassh_server", "shell_defaults", "service_banners"):
        for sig in SIGS[group]:
            assert 0 < sig["weight"] <= 1
            if "pattern" in sig:
                re.compile(sig["pattern"])


# --------------------------------------------------------------------- CLI


def test_cli_end_to_end_json(cowrie_like, openssh_like, tmp_path, capsys):
    out = tmp_path / "report.json"
    code = probe_cli.main([f"127.0.0.1:{cowrie_like.port}", f"127.0.0.1:{openssh_like.port}",
                           "--authorized", "--ports", "none", "--json", "--timeout", "2", "-o", str(out)])
    assert code == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc == json.loads(out.read_text(encoding="utf-8"))
    cowrie, real = doc["reports"]
    assert cowrie["score"] >= 80 and cowrie["attribution"] == "Cowrie"
    assert real["score"] == 0 and real["verdict"] == "NO HONEYPOT TELLS FOUND"


def test_top_level_cli_dispatches_probe(capsys):
    from mirage.cli import main

    assert main(["probe", "127.0.0.1"]) == 2  # no --authorized
    assert "authorized" in capsys.readouterr().err


@pytest.mark.skipif(not os.environ.get("MIRAGE_LAB_SSH"), reason="set MIRAGE_LAB_SSH=host:port of a lab Cowrie")
def test_live_lab_cowrie():
    host, port = os.environ["MIRAGE_LAB_SSH"].rsplit(":", 1)
    obs = ssh.grab(host, int(port))
    assert rules.ssh_findings(obs, SIGS)
