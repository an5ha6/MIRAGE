"""Tests for the H4 twin decoy helpers (research/testbed/cowrie/h4). No Cowrie, no network."""

import sys
import time
import types
from pathlib import Path

import pytest

H4 = Path(__file__).resolve().parent.parent / "research" / "testbed" / "cowrie" / "h4"


@pytest.fixture(scope="module")
def h4(monkeypatch_module):
    # mirage_h4 imports two Cowrie modules at load time; stand them in.
    cowrie = types.ModuleType("cowrie")
    shell = types.ModuleType("cowrie.shell")
    fs = types.ModuleType("cowrie.shell.fs")
    command = types.ModuleType("cowrie.shell.command")
    command.HoneyPotCommand = type("HoneyPotCommand", (), {})
    for name, mod in {"cowrie": cowrie, "cowrie.shell": shell, "cowrie.shell.fs": fs,
                      "cowrie.shell.command": command}.items():
        monkeypatch_module.setitem(sys.modules, name, mod)
    monkeypatch_module.syspath_prepend(str(H4 / "pyhook"))
    import mirage_h4
    return mirage_h4


@pytest.fixture(scope="module")
def monkeypatch_module():
    mp = pytest.MonkeyPatch()
    yield mp
    mp.undo()


def test_ls_dates_follow_coreutils(h4):
    now = time.mktime((2026, 12, 12, 12, 0, 0, 0, 0, -1))
    recent = time.mktime((2026, 12, 9, 4, 22, 0, 0, 0, -1))
    old = time.mktime((2026, 5, 4, 14, 44, 0, 0, 0, -1))
    assert h4.ls_date(recent, now) == "Dec  9 04:22"
    assert h4.ls_date(old, now) == "May  4  2026"


def test_getconf_table_comes_from_the_recording(h4):
    replay = {"getconf\x1f-a": {"stdout": "PAGESIZE                           4096\nLONG_BIT   64\nEMPTY\n",
                                "stderr": "", "exit": 0}}
    assert h4._getconf_table(replay) == {"PAGESIZE": "4096", "LONG_BIT": "64", "EMPTY": ""}


def test_recorded_inodes_are_reused(h4):
    replay = {"ls\x1f-i\x1f/etc/hostname": {"stdout": "2028 /etc/hostname\n", "stderr": "", "exit": 0},
              "stat\x1f/etc/passwd": {"stdout": "  File: /etc/passwd\n  Size: 9\nDevice: 8,1\tInode: 30264     Links: 1\n",
                                      "stderr": "", "exit": 0}}
    h4._learn_inodes(replay)
    assert h4.inode("/etc/hostname") == 2028 and h4.inode("/etc/passwd") == 30264
    assert h4.inode("/etc/other") == h4.inode("/etc/other") > 100000


PS = ("USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n"
      "root           1  0.0  1.9 102116 12216 ?        Ss   15:01   0:00 /sbin/init\n"
      "root        1709  2.1  1.7  17696 10892 ?        Ss   15:08   0:00 sshd: root@notty\n")


def test_ps_start_is_redated_days_later(h4):
    boot = time.mktime((2026, 12, 12, 15, 1, 21, 0, 0, -1))
    login = time.mktime((2026, 12, 16, 13, 48, 0, 0, 0, -1))
    out = h4.ps_restamp(PS, boot, login, now=login + 30).splitlines()
    assert out[1].split()[8] == "Dec12"            # boot-time process: date, not a clock time
    assert out[2].split()[8] == "13:48"            # the session started at login
    assert len(out[1]) == len(PS.splitlines()[1])  # columns stay aligned


def test_ps_start_keeps_the_time_on_the_same_day(h4):
    boot = time.mktime((2026, 12, 12, 15, 1, 21, 0, 0, -1))
    out = h4.ps_restamp(PS, boot, boot + 600, now=boot + 3600)
    assert out.splitlines()[1].split()[8] == "15:01"


def test_ls_columns_run_down_then_across(h4):
    names = ["alpha", "bravo", "charlie", "delta", "echo"]
    assert h4.ls_columns(names, 20) == "alpha    delta\nbravo    echo\ncharlie\n"
    assert h4.ls_columns(names, 30) == "alpha  charlie  echo\nbravo  delta\n"
    assert h4.ls_columns(names, 80) == "alpha  bravo  charlie  delta  echo\n"
    assert h4.ls_columns(["only"], 80) == "only\n"


TREE = {"/": ["etc", "home"], "/etc": ["ssh", "hosts", ".hidden"],
        "/etc/ssh": ["moduli", "ssh_host_rsa_key", "ssh_host_rsa_key.pub", "sshd_config"], "/home": []}


def test_globs_expand_like_bash(h4):
    def listdir(p):
        return TREE.get(p.rstrip("/") or "/")
    assert h4.expand_glob("/etc/ssh/ssh_host_*", listdir, "/") == [
        "/etc/ssh/ssh_host_rsa_key", "/etc/ssh/ssh_host_rsa_key.pub"]
    assert h4.expand_glob("ssh/*_config", listdir, "/etc") == ["ssh/sshd_config"]
    assert h4.expand_glob("/etc/*", listdir, "/") == ["/etc/hosts", "/etc/ssh"]   # no dotfiles
    assert h4.expand_glob("/home/*.conf", listdir, "/") == ["/home/*.conf"]       # no match: kept
    assert h4.expand_glob("/e*/ssh/moduli", listdir, "/") == ["/etc/ssh/moduli"]
    assert h4.expand_glob("plain", listdir, "/") == ["plain"]


def test_timedatectl_status(h4):
    out = h4.timedatectl_status(time.mktime((2026, 12, 16, 15, 0, 0, 0, 0, -1)) - time.timezone, "Etc/UTC")
    assert "Time zone: Etc/UTC (UTC, +0000)" in out and "System clock synchronized: yes" in out


def test_uptime_pretty(h4):
    assert h4.uptime_pretty(3 * 86400 + 22 * 3600 + 46 * 60 + 5) == "up 3 days, 22 hours, 46 minutes"
    assert h4.uptime_pretty(3660) == "up 1 hour, 1 minute"


def test_shadow_has_no_hashes_and_locks_people():
    sys.path.insert(0, str(H4))
    try:
        import record
    finally:
        sys.path.remove(str(H4))
    passwd = "root:x:0:0:root:/root:/bin/bash\nsam:x:1000:1000:Sam:/home/sam:/bin/bash\nnobody:x:65534:65534::/:/x\n"
    assert record.shadow_from(passwd, 20799) == (
        "root:*:20799:0:99999:7:::\nsam:!:20799:0:99999:7:::\nnobody:*:20799:0:99999:7:::\n")


def test_load_average_moves_and_never_reads_idle(h4):
    start = time.mktime((2026, 12, 18, 17, 0, 0, 0, 0, -1))
    seen = {h4.load_averages(start + 37 * i) for i in range(200)}
    assert len(seen) > 50
    assert all(0.01 <= v < 1.0 for triple in seen for v in triple)
    assert (0.0, 0.0, 0.0) not in seen


def test_uptime_line_matches_procps(h4):
    now = time.mktime((2026, 12, 18, 17, 47, 24, 0, 0, -1))
    line = h4.uptime_line(now, 6 * 86400 + 2 * 3600 + 46 * 60)
    assert line.startswith(" 17:47:24 up 6 days,  2:46,  1 user,  load average: ")
    assert "0.00, 0.00, 0.00" not in line
    assert h4.uptime_line(now, 600).startswith(" 17:47:24 up 10 min,  1 user,")


def test_proc_loadavg_agrees_with_uptime(h4):
    now = time.mktime((2026, 12, 18, 17, 47, 24, 0, 0, -1))
    fields = h4.proc_loadavg(now, 4321).split()
    assert [float(f) for f in fields[:3]] == list(h4.load_averages(now))
    assert fields[4] == "4321" and fields[3].startswith("1/")
