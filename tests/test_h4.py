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


def test_shadow_has_no_hashes_and_locks_people():
    sys.path.insert(0, str(H4))
    try:
        import record
    finally:
        sys.path.remove(str(H4))
    passwd = "root:x:0:0:root:/root:/bin/bash\nsam:x:1000:1000:Sam:/home/sam:/bin/bash\nnobody:x:65534:65534::/:/x\n"
    assert record.shadow_from(passwd, 20799) == (
        "root:*:20799:0:99999:7:::\nsam:!:20799:0:99999:7:::\nnobody:*:20799:0:99999:7:::\n")
