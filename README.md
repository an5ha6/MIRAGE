# MIRAGE v0.3.0 - Environmental Realism Toolkit

**MIRAGE** studies environmental realism and deception. It has two independent parts:

| Part | Command | What it does |
|---|---|---|
| **Prober** (new in 0.3.0) | `mirage probe HOST --authorized` | Actively fingerprints a remote host you are authorized to test and scores how much it looks like a honeypot (0-100), with the evidence behind the score. Use it to audit how convincing your own decoys are. |
| **Profiler** | `mirage -o snapshot.json` | Passively collects read-only measurements of the local Linux host as JSON. It does not score or classify anything. |

## Honeypot realism audit: `mirage probe`

```text
$ mirage probe 127.0.0.1 --authorized --session

  ◆ MIRAGE probe → 127.0.0.1
  ────────────────────────────────────────────────────────────
  ·   open 2222/ssh-alt    SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3
  ! tell                   Key-exchange fingerprint matches Cowrie
  ! tell                   Claimed OpenSSH version offers algorithms it dropped years ago
  ! random password        ACCEPTED
  ! tell                   System binaries are non-executable placeholders
  ...

  HONEYNESS  127.0.0.1
  ████████████████████████████████████████  100/100
  LIKELY HONEYPOT  (looks like Cowrie)

  Evidence (20)
   85%  Accepted a random password
   75%  Key-exchange fingerprint matches Cowrie
   60%  Claimed OpenSSH version offers algorithms it dropped years ago
        banner claims OpenSSH 9.2 but offers 3des-cbc, aes128-cbc, ..., cast128-cbc, hmac-md5
   ...
```

The same scan against a real OpenSSH 10.2 server scores **0/100**.

### Scope and intended use

`mirage probe` is for **systems you own or are explicitly authorized to test**: your own honeypots, deception
infrastructure, and lab or engagement targets in scope. It is built so it cannot be used as a mass scanner:

- `--authorized` is required. Without it the command prints a scope notice and exits.
- Targets are named one by one (at most 16 per run). CIDR blocks, ranges and wildcards are refused.
- Plain TCP connects only, one at a time, with a delay between port checks. There is no SYN scanning, no
  spoofing, and no evasion.
- `--session` sends **read-only** commands only, and logs in only with a random password or credentials you supply.

### What it checks

| Category | Signals |
|---|---|
| **Known honeypot defaults** | SSH banners shipped by Cowrie/Kippo. HASSH-server fingerprint of stock Cowrie. Cowrie default hostname `svr04`, default kernel strings, default account `phil`. |
| **SSH protocol fingerprint** | Raw `SSH_MSG_KEXINIT` algorithm lists compared with the OpenSSH version in the banner. Flags algorithms that version dropped (3des/cast128/CBC/hmac-md5), pre-auth `zlib`, missing `@openssh.com` ciphers and MACs, missing strict-kex marker (>= 9.6), SHA-1 `ssh-rsa` (>= 8.8), and unusual replies to a non-SSH greeting. Stdlib only, no authentication. |
| **Authentication behaviour** (`--session`) | Logs in as `root` with a freshly generated random password. A real server rejects it. |
| **Shell emulation gaps** (`--session`) | Exec requests closed without `CHANNEL_SUCCESS`. Coreutils that "cannot execute binary file". `echo ~` not expanded, empty `$PPID`, broken `awk`, `getconf PAGESIZE` = 32, `ls -i` without inodes, an almost empty `/proc`, plus POSIX arithmetic, printf, parameter expansion, loops and error messages. |
| **Port profile** | ICS ports on a general-purpose host (Conpot). Conpot and Cowrie default ports. Implausibly many unrelated services on one host (Dionaea/T-Pot). |
| **Service banners** | Dionaea FTP greetings, Conpot's fixed `Last-Modified: Tue, 19 May 1993` HTTP header and its default Siemens S7-200 identity, honeypot names in banners, self-signed TLS. |

Signatures were taken from the Cowrie, Dionaea and Conpot source trees and checked against a live Cowrie install.

### Scoring

Each finding has a weight in [0, 1]: roughly how sure we would be from that evidence alone. Weights are combined
with a noisy-OR inside each category. Each category is capped (port profile at 60) so one noisy area cannot
decide the verdict alone. Categories are then combined with a noisy-OR again.

| Score | Verdict |
|---|---|
| 80-100 | LIKELY HONEYPOT |
| 50-79 | SUSPICIOUS |
| 20-49 | WEAK SIGNALS |
| 0-19 | NO HONEYPOT TELLS FOUND |

A low score means none of these checks found a tell. It does not prove a host is genuine.

### Usage

```bash
pip install -e ".[session]"        # paramiko is only needed for --session

mirage probe decoy-01.lab --authorized                      # port profile + SSH fingerprint
mirage probe 10.0.5.7:2222 --authorized --ports none        # SSH fingerprint on one port only
mirage probe 10.0.5.7:22 --authorized --session             # + random-password login and shell checks
mirage probe 10.0.5.7:22 --authorized --session \
    --ssh-user audit --ssh-key ~/.ssh/decoy_audit           # shell checks with your own credentials
mirage probe hostA hostB --authorized --json -o audit.json  # machine-readable report
```

Other options: `--ports 22,80,443` (custom port profile), `--signatures my.json` (your own signature file),
`--timeout`, `--delay`, `--no-color`, `--no-anim`, `--quiet`. `mirage probe` also runs on Windows and macOS.

### Demo: score a decoy, harden it, score it again

[`demo/README.md`](demo/README.md) walks through running Cowrie locally (Docker or a Python venv) next to a real
OpenSSH server, then applying [`demo/cowrie-hardened.cfg`](demo/cowrie-hardened.cfg):

| Target | Outside only | With `--session` |
|---|---|---|
| Real OpenSSH 10.2 | 0 | 0 |
| Cowrie, stock config | 100 | 100 |
| Cowrie, hardened config (no default banner, hostname or kernel; OpenSSH-like algorithms; no random-password login) | 59 | 99 |

Configuration removes the cheap tells. Protocol details and shell emulation still give the honeypot away once
someone logs in. Those remaining findings are your realism to-do list.

### Extending signatures

`mirage/probe/signatures.json` holds every default string, hash and port set with its weight and source note.
To add your own decoys' fingerprints, copy it, edit it, and pass it with `--signatures`. The JSON report
(`-o`) includes each target's raw observations (banners, KEXINIT lists, HASSH, command output), so you can
build new signatures from it.

## Passive profiler

### Disclaimers

The passive profiler measures. It does not interpret:
1. **Virtualization is NOT evidence of deception.** Many legitimate systems run in VMs or containers.
2. **Sparse activity is NOT evidence of deception.** Newly provisioned systems naturally have minimal history.
3. **The profiler computes no authenticity score.** Scoring exists only in `mirage probe`, which looks at
   remote services, not at snapshots.
4. **The collected dataset will be used for controlled experiments.** Future research will analyze measurement patterns under known conditions.

## Installation

```bash
# Clone the repository
git clone https://github.com/ahmadanshab7-maker/MIRAGE.git
cd MIRAGE

# Install in development mode
pip install -e .

# Or install with dev dependencies
pip install -e ".[dev]"
```

## Usage

### Basic usage (output to stdout)
```bash
python -m mirage.cli
```

### Save snapshot to file
```bash
python -m mirage.cli --output snapshot.json
```

### Run specific collectors
```bash
python -m mirage.cli --collectors system,network --output basic.json
```

### Skip privacy-sensitive collectors
```bash
python -m mirage.cli --no-users --no-filesystem --output minimal.json
```

### Add notes to metadata
```bash
python -m mirage.cli --notes "Fresh Debian 12 VM" --output vm1.json
```

### Validate and compare snapshots

```bash
python -m mirage --validate snapshot.json          # check structure
python -m mirage --diff before.json after.json     # list added/removed/changed measurements
python -m mirage --compact --strict -o snap.json   # compact JSON; exit 2 on collector errors
```

`--diff` is descriptive only: it reports what changed (with numeric deltas) and
does not interpret or score differences.

### View help
```bash
python -m mirage.cli --help
```

## Collectors

The profiler includes six passive collectors:

### 1. System Collector (`system`)
Collects read-only system information from `/proc`, `/sys`, and standard Python APIs:
- OS/distribution information (name, version, codename)
- Kernel information (sysname, release, version)
- Hostname
- Architecture (bits, machine type, processor)
- CPU characteristics (model, logical CPU count, vendor, cache, frequency range; flags are intentionally not collected)
- RAM characteristics (total, free, available, buffers, cached)
- Storage/filesystem statistics (mount points, capacity, usage)
- Uptime (seconds since boot)
- Virtualization indicators (from DMI, CPU flags, container detection)

### 2. Users Collector (`users`)
Collects aggregate statistics about local accounts:
- Total account count
- System vs regular account counts
- UID range
- Shell types in use
- Home directory statistics (existence, file/dir counts, aggregate size)
- File age distribution in home directories
- Login history file metadata (existence, size of wtmp, lastlog, btmp)

**Privacy note:** Does NOT collect usernames, passwords, UIDs/GIDs individually, home directory paths, or any file contents.

### 3. Filesystem Collector (`filesystem`)
Collects aggregate filesystem statistics from common directories:
- File and directory counts per path
- Symlink counts
- Total size in bytes
- File type distribution (text, script, binary, archive, log, other)
- Extension frequency (top 20 extensions)
- File age distribution (min/max/median/mean age, counts by time period)

**Scanned paths:** `/etc`, `/usr/bin`, `/usr/lib`, `/var/log`, `/tmp`, `/home`, `/opt`, `/srv`

**Privacy note:** Does NOT collect file names, paths, or contents. Only aggregate statistics.

### 4. Software Collector (`software`)
Collects package manager information:
- Primary package manager detection (dpkg, rpm, pacman)
- Package counts (total, installed, essential)
- Package status distribution (half-installed, config-files, etc.)
- Packages by priority and section
- Additional software sources (Flatpak, Snap, AppImage)

### 5. Runtime Collector (`runtime`)
Collects statistics about running processes and services:
- Total process count
- Unique process names (comm values)
- Process state distribution (running, sleeping, zombie, etc.)
- Thread count totals
- UID distribution (aggregate counts per UID)
- Init system detection (systemd, sysvinit, etc.)
- Systemd service statistics (unit counts by type and state)

**Privacy note:** Does NOT collect command-line arguments, environment variables, or full process details.

### 6. Network Collector (`network`)
Collects network configuration metadata:
- Interface statistics (RX/TX bytes, packets, errors, dropped)
- Interface properties (MAC address, MTU, operstate, link speed)
- Routing table entries (destination, gateway, netmask, interface)
- DNS configuration (nameservers, search domains, options)
- ARP cache entry count
- Network management tools detected (NetworkManager, systemd-networkd)

**Privacy note:** Does NOT scan the network, contact external systems, or capture traffic.

## Output Format

The output is a JSON document with the following structure:

```json
{
  "schema_version": "1.0.0",
  "metadata": {
    "collected_at": "2024-01-15T10:30:00+00:00",
    "collector_name": "mirage",
    "collector_version": "0.3.0",
    "notes": null
  },
  "collectors": {
    "system": { ... },
    "users": { ... },
    "filesystem": { ... },
    "software": { ... },
    "runtime": { ... },
    "network": { ... }
  },
  "errors": []
}
```

## Privacy and Safety

The profiler is designed with privacy in mind. It explicitly does NOT collect:
- File contents
- Passwords or credentials
- Tokens or private keys
- Browser history or cookies
- Document contents
- Command history contents
- Individual file names or paths (only aggregates)
- Network traffic

All collectors use read-only interfaces (`/proc`, `/sys`, standard APIs) and tolerate permission restrictions gracefully.

## Portability

The profiler targets Linux systems and handles:
- Different distributions (Debian, Ubuntu, RHEL, Fedora, Arch, etc.)
- Containers (Docker, LXC, Podman)
- Virtual machines (KVM, VMware, VirtualBox, Hyper-V, cloud instances)
- WSL (Windows Subsystem for Linux)
- Systems with restricted permissions

Missing or unavailable data is represented as `null` or empty structures rather than causing failures.

## Development

### Running tests
```bash
pytest
```

### Code structure
```
mirage/
├── __init__.py          # Package initialization, version
├── cli.py               # Command-line interface (dispatches `probe`)
├── probe/
│   ├── cli.py           # `mirage probe` orchestration
│   ├── targets.py       # Target parsing and scope guard
│   ├── ssh.py           # Banner, KEXINIT/HASSH, bad-greeting probe (stdlib)
│   ├── services.py      # TCP connect port profile, service banners, TLS
│   ├── session.py       # Optional random-password login and shell checks
│   ├── rules.py         # Findings, weights and scoring
│   ├── report.py        # Terminal output
│   └── signatures.json  # Known honeypot defaults
├── collectors/
│   ├── __init__.py
│   ├── system.py        # OS, kernel, CPU, memory, storage, virtualization
│   ├── users.py         # Account and home directory statistics
│   ├── filesystem.py    # File/dir counts, age distributions
│   ├── software.py      # Package manager information
│   ├── runtime.py       # Process and service statistics
│   └── network.py       # Interface, routing, DNS configuration
└── models/
    ├── __init__.py
    └── snapshot.py      # Snapshot class for structured output
```

## License

MIT License - see [LICENSE](LICENSE) for details.

## Research Context

MIRAGE is part of ongoing cybersecurity research into environmental realism. The goal is to understand how passive observations can distinguish between naturally-used computing environments and deliberately constructed ones, and to determine where increasing environmental fidelity makes such classification unreliable.

The profiler provides the measurement foundation for controlled experiments. It does not make any claims about what the measurements mean—that analysis belongs to future research phases.

`mirage probe` is the active, outside-in counterpart: it measures how far a deception system's network-visible behaviour is from a real host's, so operators can see where their decoys need more fidelity.
