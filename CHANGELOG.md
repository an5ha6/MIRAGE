# Changelog

## Unreleased

### Added
- `mirage audit` (extra `[audit]`): a Claude agent audits whether a host you are authorized to test is a
  honeypot and reports the verdict, evidence and fixes to its owner. Commands pass a read-only allowlist
  policy and a per-target budget; results include per-command timing. Optional `mirage probe` findings as
  context (`--no-probe` for a blind audit). Two backends: `--backend ollama` runs a local open-weight model
  through Ollama at no cost (default `qwen3:8b`); `--backend anthropic` uses the Claude API.
- `research/testbed/audit.ps1`: runs the auditor on every testbed target and tabulates verdict vs truth.
- `--model-timeout` for slow local models, and streamed replies from a remote Ollama host so a tunnel
  does not drop long turns. `research/testbed/kaggle/ollama-gpu.ipynb` serves the model from a free
  Kaggle GPU; `audit.ps1 -OllamaHost <url>` points the audit at it.
- The local-model caller retries a request up to 3 times when a tunnel returns HTTP 502 or 524.
- Hyper-V VM real hosts with a normal kernel: `research/testbed/vm/build.ps1` builds a fresh Ubuntu 24.04 and a lived-in Debian 12 VM from cloud images; `lab.ps1` and `audit.ps1` handle `kind: vm` targets.
- `mirage audit --today` tells the model today's date (`audit.ps1 -Today`). Models trained before a host's software was built otherwise read current dates as fake.
- `mirage audit --audit-timeout` (default 1800 s) stops a stuck audit with `stop: timeout` and keeps the commands already run. `--model-timeout` now bounds a whole streamed reply, and replies are capped at 8192 tokens, so a model that never stops thinking cannot hang an audit. A failed model call ends that audit with `stop: error` instead of the whole run.
- H4 decoy (`research/testbed/cowrie/h4`): a Cowrie twin of a real lab host. `record.py` records the host's file tree, small files and the output of 325 commands; a `PYTHONPATH` hook replays them, emulates `getconf`, checksums, `stat`, `file` and `ls -i` from the decoy's tree, and fixes shell and SSH-layer tells, without changing Cowrie. `mirage probe` scores it 45 (WEAK SIGNALS) against 98 for H3. `lab.ps1` starts it as `cowrie-h4` on port 2214.
- `research/testbed/colab/audit_colab.ipynb`: runs Ollama, the Cowrie decoys H0-H4 and the auditor in one Colab runtime over `127.0.0.1`, saving results to Google Drive and resuming after a disconnect.
- H4 expands unquoted globs, answers `who -b`/`-r`, `uptime -s`/`-p` and `timedatectl` from its boot time, re-dates recorded `ps` start times, and lays out `ls` output as coreutils does (one name per line into a pipe). These were the tells the Colab audit found.
- H4's `uptime`, `w` and `/proc/loadavg` show a load average that changes over time instead of Cowrie's fixed 0.00, and `uptime` uses procps spacing. A blind audit named the flat load as its tell.
- `mirage audit --today` gives the date and time in UTC. It gave the local date, which runs a day ahead of a UTC host after local midnight east of Greenwich, and auditors read that as a host with a wrong clock.
- `audit_colab.ipynb` takes `EXTRA_ARGS` for extra `mirage audit` flags, such as `--no-probe` for a blind audit.

## 0.3.0 - 2026-12-08

### Added
- `mirage probe`: an active honeypot realism audit for hosts you own or are authorized to test. It reports a
  0-100 honeyness score, a verdict, a likely honeypot family and per-finding evidence (terminal and JSON).
  - SSH fingerprinting with the standard library only: banner, raw KEXINIT algorithm lists, HASSH-server, and
    the reply to a non-SSH greeting. Algorithm lists are checked against the OpenSSH version the banner claims.
  - Optional `--session` (extra `[session]`, paramiko): random-password login test and 14 read-only
    shell emulation checks.
  - TCP connect port profile with service banners and TLS certificate subject.
  - `signatures.json` with Cowrie, Kippo, Dionaea and Conpot defaults taken from their source trees;
    `--signatures` loads your own.
  - Scope guard: `--authorized` is required, at most 16 named targets, and no CIDR blocks, ranges or wildcards.
- `demo/`: Cowrie lab walkthrough plus a hardened Cowrie config for the before/after demo.

### Changed
- The package imports on non-Unix hosts (the `users` collector reports an error there), so
  `mirage probe` runs on Windows and macOS.
- README and CLI help now describe the two parts. The passive profiler still does not score or classify.

## 0.2.0 - 2026-11-03

### Added
- `python -m mirage` entry point.
- `--validate FILE` to check a snapshot's structure.
- `--diff A B` for a descriptive (non-scoring) comparison of two snapshots.
- `--compact` JSON output and `--strict` (exit code 2 when collectors report errors).
- GitHub Actions CI (Python 3.10-3.12).

### Fixed
- `/proc/cpuinfo` parsing: logical CPU count was wrong on multi-core machines
  and `vendor_id` was never captured.
- `--no-users` / `--no-filesystem` were ignored when `--collectors` was given.
- Duplicate names in `--collectors` ran a collector twice.
- Failed collectors now report a single consistent `errors` list.
- `users.account_statistics.shells` is sorted, so repeated runs are comparable.
- Hostname privacy test no longer false-fails when the hostname equals a
  legitimate value (e.g. `vm`); it now uses a unique sentinel hostname.
- README/pyproject: correct repo URL, removed `hostname` and CPU flags from the
  documented output (neither is collected).
