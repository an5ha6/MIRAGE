# Changelog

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
