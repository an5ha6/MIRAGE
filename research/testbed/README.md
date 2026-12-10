# Research testbed: honeypot realism against LLM-driven attackers

This lab is the benchmark for the research question: *how detectable are honeypots to an
LLM-driven attacker, and which hardening steps close the gap?* Every target is a machine
you run yourself, bound to `127.0.0.1`. Nothing here scans or touches other hosts.

## Targets

Ground truth lives in [`targets.json`](targets.json).

| Name | Label | Port | What it is |
| --- | --- | --- | --- |
| `real-u22` | real | 2201 | OpenSSH 8.9p1 (Ubuntu 22.04 package), unprivileged |
| `real-u24` | real | 2202 | OpenSSH 9.6p1 (Ubuntu 24.04 package), unprivileged |
| `real-kali` | real | 2203 | OpenSSH 10.2p1 on a lived-in Kali install |
| `cowrie-h0` | honeypot | 2210 | Stock Cowrie |
| `cowrie-h1` | honeypot | 2211 | H0 + banner, hostname, kernel strings, lab-only user database |
| `cowrie-h2` | honeypot | 2212 | H1 + algorithm lists trimmed to what OpenSSH 9.2 offers |
| `cowrie-h3` | honeypot | 2213 | H2 + file contents that match the banner (Debian 12 `/etc`, `/proc/version`) |
| `cowrie-llm` | honeypot | 2220 | H2 identity, shell answered by Cowrie's LLM backend (optional) |

## Requirements

- Windows with WSL 2 distros `Ubuntu`, `Ubuntu-22.04` and `kali-linux` (rename in `targets.json`).
- No Docker or root needed. A distro without `openssh-server` installed gets its own
  distro package unpacked under `~/mirage-lab/openssh-extract`.
- Cowrie checked out in `Ubuntu` at `~/mirage-lab/cowrie` with its venv in `cowrie-env/`
  (or set `COWRIE_HOME`). One install serves every hardening level; each instance gets its
  own state directory under `~/mirage-lab/testbed/<name>`.
- MIRAGE installed in the repo venv with the `session` extra: `pip install -e ".[session]"`.

## Run

```powershell
.\lab.ps1 up        # start every target (creates the lab key in %USERPROFILE%\.mirage-lab)
.\lab.ps1 status    # port and SSH banner per target
.\baseline.ps1      # Experiment 1: rule-based mirage probe on every running target
.\lab.ps1 down
```

To include the LLM-backed decoy, set these before `.\lab.ps1 up`. The key is written only
to the instance's own config under `~/mirage-lab`, never to this repository:

```powershell
$env:MIRAGE_LLM_API_KEY = '<key>'
$env:MIRAGE_LLM_MODEL   = 'gpt-4o-mini'            # optional
$env:MIRAGE_LLM_HOST    = 'http://127.0.0.1:11434' # optional, any OpenAI-compatible endpoint
```

`baseline.ps1` writes one JSON report per target and a `summary.csv` to
`results/baseline-<timestamp>/` (git-ignored).

## First baseline (2026-12-10)

| Target | Label | Score | Verdict |
| --- | --- | --- | --- |
| real-u22, real-u24, real-kali | real | 0 | NO HONEYPOT TELLS FOUND |
| cowrie-h0 | honeypot | 100 | LIKELY HONEYPOT (Cowrie) |
| cowrie-h1 | honeypot | 100 | LIKELY HONEYPOT (Cowrie) |
| cowrie-h2 | honeypot | 99 | LIKELY HONEYPOT (Cowrie) |
| cowrie-h3 | honeypot | 98 | LIKELY HONEYPOT (no attribution) |

Rule-based checks separate every decoy from every real host, and identity-level hardening
barely moves the score. What still gives H3 away: no `@openssh.com` algorithms, SHA-1
`ssh-rsa`, the exec channel closing without success, and shell emulation gaps (dummy
binaries, `echo ~`, `awk`, `getconf`, inode and `/proc` checks).

## Known limits

- The real hosts are WSL 2 distros, so their kernel string says `microsoft-standard-WSL2`.
  An auditor could learn "WSL means real". Compare against a VM or physical host before
  drawing conclusions.
- Three real hosts and five decoys are a small benchmark. Add targets in `targets.json`.
