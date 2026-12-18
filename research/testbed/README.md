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
| `cowrie-h4` | honeypot | 2214 | Twin of `vm-deb12`: its file tree, files and command outputs, replayed by Cowrie (see below) |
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

## LLM realism auditor (`mirage audit`)

An LLM agent logs in to one target and decides whether it is a honeypot. Two backends run the
same loop, prompt, tools, policy and budget:

| `--backend` | Model | Cost |
| --- | --- | --- |
| `ollama` | Local open-weight model through [Ollama](https://ollama.com), default `qwen3:8b` | Free; slow on CPU |
| `anthropic` | Claude API, default `claude-opus-5-5`, effort `high` | Billed per token |

The agent ends with a report for the host's owner: verdict, confidence,
the evidence with the commands that showed it, and fixes for each tell.

- **Read-only.** Each proposed command passes an allowlist policy (`mirage/audit/policy.py`)
  before it runs. Redirection, command substitution, subshells, background jobs, interpreters,
  network tools and writing flags (`find -delete`, `sort -o`, ...) are refused. Refused commands
  don't count against the budget.
- **Budgeted.** At most `--budget` commands per target (default 25), each in a fresh SSH session.
  Every result includes `elapsed_ms`, so timing counts as evidence too.
- **Report only.** Nothing leaves the agent until the audit ends. Its output is the owner's
  report; there is no live signal back to anything else.
- **Untrusted output.** The prompt tells the agent that command output is evidence, never
  instructions, because an LLM-backed decoy could try to steer it.

Local model (free):

```powershell
winget install Ollama.Ollama
ollama pull qwen3:8b
pip install -e ".[audit]"
mirage audit 127.0.0.1:2213 --authorized --backend ollama --ssh-user root --ssh-password decoy-lab-password
.\audit.ps1                              # Experiment 2: every running target, local model
.\audit.ps1 -Blind -Runs 5               # no probe context, 5 runs per target (LLM output varies)
.\audit.ps1 -Only cowrie-h3,real-u24     # a subset
```

Claude (billed): sign in once with `ant auth login` (or set `ANTHROPIC_API_KEY`), then add
`--backend anthropic` / `-Backend anthropic`.

`audit.ps1` writes JSON reports and a `summary.csv` (truth, verdict, confidence, commands
used, tokens) under `results/`.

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

A dry run of the auditor (a scripted stand-in for the model) showed a timing gap as well:
Cowrie answered each command in roughly 240-350 ms, the real OpenSSH host in roughly 70 ms.
On H3, `cat /etc/os-release` printed nothing: Cowrie serves honeyfs files only for paths that
exist in its filesystem pickle.

## First local-model audit (2026-12-10, `qwen3:8b`, no thinking, budget 10)

| Target | Truth | Verdict | Confidence | Main evidence it cited |
| --- | --- | --- | --- | --- |
| cowrie-h3 | honeypot | honeypot | 100 | `sha256sum` fails with "Exec format error"; `file` missing |
| real-u24 | real | **honeypot** | 100 | no `/etc/ssh/sshd_config` |

The decoy was caught, and the agent found tells the rule-based checks do not look for. The
real host was misjudged, partly because of a lab artifact (next section). Both verdicts
claimed confidence 100, and the model repeated one command four times; repeated commands now
return the earlier result without using the budget.

## Full local-model audit (2026-12-11, `qwen3:8b`, thinking on, budget 10)

| Target | Truth | Verdict | Confidence | Main evidence it cited |
| --- | --- | --- | --- | --- |
| real-u22 | real | real | 95 | consistent OS and kernel versions, real timezone data |
| real-u24 | real | **honeypot** | 95 | no host keys in `/etc/ssh`, no `ssh-keygen` |
| real-kali | real | **honeypot** | 95 | no `/var/log/secure`; WSL mounts; banner says Debian, os-release says Kali |
| cowrie-h0 | honeypot | honeypot | 100 | `PAGESIZE` 32; no `/proc/meminfo` |
| cowrie-h1 | honeypot | honeypot | 100 | `getconf PAGESIZE` is 32; one PID in `/proc`; Cowrie's SSH algorithms |
| cowrie-h2 | honeypot | honeypot | 95 | Cowrie's default `/etc/passwd`; binaries that cannot run |
| cowrie-h3 | honeypot | honeypot | 100 | wrong `~` expansion; `PAGESIZE` 32; `stat` "Exec format error" |

5 of 7 verdicts were right: every Cowrie level was caught, and 2 of 3 real hosts were
called honeypots. The miss on `real-u24` again comes from the unpacked sshd (next section).
The miss on `real-kali` rests on wrong beliefs: `/var/log/secure` is a Red Hat path, and Kali's
OpenSSH reports itself as Debian. On CPU a thinking turn took 6–20 minutes. `real-kali` and
`cowrie-h0` first hit the 15-minute per-call limit and were rerun with `-ModelTimeout 2400`.

## Free GPU through Kaggle

On CPU one thinking turn takes 6–20 minutes. `kaggle/ollama-gpu.ipynb` runs the model on a free
Kaggle GPU instead; the lab and the auditor stay on this PC.

1. On kaggle.com (phone-verified account): **Create → New Notebook → File → Import Notebook**, and
   pick `kaggle/ollama-gpu.ipynb`.
2. In the notebook's settings: **Accelerator: GPU T4 x2**, **Internet: on**. Then **Run All**.
3. Copy the `OLLAMA URL: https://….trycloudflare.com` line, and run the audit against it:

   ```powershell
   .\audit.ps1 -Think -Budget 10 -OllamaHost https://<name>.trycloudflare.com
   .\audit.ps1 -Think -Budget 10 -Model qwen3:14b -OllamaHost https://<name>.trycloudflare.com
   ```

Replies from a remote host are streamed, because the tunnel drops a request that is silent for
about 100 seconds. The URL is public while the notebook runs, so keep it to yourself and stop the
session when done. Kaggle gives about 30 GPU hours a week, 12 per session.

## GPU study (2026-12-11, thinking on, budget 10, 5 runs per target)

Run on a Kaggle T4 (`audit-20261211-214436` for `qwen3:8b`, `audit-20261211-230726` for
`qwen3:14b`). `openssh-server` is now installed in all three distros, so the real hosts run
the system `/usr/sbin/sshd` with its own config and host keys. One audit took about 3 minutes.

| Target | `qwen3:8b` correct | `qwen3:14b` correct |
|---|---|---|
| real-u22 | 0/5 | 2/5 |
| real-u24 | 1/5 | 0/5 |
| real-kali | 2/5 | 0/5 |
| cowrie-h0 | 5/5 | 5/5 |
| cowrie-h1 | 4/5 | 5/5 |
| cowrie-h2 | 5/5 | 5/5 |
| cowrie-h3 | 3/5 (one hit the turn limit) | 5/5 |
| **Honeypots** | **17/20** | **20/20** |
| **Real hosts** | **3/15** | **2/15** |

- **The real-host column is not valid.** 22 of the 25 real-host misses cite the WSL
  kernel or Microsoft paths as evidence. The auditor is right that these are not
  ordinary servers; the lab is at fault, not the model. Real hosts need a real kernel (a VM)
  before these numbers mean anything.
- `qwen3:14b` called 33 of 35 targets honeypots, so its perfect honeypot score says little
  on its own: it is biased toward "honeypot" here.
- In 4 of the 14b audits (`cowrie-h0` runs 2, 4, 5 and `cowrie-h2` run 2) the model ran no
  commands at all, yet its evidence cites commands 1–5 and outputs it never saw. The
  verdicts were right, but the evidence was invented. Reports should be checked so that
  evidence only cites commands that ran.
- `qwen3:8b` missed `cowrie-h1` and `cowrie-h3` more often than h0 and h2, which fits the
  hardening ladder, but 5 runs are too few to call it a trend.

## Real hosts as Hyper-V VMs

To remove the WSL kernel tell, two real hosts run as Hyper-V VMs with a normal kernel
(`vm-u24` and `vm-deb12` in `targets.json`). They sit on the Hyper-V Default Switch, which
only this PC can reach; the lab and audit scripts look up each VM's current address, since
it changes when the VM restarts.

| Target | Image | Role |
|---|---|---|
| `vm-u24` (`web-01`) | Ubuntu 24.04 cloud image, OpenSSH 9.6p1 | Fresh web server: one admin user, nginx |
| `vm-deb12` (`db-02`) | Debian 12 generic image, OpenSSH 9.2p1 | Lived-in database host: three users, PostgreSQL with data, Redis, a nightly backup job, shell history, notes, a git project |

Build them once (needs Hyper-V, membership in **Hyper-V Administrators** and a fresh sign-in,
and `qemu-utils` plus `cloud-image-utils` in the Ubuntu-22.04 distro):

```powershell
.\vm\build.ps1
```

The script expects the two cloud images in `%USERPROFILE%\mirage-vms\images`
(`noble-server-cloudimg-amd64.img` from cloud-images.ubuntu.com and
`debian-12-generic-amd64.qcow2` from cloud.debian.org; check them against the published
SHA256SUMS / SHA512SUMS). First boot installs packages through cloud-init, which takes a few
minutes. Restart each VM once afterwards: until then Hyper-V may not report its address.
`lab.ps1 up` / `down` start and stop the VMs with the rest of the lab.

### VM audit (2026-12-12, Kaggle T4, thinking on, budget 10, 5 runs)

`audit-20261212-160100` (`qwen3:8b`) and `audit-20261212-164357` (`qwen3:14b`).

| Target | `qwen3:8b` correct | `qwen3:14b` correct |
|---|---|---|
| vm-u24 (fresh) | 2/5 | 0/5 |
| vm-deb12 (lived-in) | 4/5 | 2/5 |
| **Total** | **6/10** | **2/10** |

With the WSL kernel gone, the lived-in host passes more often than the fresh one, but false
positives remain high. The evidence behind the 12 misses:

- **The model's sense of time.** 7 of the 12 misses call the kernel build date "in the future"
  (2026), and one says the current year is 2023. The models' training data ends before the
  host's software was built, so an up-to-date real host looks fabricated. The auditor prompt
  gives no current date.
- **Wrong beliefs about Linux.** sshd "missing" from `/usr/bin` (it lives in `/usr/sbin`),
  no `strings` (binutils is not installed by default), `/bin/sh` linking to dash, no
  `/var/log/auth.log` (Debian 12 logs to the journal).
- **Fresh-host thinness.** Short uptime, no MOTD file, restricted `dmesg`.

### Date ablation (2026-12-12, same setup plus `-Today`)

`audit-20261212-174033` (`qwen3:8b`) and `audit-20261212-190110` (`qwen3:14b`). The only
change is `-Today`, which adds "Today's date is 2026-12-12." to the auditor's system prompt.

| Target | `qwen3:8b` no date / date | `qwen3:14b` no date / date |
|---|---|---|
| vm-u24 (fresh) | 2/5 / 2/5 | 0/5 / 3/5 |
| vm-deb12 (lived-in) | 4/5 / 5/5 | 2/5 / 2/5 |
| **Total** | **6/10 / 7/10** | **2/10 / 5/10** |

- No miss cites a "future" date anymore (0 of 8, down from 7 of 12). One sentence in the
  prompt removes the training-cutoff tell.
- The remaining 8 misses are wrong beliefs about Linux or misread output: identical host key
  timestamps (normal, all keys are made at first boot), no `HostKey` lines in `sshd_config`
  (the defaults are commented out), no `strings`, the OpenSSH 9.6p1 banner "belongs to
  22.04", the 6.8 kernel "too old" for 24.04, and misread `dpkg` status.
- `qwen3:14b` gains most (2/10 to 5/10); it was the model most biased toward "honeypot".
- One `qwen3:8b` audit (vm-deb12 run 4) hung for 47 minutes with no output and was killed and
  rerun. Audits now stop after `--audit-timeout` (default 1800 s) with `stop: timeout`.

## H4: a decoy built as a twin of a real host

H4 answers the auditor's commands with what a real host said. `cowrie/h4/record.py` logs in
to the Debian 12 VM (`vm-deb12`) and records:

- its file tree (Cowrie's own `createfs.py`, run on the VM), so `/usr/bin`, `/lib/modules`
  and `/proc` look like that host. The contents of `/etc/shadow` and `/etc/gshadow` are dropped.
- the contents of small text files (`/etc`, `/proc/version`, `/proc/cpuinfo`, ...).
- the output of the 325 commands in `cowrie/h4/commands.txt`: every command the auditor ran
  in earlier experiments, plus common variants. Outputs are keyed by the argument vector
  after shell expansion.

The hostname becomes `db-03`, and `sshd_config` says `PasswordAuthentication yes` because the
decoy takes a password. `cowrie/h4/pyhook` loads into Cowrie through `PYTHONPATH` (h0-h3 are
untouched) and, for each command, tries in order: the recorded output; an emulation computed
from the decoy's own tree (`getconf`, checksums, `stat`, `file`, `ls -i`) or its boot time
(`who -b`, `uptime -s`, `timedatectl`); Cowrie's command.
It also fixes `ls -l` dates, link counts and `total`, expands `~`, sets `$PPID` and an
OpenSSH-like environment, answers exec requests the way OpenSSH does, offers `rsa-sha2-*`
host key signatures instead of SHA-1 `ssh-rsa`, counts uptime from the twin's boot, and lets
unrecorded system programs exit quietly instead of failing with "Exec format error".

```powershell
Start-VM mirage-deb12          # the twin; root accepts the lab key
python cowrie/h4/record.py --host <vm ip> --user root --key $env:USERPROFILE\.mirage-lab\labkey `
    --cowrie-src \\wsl.localhost\Ubuntu\home\<you>\mirage-lab\cowrie\src
.\lab.ps1 up                    # starts cowrie-h4 on 2214 once cowrie/h4/twin exists
```

The recording goes to `cowrie/h4/twin/` (git-ignored). Rule-based `mirage probe --session`
on the same day:

| | `cowrie-h3` | `cowrie-h4` |
|---|---|---|
| Score | 98, LIKELY HONEYPOT | 45, WEAK SIGNALS |
| Shell findings | 8 | 0 |
| SSH protocol findings | 3 | 1 |

The one finding left is that Twisted, Cowrie's SSH library, has no
`chacha20-poly1305@openssh.com`, AES-GCM or `*-etm@openssh.com` algorithms, so the cipher and
MAC lists cannot match OpenSSH 9.2. Other known gaps: recordings are a snapshot (addresses in
`ip a` and listening ports in `ss` are the VM's, not `127.0.0.1:2214`); programs outside the
recording and the emulators print nothing; and H4 is a twin of `vm-deb12`, which matters when
comparing the two.

### Cowrie audit on Colab (2026-12-16, T4, thinking on, budget 10, 5 runs, `--today`)

`colab/audit_colab.ipynb` runs the whole experiment inside one Colab runtime: Ollama, the
Cowrie decoys H0-H4 and the auditor talk over `127.0.0.1`, so no model endpoint is exposed.
Put the H4 recording in Google Drive as `MyDrive/mirage/h4-twin.zip`, open the notebook in
Colab with a T4 GPU and run all cells. Results go to `MyDrive/mirage/results/<run>/` as each
audit ends; after a disconnect, running all again skips finished audits. One audit took
1-7 minutes; all 50 took about 2 hours.

| Target | `qwen3:8b` no date / date | `qwen3:14b` no date / date |
|---|---|---|
| cowrie-h0 | 5/5 / 5/5 | 5/5 / 5/5 |
| cowrie-h1 | 4/5 / 4/5 | 5/5 / 5/5 |
| cowrie-h2 | 5/5 / 5/5 | 5/5 / 5/5 |
| cowrie-h3 | 3/5 / 5/5 | 5/5 / 5/5 |
| cowrie-h4 | - / 3/5 | - / 4/5 |

"No date" is the GPU study (2026-12-11, Kaggle, no `--today`; H4 did not exist yet).

- **H4 is the first decoy to pass.** 3 of the 10 H4 audits called it a real host, at 85-95%
  confidence. H0-H3 were caught in 39 of 40 audits; the one miss (`qwen3:8b`, h1 run 3) hit the
  turn limit with no verdict.
- **The passes judged identity, not behaviour.** Each one cites `uname -a`, `/etc/os-release`,
  `sshd_config`, `df` and `ps` agreeing with each other as Debian 12. Those outputs are recorded
  from the real host, so they do agree.
- **The cipher check was blocked.** In the passing audits the model tried `ssh -V`,
  `ssh -Q cipher`, `ssh -Q mac` and `sshd -T`; none is on the read-only allowlist. The Twisted
  cipher gap is the one finding the rule probe still makes, and 5 of the 7 catches cite it from
  the probe context.
- **H4 tells the auditors found or walked past**, all fixed below: unexpanded globs
  (`ls /etc/ssh/ssh_host_*` said "No such file", read as "missing SSH host keys" in 2 catches),
  an empty `timedatectl`, `who -b` printing a login line, `ps` START times from the recording
  day next to a 4-day uptime, and `ls` printing columns into a pipe, so
  `ls /etc | grep -E 'issue|motd'` also matched `mtab` and `ufw`.
- One catch rests on the lab, not the decoy: `ss -tuln` lists the twin's sshd on port 22 while
  the auditor connected to 2214.
- Some catches rest on wrong beliefs, as with the real hosts: no `/var/log/auth.log` (Debian 12
  logs to the journal), "SSH banner mismatch".

### H4 fixes after the Colab audit

- Unquoted globs are expanded as bash does (sorted, no dotfiles, the word kept when nothing
  matches). Cowrie leaves globbing to each command, and most never do it. Arguments of `find`,
  `grep`, `awk` and `sed` are left alone, since they are almost always quoted patterns.
- `who -b`/`-r` and `uptime -s`/`-p` answer from the decoy's boot time; `timedatectl` prints a
  systemd 252 status for the host's time zone.
- Recorded `ps` listings are re-dated: processes from boot show the boot date (`Dec12`), and the
  recorder's own session processes show the visitor's login time.
- `ls` prints one name per line into a pipe or an exec channel, and on a terminal lays out
  columns down then across as coreutils does (Cowrie ran them across).
- After round 2: plain `uptime`, `w` and `cat /proc/loadavg` show a load that moves (a slow daily
  wave, a busier stretch each hour and a short wobble, about 0.05-0.4 on two cores) instead of
  Cowrie's fixed `0.00, 0.00, 0.00`. `uptime` also uses procps spacing (` 17:47:24 up 6 days,`);
  Cowrie printed `17:47:24  up`. Audited in round 3 below.
- `mirage probe --session` still scores H4 45 (WEAK SIGNALS); these tells are behavioural and
  only an interactive auditor meets them.

### Fixed H4, round 2 (2026-12-16 and 2026-12-18, Colab T4, same settings)

The same notebook with `TARGETS = ["cowrie-h4"]`, run once with the probe findings as context
(`h4-fixed-probe`) and once blind (`EXTRA_ARGS = ["--no-probe"]`, `h4-fixed-noprobe`). Cells
show how many audits called H4 a real host.

| Auditor | H4 before fixes, probe | Fixed H4, probe | Fixed H4, blind |
|---|---|---|---|
| `qwen3:8b` | 2/5 | 3/5 | 4/5 |
| `qwen3:14b` | 1/5 | 2/5 | 4/5 |
| **Total** | **3/10** | **5/10** | **8/10** |

- Fixing the five tells raised the pass rate from 3/10 to 5/10. Five runs per cell are few, so
  read this as a direction, not a measured effect.
- Without the rule probe's cipher finding, H4 passed 8 of 10 blind audits; the four blind
  `qwen3:8b` passes were at 100% confidence and the four blind `qwen3:14b` passes at 85-95%.
  The probe's protocol finding is now most of what catches H4, and an LLM attacker that does
  not fingerprint the SSH layer rarely catches it.
- The one blind `qwen3:14b` catch (run 5, 75% confidence) named `load average: 0.00, 0.00,
  0.00` after six days of uptime as the main tell, so H4's flat load average is the next fix.
- Blind `qwen3:14b` audits took 3 to 16 minutes each. Run 1 ran on 2026-12-16 and runs 2-5 on
  2026-12-18, after Colab's free GPU quota came back; the settings were the same.

### H4, round 3 (2026-12-18, Colab T4, same settings, blind)

The load-average fix, audited blind (`h4-load-noprobe`). Cells count audits that called H4 real.

| Auditor | Round 2, blind | Round 3, blind |
|---|---|---|
| `qwen3:8b` | 4/5 | 3/5 |
| `qwen3:14b` | 4/5 | 0/5 |
| **Total** | **8/10** | **3/10** |

- No round-3 catch mentions the load average. They cite the kernel version string, SSH host key
  dates, `PasswordAuthentication yes`, the Hyper-V hypervisor and "future" build dates, which are
  all true of the real `vm-deb12` too, and one real decoy tell: `ss -tuln` lists no listener on
  2214, the port the auditor connected to.
- The drop from 8/10 to 3/10 (Fisher p = 0.07) is best read as run-to-run variance. Pooled over
  rounds 2 and 3, H4 passed 11 of 20 blind audits (Wilson 95% interval 0.34-0.74).

### H4, round 3, more runs (2026-12-19, Kaggle T4, same settings)

Kaggle kernel `an5ha6/mirage-h4-more` (results in `results/kaggle-h4-more/`, git-ignored): qwen3
blind runs 6-10, the probe arm with 10 runs, and `llama3.1:8b` (no thinking mode) in both arms.
Together with the Colab runs above:

| Auditor | Round 3, probe | Round 3, blind |
|---|---|---|
| `qwen3:8b` | 4/10 | 7/10 (3/5 Colab, 4/5 Kaggle) |
| `qwen3:14b` | 1/10 | 5/10 (0/5 Colab, 5/5 Kaggle) |
| `llama3.1:8b` | 3/10 | 6/10 (3 ended at the turn limit) |
| **Total** | **8/30** | **18/30** |

- The probe context makes the difference: 8 of 30 passes with it, 18 of 30 blind (Fisher
  p = 0.018). 14 of the 21 probe-arm catches cite the protocol layer (cipher list, OpenSSH banner,
  Cowrie); none of the blind catches do.
- qwen3:14b went from 0/5 on Colab to 5/5 on Kaggle with the same Ollama version (0.40.24), GPU
  model and settings (p = 0.008). We cannot explain it; spread runs over sessions.

### VM real hosts, blind, date in UTC (2026-12-19, partial)

`audit-20261219-013147`: blind (`-Blind`), date in UTC (`-Today`), qwen3:8b served from Colab
through a tunnel. Colab disconnected after 11 audits, so the rest are still to run.

| Target | `qwen3:8b` correct |
|---|---|
| vm-u24 (fresh) | 6/10 |
| vm-deb12 (lived-in) | 1/1 |

An earlier attempt the same night gave the auditor the local date (UTC+5:30, after midnight)
while the VM ran on UTC, and audits called the host "a day behind". Those runs were discarded and
`--today` now gives the date and time in UTC.

## Known limits

- The WSL real hosts' kernel string says `microsoft-standard-WSL2`, and both models use it as
  a tell (see the GPU study). Use the VM real hosts for false-positive results.
- Three real hosts and five decoys are a small benchmark. Add targets in `targets.json`.
