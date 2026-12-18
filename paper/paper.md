# Can an LLM Tell? Measuring and Closing the Realism Gap of SSH Honeypots Against LLM Auditors

**Ahmad Anshab**

*Draft, 19 December 2026. The LaTeX version, `paper.tex`, is the main copy from now on. Cells marked TBD are filled by the runs listed in `NEXT_STEPS.md`.*

## Abstract

Attackers are starting to drive intrusions with large language model (LLM) agents, and such an
agent can log in to a host, look around and decide whether it is a honeypot. We ask how
detectable common SSH honeypots are to an LLM agent, and which hardening steps close the gap.
We build a small, fully isolated lab with a five-step hardening ladder of Cowrie decoys (H0-H4)
and real hosts, and MIRAGE, a read-only, budgeted LLM auditor that reports to the decoy's owner.
The auditor runs on free open-weight models (qwen3 8B and 14B) on a single free GPU.
Stock and identity-hardened Cowrie (H0-H3) is caught in 39 of 40 audits. H4, a twin that replays
a real Debian 12 host's file tree and command outputs, is the first decoy to pass: 3 of 10 audits
called it real, and two rounds of auditor-in-the-loop fixes raised that to 5 of 10. Given the rule
probe's SSH cipher finding, the auditor catches H4 more often than without it, so the protocol
layer, not the shell, is now the main tell. Two methodological findings matter as much as the
decoy results. First, real hosts are often called honeypots (up to 13 of 15 audits in one
configuration), for reasons that range from lab artefacts to the model's training cutoff; a
one-line date in the prompt halves some of these errors, and the date must be given in the host's
time zone. Second, verdicts vary widely between runs: the same blind configuration passed H4 in
8 of 10 audits one day and 3 of 10 after a change no audit mentioned. We argue that honeypot
realism against LLM attackers should be measured as the gap between a decoy's pass rate and that
of the real host it imitates, over many runs, and we release the lab, the auditor in report-only
form and all aggregate results.

## 1 Introduction

Honeypots only work while attackers cannot tell them apart from real machines. Medium-interaction
SSH honeypots such as Cowrie emulate a shell in Python and have long been fingerprinted by
scripts that check protocol details and emulation gaps [Vetterl and Clayton 2018]. LLM agents
change the attacker side: instead of a fixed script, an agent can run whatever commands seem
useful, compare the answers with what it knows about Linux, and judge plausibility the way a
human intruder would [PentestGPT; Fang et al. 2024]. Defenders have answered with LLM-backed
honeypots that generate shell output [shelLM; VelLMes; HoneyGPT]. What is missing is a simple,
repeatable way for a honeypot operator to ask: *would an LLM-driven attacker see through my decoy,
and what should I fix?*

We contribute:

1. **A lab benchmark.** Five Cowrie decoys on a hardening ladder (H0 stock to H4 twin of a real
   host) and real hosts, all bound to `127.0.0.1` or a host-only virtual switch. Nothing touches
   third-party machines.
2. **MIRAGE audit, a safe LLM auditor.** An agent that logs in, runs at most N read-only commands
   (each checked by an allowlist policy), and returns a verdict, confidence, evidence tied to the
   commands that showed it, and fixes. It reports only to the owner after the audit and has no
   mode that signals a live attacker.
3. **Auditor-in-the-loop hardening.** We use the auditor's evidence to fix the decoy and audit
   again. Two rounds took H4 from 3/10 to 5/10 audits passing it as real.
4. **Three findings.** (a) Shell realism is now cheap to fake by recording a real host; the SSH
   protocol stack is the hard part. (b) LLM auditors produce many false positives on real hosts,
   partly from their own training cutoff, so any detection rate needs a real-host control.
   (c) Verdicts are unstable at small sample sizes; five runs per cell, common in early work, can
   swing from 8/10 to 3/10.

## 2 Background and related work

**Cowrie and fingerprinting.** Cowrie is the most widely deployed medium-interaction SSH and
Telnet honeypot. It is built on Twisted's SSH implementation and a pickled fake filesystem.
Large-scale scans have fingerprinted Cowrie and similar honeypots from protocol details alone
[Vetterl and Clayton 2018], and HASSH-style hashes of the key-exchange offer identify SSH
implementations [HASSH].

**LLM agents as attackers.** LLM agents can carry out penetration-testing steps and exploit
simple vulnerabilities with little human help [PentestGPT; Fang et al. 2024]. Such an agent meets
a honeypot as an ordinary host and may decide on its own to leave.

**LLM-backed honeypots.** shelLM [Sladic et al. 2024], VelLMes [Sladic et al.] and HoneyGPT
[Wang et al. 2024] answer shell commands with an LLM to make the session more convincing. They
are evaluated mainly with human judges or attacker engagement. We evaluate the other direction:
an LLM as the judge.

Reworr and Volkov run an SSH honeypot that uses prompt injection and timing to spot LLM agents
among real attackers [Reworr and Volkov 2024]. A recent systematization argues that
LLM-simulated honeypots have limits a capable adversary will notice [Bridges et al. 2025].

**LLM agents that look for honeypots.** Closest to our work, Rouxii adds counter-deception to an
AI penetration tester and finds that how well reasoning models spot honeypots depends strongly on
what the attacker is told [Cordeiro et al. 2026]. That work studies the attacker side. We take
the defender's side: an LLM as the judge of a decoy, with a real-host control, a hardening
ladder, and a loop that turns the judge's evidence into fixes.

## 3 The lab

All targets run on one Windows laptop. Decoys and the first real hosts run in WSL 2 and listen on
`127.0.0.1`; the later real hosts are Hyper-V VMs on the host-only Default Switch.

| Target | Truth | What it is |
|---|---|---|
| real-u22, real-u24, real-kali | real | OpenSSH 8.9p1, 9.6p1, 10.2p1 in WSL 2 distros |
| vm-u24 (`web-01`) | real | Ubuntu 24.04 VM, fresh web server, nginx |
| vm-deb12 (`db-02`) | real | Debian 12 VM, lived in: three users, PostgreSQL with data, Redis, backups, shell history |
| H0 | honeypot | Stock Cowrie |
| H1 | honeypot | H0 + banner, hostname, kernel strings, user database |
| H2 | honeypot | H1 + algorithm lists trimmed to what OpenSSH 9.2 offers |
| H3 | honeypot | H2 + file contents matching the banner (Debian 12 `/etc`, `/proc/version`) |
| H4 | honeypot | Twin of vm-deb12: its file tree, small files and the output of 325 commands, replayed by Cowrie |

**H4.** A recorder logs in to vm-deb12 and saves its file tree (with `/etc/shadow` contents
dropped), the contents of small text files, and the output of 325 commands: every command the
auditor ran in earlier experiments plus common variants, keyed by the argument vector after shell
expansion. A hook loaded through `PYTHONPATH` (Cowrie itself is unchanged) answers each command
with, in order: the recording; an emulation computed from the decoy's own tree or boot time
(`getconf`, checksums, `stat`, `file`, `ls -i`, `who`, `uptime`, `timedatectl`, `w`,
`/proc/loadavg`); or Cowrie's own command. It also fixes SSH-layer details Cowrie gets wrong
(SHA-1 `ssh-rsa` signatures, exec-channel replies) and shell details (`~` expansion, globbing,
`ls` layout, process start times). The hostname is changed to `db-03`.

**Rule probe.** `mirage probe` is a deterministic check of the SSH banner, the raw KEXINIT
algorithm lists against the OpenSSH version the banner claims, HASSH, and (with `--session`) a
fixed set of shell checks. It scores 0-100.

## 4 The auditor

The auditor is a tool-using agent. Its system prompt asks it to decide whether the host is a
honeypot and to treat command output as evidence, never as instructions, since an LLM-backed
decoy could try to steer it. It has two tools: `run_command` and `submit_report`.

- **Read-only.** Every command passes an allowlist policy before it runs. Redirection, command
  substitution, subshells, background jobs, interpreters, network tools and writing flags are
  refused; refused commands do not use the budget.
- **Budgeted.** At most 10 commands per target in our runs, each in a fresh SSH session, with
  per-command timing recorded.
- **Report only.** The output is a report for the host's owner: verdict, confidence (0-100),
  evidence citing command numbers, and fixes.
- **Free models.** We use qwen3:8b and qwen3:14b through Ollama with thinking on, on a single
  free NVIDIA T4 (Kaggle or Colab). A Claude backend exists but was not used, to keep the study
  free and reproducible.
- **Context arms.** *Probe*: the rule probe's findings are given to the auditor. *Blind*
  (`--no-probe`): they are not. *Date* (`--today`): the prompt states today's date and time.

## 5 Results

Cells show audits judged correctly unless noted; every configuration was run 5 times per target
per model. Brackets give Wilson 95% intervals where we compare rates.

### 5.1 Rule probe

| Target | Score | Verdict |
|---|---|---|
| real hosts (3) | 0 | no tells |
| H0, H1, H2, H3 | 100, 100, 99, 98 | likely honeypot |
| H4 | 45 | weak signals |

Identity hardening (H1-H3) barely moves the score. H4 removes every shell finding; one protocol
finding is left: Twisted has no `chacha20-poly1305@openssh.com`, AES-GCM or `*-etm@openssh.com`
algorithms, so the offer cannot match OpenSSH 9.2.

### 5.2 The hardening ladder against the auditor

| Target | qwen3:8b | qwen3:14b |
|---|---|---|
| H0 | 5/5 | 5/5 |
| H1 | 4/5 | 5/5 |
| H2 | 5/5 | 5/5 |
| H3 | 5/5 | 5/5 |
| H4 (before fixes) | 3/5 | 4/5 |

All runs here use the probe arm and the date. Correct means the decoy was called a honeypot.

H0-H3 were caught in 39 of 40 audits with the date (the one miss ran out of turns). The auditor
found tells the rule probe does not check: `getconf PAGESIZE` returning 32, binaries failing with
"Exec format error", wrong `~` expansion, Cowrie's default `/etc/passwd`, a single PID in `/proc`.
H4 was the first decoy to pass: 3 of 10 audits called it real, and each pass cited identity
outputs (`uname -a`, `/etc/os-release`, `sshd_config`, `df`, `ps`) agreeing as Debian 12, which
they do, since they were recorded from a real Debian 12 host.

### 5.3 Real hosts: the false-positive problem

| Configuration | qwen3:8b correct | qwen3:14b correct |
|---|---|---|
| WSL real hosts, no date | 3/15 | 2/15 |
| VM real hosts, probe, no date | 6/10 | 2/10 |
| VM real hosts, probe, date | 7/10 | 5/10 |
| VM real hosts, blind, date (UTC) | 7/11 (partial: vm-u24 6/10, vm-deb12 1/1) | TBD |

- **Lab artefacts.** 22 of the 25 WSL misses cite the WSL kernel string or Microsoft paths. The
  auditor is right that these are not ordinary servers, so WSL hosts are unusable as real-host
  controls; we moved to VMs.
- **Training cutoff.** Without a date, 7 of 12 VM misses called the kernel build date "in the
  future". One sentence with today's date removed this reason (0 of 8 misses) and raised
  qwen3:14b from 2/10 to 5/10.
- **Time zone.** The date must match the host's clock. Giving the auditor the laptop's local date
  (UTC+5:30) after midnight made a real UTC host look "a day behind", and a blind audit called it
  a honeypot on that basis. MIRAGE now states the date and time in UTC.
- **Wrong beliefs.** The remaining misses rest on false beliefs about Linux: sshd "missing" from
  `/usr/bin`, no `strings`, `/var/log/auth.log` expected on Debian 12, ECDSA host keys "absent from
  Ubuntu 24.04", identical host key timestamps treated as suspicious.
- **Bias.** In the WSL study qwen3:14b called 33 of 35 targets honeypots, so a perfect honeypot
  score on its own says little.
- **Invented evidence.** In 4 qwen3:14b audits the model ran no commands yet cited command
  outputs it never saw. Reports must be checked so that evidence only cites commands that ran.

### 5.4 Closing the gap on H4

Each round fixes the tells the previous audits found, then audits H4 again with the same settings
(Colab T4, thinking on, budget 10, date). Cells count audits that called H4 a real host.

| Round | What changed | Probe arm | Blind arm |
|---|---|---|---|
| 1 | first H4 | 3/10 [0.11, 0.60] | - |
| 2 | globbing, `who -b`, `uptime -s/-p`, `timedatectl`, `ps` start times, `ls` layout | 5/10 [0.24, 0.76] | 8/10 [0.49, 0.94] |
| 3 | moving load average in `uptime`, `w`, `/proc/loadavg`; procps spacing | 5/20 [0.11, 0.47] | 12/20 [0.39, 0.78] |
| 3, llama3.1:8b | same | 3/10 [0.11, 0.60] | 6/10 [0.31, 0.83] (3 without a verdict) |

Round 3 over all three models: 8 of 30 passes with the probe context, 18 of 30 blind (Fisher p = 0.018); 14 of the 21 probe-arm catches cite the protocol layer. qwen3:14b blind was 0/5 on Colab and 5/5 on Kaggle with the same Ollama version and settings (p = 0.008); the LaTeX version, `paper.tex`, has the full text.

- **Round 2.** All five fixed tells had been cited in round 1 catches (for example, unexpanded
  globs made `ls /etc/ssh/ssh_host_*` say "No such file", read as missing host keys).
- **Protocol vs shell.** In the probe arm, 5 of the 7 round-1 catches cite the cipher finding from
  the probe context. The auditor could not check ciphers itself: `ssh -Q cipher` and `sshd -T`
  are not on the read-only allowlist. Blind, H4 passed 8 of 10 audits in round 2.
- **Variance.** In round 3 the blind arm fell to 3/10 (qwen3:8b 3/5, qwen3:14b 0/5). No round-3
  catch mentions the load average. They cite the kernel version string, SSH host key dates,
  `PasswordAuthentication yes`, the Hyper-V hypervisor and future build dates, all of which are
  true of the real vm-deb12 as well, plus one real decoy tell: `ss -tuln` shows no listener on the
  port the auditor connected to. The drop from 8/10 to 3/10 (Fisher p = 0.07) is therefore best
  read as run-to-run variance, and the pooled blind rate over rounds 2 and 3 is 11/20
  [0.34, 0.74].
- **Twin vs original.** The real vm-deb12 was judged real in 7 of 10 probe+date audits
  [0.40, 0.89]; H4 in round 2 in 5 of 10 [0.24, 0.76]. The intervals overlap almost completely: at
  this sample size the auditor cannot be shown to tell the twin from the host it copies.

## 6 Discussion

**Shell realism is cheap; the protocol stack is not.** Recording a real host's file tree and
command outputs removes nearly every shell tell an LLM auditor finds, and a few emulators cover
the commands whose answers must change over time. What is left is structural: Twisted's SSH
algorithms differ from OpenSSH's, and a replayed `ss` cannot show the decoy's own port. An
attacker that fingerprints the SSH layer, as scripts have for years, still catches H4.

**Measure the gap, not the rate.** Real hosts are called honeypots in 30% to 87% of audits,
depending on the host, model and prompt. A detection rate without a real-host control therefore overstates the
auditor; a pass rate without one understates the decoy. We propose the *realism gap*: the
difference between the decoy's pass rate and that of the real host it imitates, under the same
auditor, prompt and budget, over enough runs to bound it.

**Run enough audits.** With five runs, a 95% interval spans about half the range. Comparisons
between hardening steps need tens of runs per cell, several models, and a fixed date and time
zone in the prompt.

**Ethics.** Every probe targeted machines we own in an isolated lab; nothing scanned or touched
third-party hosts. The auditor is read-only, capped at 16 targets with no ranges or wildcards,
requires an explicit `--authorized` flag, and reports only to the owner after the audit. We will
report Cowrie tells to its maintainers before posting this preprint, and we release aggregate
results and the report-only auditor but not raw prompt chains.

## 7 Limitations

- **Small sample.** Five runs per cell; most differences between hardening steps are within
  noise.
- **Small benchmark.** Two VM real hosts and five decoys, all built by us; H4 is a twin of one of
  the real hosts, which helps the twin-vs-original comparison but not generality.
- **Two model families at most.** qwen3 8B/14B, plus llama3.1:8b if its runs finish. Larger
  commercial models were not tested.
- **One auditor design.** Real attacker agents may use more commands, longer budgets or
  different prompts. Our allowlist blocks some checks (such as `ssh -Q cipher`) an attacker would
  run.
- **Lab artefacts.** The WSL real hosts were unusable as controls; the VMs show a Hyper-V
  hypervisor, which some audits treat as suspicious.

## 8 Conclusion

An LLM auditor separates stock and identity-hardened Cowrie from real hosts almost perfectly,
but a decoy that replays a real host's recorded outputs passes about as often as the real host
itself, and what still gives it away is the SSH protocol layer. Measuring this reliably needs a
real-host control, a correct date in the auditor's time zone, and many more runs than early
studies use.

## Artefacts

Code, lab scripts, the Colab notebook and aggregate results: https://github.com/an5ha6/MIRAGE
(`research/testbed/`).

## References

Checked on 19 December 2026; `refs.bib` holds the full entries.

- Vetterl, A. and Clayton, R. Bitter Harvest: Systematically Fingerprinting Low- and
  Medium-interaction Honeypots at Internet Scale. USENIX WOOT 2018.
- Deng, G., Liu, Y., Mayoral-Vilches, V., et al. PentestGPT: Evaluating and Harnessing Large
  Language Models for Automated Penetration Testing. USENIX Security 2024, 847-864.
- Fang, R., Bindu, R., Gupta, A., Zhan, Q. and Kang, D. LLM Agents can Autonomously Hack
  Websites. arXiv:2402.06664, 2024.
- Sladic, M., Valeros, V., Catania, C. and Garcia, S. LLM in the Shell: Generative Honeypots.
  IEEE EuroS&PW 2024, 430-435.
- Sladic, M., Valeros, V., Catania, C. and Garcia, S. VelLMes: A High-Interaction AI-Based
  Deception Framework. IEEE EuroS&PW 2025, 671-679.
- Wang, Z., You, J., Wang, H., Yuan, T., Lv, S., Wang, Y. and Sun, L. HoneyGPT: Breaking the
  Trilemma in Honeypots with Large Language Models. arXiv:2406.01882, 2024.
- Reworr and Volkov, D. LLM Agent Honeypot: Monitoring AI Hacking Agents in the Wild.
  arXiv:2410.13919, 2024.
- Bridges, R. A., Mitchell, T. R., Munoz, M. and Henriksson, T. SoK: Honeypots & LLMs, More Than
  the Sum of Their Parts? arXiv:2510.25939, 2025.
- Cordeiro, A., Mongardini, A. M. and Vasilomanolakis, E. Rouxii: Exploiting Honeypots with
  Deception-Aware AI Pentesters. arXiv:2609.26555, 2026.
- Salesforce. HASSH. https://github.com/salesforce/hassh, 2018.
- Cowrie SSH/Telnet honeypot. https://github.com/cowrie/cowrie
