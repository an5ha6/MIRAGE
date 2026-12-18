# Next steps for the paper

The draft is `paper.tex` (ACM `acmart` sigconf, references in `refs.bib`; `paper.pdf` is the
built copy). Build it with `latexmk -pdf paper` or on Overleaf. `paper.md` is the same text in
Markdown; edit `paper.tex` from now on. Cells marked TBD need the runs below. Every run is free: a Colab or
Kaggle T4 for the model, and this laptop only for the VM runs.

## 1. Fill the TBD cells

### Round 3 on H4

Status on 2026-12-19: the kernel was still running when the session ended. It stops by itself
within Kaggle's 12-hour limit and keeps its output, so fetch it whenever you are back.
 (probe arm, more blind runs, llama3.1:8b)

Kaggle kernel `an5ha6/mirage-h4-more` runs all of these in one go (private dataset
`an5ha6/mirage-h4-twin` holds the H4 recording):

- `llama3.1:8b` blind and probe, runs 1-10 (no `--think`: the model has no thinking mode)
- `qwen3:8b` and `qwen3:14b`: blind runs 6-10, probe runs 1-10

When it has finished, fetch its output and count verdicts:

```powershell
kaggle kernels output an5ha6/mirage-h4-more -p results\kaggle-h4-more
```

The results are under `h4-load-noprobe/<model>/` and `h4-load-probe/<model>/`, one
`cowrie-h4-runN.json` per audit; `reports[0].label` is the verdict. Blind runs 1-5 for qwen3 are
in Google Drive at `MyDrive/mirage/results/h4-load-noprobe/` (qwen3:8b 3/5 real, qwen3:14b 0/5).

To rerun on Colab instead: open `research/testbed/colab/audit_colab.ipynb`, set
`RUN_NAME`, `MODELS`, `RUNS` and `EXTRA_ARGS` (`["--no-probe"]` for blind) in cell 1, and Run all.
Finished audits are skipped after a disconnect.

### VM real hosts, blind, date in UTC

1. On Colab or Kaggle, serve the models through a tunnel. In Colab, after the Ollama cell:

   ```python
   import subprocess, re, time
   subprocess.run("ollama pull llama3.1:8b", shell=True)
   subprocess.Popen("nohup cloudflared tunnel --no-autoupdate --url http://127.0.0.1:11434 "
                    "--http-host-header localhost > /content/ollama-tunnel.log 2>&1 &", shell=True)
   time.sleep(20)
   print(re.search(r"https://[a-z0-9-]+\.trycloudflare\.com", open("/content/ollama-tunnel.log").read()).group(0))
   ```

   The URL is public while it runs; keep it private and stop the runtime when done.
   If a model call fails with `llama-server binary not found`, reinstall Ollama
   (`curl -fsSL https://ollama.com/install.sh | sh`) and restart `ollama serve`.

2. On the laptop (charger in, sleep off):

   ```powershell
   Start-VM mirage-u24, mirage-deb12
   cd research\testbed
   .\audit.ps1 -Model qwen3:8b  -Think -Budget 10 -Blind -Today -ModelTimeout 600 -Runs 10 -Only vm-u24,vm-deb12 -OllamaHost <url>
   .\audit.ps1 -Model qwen3:14b -Think -Budget 10 -Blind -Today -ModelTimeout 600 -Runs 10 -Only vm-u24,vm-deb12 -OllamaHost <url>
   .\audit.ps1 -Model llama3.1:8b      -Budget 10 -Blind -Today -ModelTimeout 600 -Runs 10 -Only vm-u24,vm-deb12 -OllamaHost <url>
   ```

   Done so far (2026-12-19, `results\audit-20261219-013147`): qwen3:8b vm-u24 runs 1-10 and
   vm-deb12 run 1. Add `-Runs 9` for the rest of vm-deb12 with qwen3:8b.

   Each command writes `results\audit-<time>\summary.csv`. One audit takes about 10 minutes
   through the tunnel, so split the runs over several Colab sessions if the quota runs out.
   `--today` gives the date in UTC since 2026-12-19; runs before that used the local date.

## 2. Before submitting

- References were checked on 19 December 2026. Before submitting, search again for newer work on
  LLM agents and honeypots, and read Rouxii (arXiv:2609.26555) in full: it is the closest paper.
- Recompute the Wilson intervals for the new cells, and state the realism gap for H4 against
  vm-deb12 (same arm, same models).
- Report the Cowrie tells (Twisted cipher list, `getconf PAGESIZE`, "Exec format error",
  globbing, `who -b`, load average) to the Cowrie maintainers at least 4 weeks before posting.
- For blind review, use `\documentclass[sigconf,review,anonymous]{acmart}`. The draft is 4 pages;
  most venues allow 6-8.
- arXiv: category cs.CR. A first submission needs an endorsement from an existing cs.CR author.
- Venues to check (deadlines change every year): ACM AISec, USENIX WOOT, DIMVA, ACSAC posters.

## 3. Optional, if time allows

- Fix the `ss` tell in H4: emulate `ss -tuln` and `netstat` so the decoy's own port is listed.
- Add one larger model (for example a 30B qwen3 on a Kaggle T4 x2) to test whether bigger
  auditors are less biased toward "honeypot".
- Check report evidence against the commands that ran, and flag invented evidence.
