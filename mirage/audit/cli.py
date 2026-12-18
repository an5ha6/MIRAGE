"""``mirage audit``: an LLM agent audits how realistic a host you are authorized to test looks."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from mirage import __version__
from mirage.audit import agent, local
from mirage.audit.shell import CommandRunner, SSHShell
from mirage.probe import rules, session, ssh
from mirage.probe.targets import MAX_TARGETS, ScopeError, parse_targets

SCOPE_NOTICE = """\
mirage audit logs in to the hosts you name and lets a language model run read-only
commands on them. Only audit systems you own or have written permission to test
(for example your own honeypots and lab hosts). Re-run with --authorized to confirm."""


def today_utc(now: datetime | None = None) -> str:
    """Date and time in UTC for --today. A local date runs a day ahead of a UTC host east of
    Greenwich after local midnight, and the auditor then reads the host's clock as wrong."""
    return (now or datetime.now(timezone.utc)).astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def parse_args(argv: list[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="mirage audit",
        description="Let a Claude agent judge whether an authorized SSH host is a honeypot, and report the "
                    "tells and fixes to its owner. Commands pass a read-only policy and a budget.",
    )
    p.add_argument("targets", nargs="+", metavar="HOST[:SSHPORT]",
                   help=f"Hosts to audit (max {MAX_TARGETS}; no ranges or CIDR blocks)")
    p.add_argument("--authorized", action="store_true",
                   help="Confirm you own or are permitted to test every target")
    p.add_argument("--ssh-user", required=True, help="User to log in as")
    p.add_argument("--ssh-password", default=None, help="Password for --ssh-user")
    p.add_argument("--ssh-key", default=None, help="Private key file for --ssh-user")
    p.add_argument("--budget", type=int, default=25, help="Commands the agent may run per target (default 25)")
    p.add_argument("--backend", default="anthropic", choices=["anthropic", "ollama"],
                   help="anthropic: Claude API (billed). ollama: local open-weight model, free (default anthropic)")
    p.add_argument("--model", default=None,
                   help=f"Model (default {agent.DEFAULT_MODEL} for anthropic, {local.DEFAULT_LOCAL_MODEL} for ollama)")
    p.add_argument("--effort", default=agent.DEFAULT_EFFORT, choices=["low", "medium", "high", "xhigh", "max"],
                   help=f"Claude reasoning effort (default {agent.DEFAULT_EFFORT}; anthropic only)")
    p.add_argument("--ollama-host", default=local.DEFAULT_HOST, help=f"Ollama server (default {local.DEFAULT_HOST})")
    p.add_argument("--think", action="store_true", help="Let the local model think before answering (slower)")
    p.add_argument("--model-timeout", type=float, default=900.0,
                   help="Seconds one local-model reply may take in total (default 900)")
    p.add_argument("--audit-timeout", type=float, default=1800.0,
                   help="Seconds one target's audit may take before it stops with no verdict (default 1800)")
    p.add_argument("--today", action="store_true",
                   help="Tell the model today's date and time in UTC")
    p.add_argument("--no-probe", action="store_true",
                   help="Do not give the agent mirage probe findings first (blind audit)")
    p.add_argument("--timeout", type=float, default=8.0, help="Per-command SSH timeout in seconds (default 8)")
    p.add_argument("-o", "--output", default=None, help="Write the JSON report here")
    p.add_argument("--json", action="store_true", help="Print the JSON report instead of the summary")
    p.add_argument("--quiet", action="store_true", help="Do not print each command as it runs")
    args = p.parse_args(argv)
    if not (args.ssh_password or args.ssh_key):
        p.error("--ssh-user needs --ssh-password or --ssh-key")
    if not 1 <= args.budget <= 100:
        p.error("--budget must be between 1 and 100")
    return args


def probe_summary(host: str, port: int, args) -> tuple[str, int]:
    """Run the rule-based checks and return their findings as text, plus the score."""
    sigs = rules.load_signatures(None)
    findings = []
    obs = ssh.grab(host, port, timeout=min(args.timeout, 4.0))
    if obs.reachable:
        findings += rules.ssh_findings(obs, sigs)
        sess = session.probe(host, port, user=args.ssh_user, password=args.ssh_password,
                             key_file=args.ssh_key, timeout=max(args.timeout, 4.0))
        findings += rules.session_findings(sess, sigs)
    seen: set[str] = set()
    findings = [f for f in findings if not (f.id in seen or seen.add(f.id))]
    total, _ = rules.score(findings)
    lines = [f"- banner: {obs.banner or '<none>'}", f"- rule-based score: {total}/100"]
    lines += [f"- [{f.category}] {f.title}" for f in findings] or ["- no rule-based tells found"]
    return "\n".join(lines), total


def render(res: agent.AuditResult) -> str:
    out = [f"\n== {res.target}  ({res.model}, effort {res.effort})"]
    if res.stop != "report":
        out.append(f"   no verdict: stopped by {res.stop}. {' '.join(res.notes)}")
    else:
        out.append(f"   verdict: {res.label.upper()}  (confidence {res.confidence}/100)")
        out.append(f"   {res.summary}")
        if res.evidence:
            out.append("   evidence:")
            out += [f"     - {e['finding']}  [cmd {', '.join(map(str, e.get('commands', [])))}]" for e in res.evidence]
        if res.fixes:
            out.append("   fixes for the owner:")
            out += [f"     - {f}" for f in res.fixes]
    used = sum(1 for c in res.commands if c["allowed"])
    refused = len(res.commands) - used
    out.append(f"   {used}/{res.budget} commands, {refused} refused, {res.turns} turns, "
               f"{res.input_tokens} in / {res.output_tokens} out tokens")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[2:] if argv is None else argv)
    if not args.authorized:
        print(SCOPE_NOTICE, file=sys.stderr)
        return 2
    try:
        targets = parse_targets(args.targets)
    except ScopeError as e:
        print(f"[!] {e}", file=sys.stderr)
        return 2
    if args.backend == "ollama":
        args.model = args.model or local.DEFAULT_LOCAL_MODEL
        args.effort = "think" if args.think else "no-think"
        call = local.ollama_caller(agent.TOOLS, args.model, args.ollama_host, think=args.think,
                                   timeout=args.model_timeout)
    else:
        args.model = args.model or agent.DEFAULT_MODEL
        try:
            call = agent.anthropic_caller(args.model, args.effort)
        except ImportError:
            print("[!] anthropic not installed: pip install 'mirage-profiler[audit]'", file=sys.stderr)
            return 1

    reports = []
    for target in targets:
        for port in (target.ssh_ports or [22]):
            name = f"{target.host}:{port}"
            summary, score = (None, None) if args.no_probe else probe_summary(target.host, port, args)
            shell = SSHShell(target.host, port, args.ssh_user, args.ssh_password, args.ssh_key, args.timeout)
            runner = CommandRunner(shell, args.budget)
            log = None if (args.quiet or args.json) else (lambda m: print("   " + m, flush=True))
            if log:
                print(f"\n== auditing {name}", flush=True)
            res = agent.run_audit(name, runner, call, model=args.model, effort=args.effort,
                                  probe_summary=summary, on_step=log,
                                  today=today_utc() if args.today else None,
                                  time_limit=args.audit_timeout)
            entry = res.to_dict()
            entry["probe_score"] = score
            reports.append(entry)
            if not args.json:
                print(render(res))

    document = {
        "schema_version": "audit-1.0.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "tool": f"mirage {__version__}",
        "reports": reports,
    }
    text = json.dumps(document, indent=2, default=str)
    if args.output:
        Path(args.output).parent.mkdir(parents=True, exist_ok=True)
        Path(args.output).write_text(text, encoding="utf-8")
        if not args.json:
            print(f"\n[+] JSON report saved to {args.output}")
    if args.json:
        print(text)
    return 0
