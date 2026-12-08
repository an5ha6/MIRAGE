"""``mirage probe``: score how much a host you are authorized to test looks like a honeypot."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from mirage import __version__
from mirage.probe import report as rpt
from mirage.probe import rules, services, session, ssh
from mirage.probe.targets import MAX_TARGETS, ScopeError, Target, parse_ports, parse_targets

SCOPE_NOTICE = """\
mirage probe actively connects to the hosts you name. Only probe systems you
own or have written permission to test (for example your own honeypots and
decoys, or an engagement in scope). Re-run with --authorized to confirm."""


def parse_args(argv: list[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="mirage probe",
        description=(
            "Audit how realistic a decoy is: fingerprint SSH and common services on hosts you are "
            "authorized to test and score how much they look like a honeypot (0-100), with the evidence."
        ),
    )
    p.add_argument("targets", nargs="+", metavar="HOST[:SSHPORT[,SSHPORT]]",
                   help=f"Hosts to probe (max {MAX_TARGETS}; no ranges or CIDR blocks)")
    p.add_argument("--authorized", action="store_true",
                   help="Confirm you own or are permitted to test every target")
    p.add_argument("--ports", default=None,
                   help="Comma-separated port profile to check (default: built-in list of ~30; 'none' to skip)")
    p.add_argument("--session", action="store_true",
                   help="Also log in over SSH: try a random password, then run read-only shell checks "
                        "(needs paramiko: pip install 'mirage-profiler[session]')")
    p.add_argument("--ssh-user", default=None, help="User for shell checks (with --ssh-password or --ssh-key)")
    p.add_argument("--ssh-password", default=None, help="Password for --ssh-user")
    p.add_argument("--ssh-key", default=None, help="Private key file for --ssh-user")
    p.add_argument("--signatures", default=None, help="Use this signatures JSON instead of the built-in one")
    p.add_argument("--timeout", type=float, default=3.0, help="Per-connection timeout in seconds (default 3)")
    p.add_argument("--delay", type=float, default=0.05, help="Pause between port checks in seconds (default 0.05)")
    p.add_argument("-o", "--output", default=None, help="Write the full JSON report here")
    p.add_argument("--json", action="store_true", help="Print the JSON report to stdout instead of the summary")
    p.add_argument("--no-color", action="store_true", help="Disable colors")
    p.add_argument("--no-anim", action="store_true", help="Disable the score animation")
    p.add_argument("--quiet", action="store_true", help="Only print the final summary")
    args = p.parse_args(argv)
    if args.delay < 0.01:
        p.error("--delay must be at least 0.01 seconds")
    if args.ssh_user and not (args.ssh_password or args.ssh_key):
        p.error("--ssh-user needs --ssh-password or --ssh-key")
    return args


def probe_target(target: Target, args, sigs: dict, ports: dict[int, str], log: rpt.LiveLog) -> dict:
    log.header(str(target))
    findings: list[rules.Finding] = []
    observations: dict = {}

    prof = services.PortProfile()
    if ports:
        log.step("port profile", f"checking {len(ports)} ports")

        def on_result(r):
            if r.open:
                first = (r.banner or r.tls_subject or "").splitlines()[0][:48] if (r.banner or r.tls_subject) else ""
                log.step(f"  open {r.port}/{r.family}", first)

        prof = services.profile(target.host, ports, timeout=min(args.timeout, 1.5), delay=args.delay,
                                on_result=on_result)
        observations["ports"] = prof.to_dict()
        findings += rules.port_findings(prof, sigs)

    ssh_ports = list(target.ssh_ports)
    for r in prof.open_ports:
        if r.family.startswith("ssh") and r.port not in ssh_ports:
            ssh_ports.append(r.port)
    if not ssh_ports and not ports:
        ssh_ports = [22]

    observations["ssh"] = []
    for port in ssh_ports:
        obs = ssh.grab(target.host, port, timeout=args.timeout)
        observations["ssh"].append(obs.to_dict())
        if not obs.reachable:
            log.step(f"ssh {port}", "unreachable", flag=False)
            continue
        log.step(f"ssh {port} banner", obs.banner or "<none>")
        if obs.hassh_server:
            log.step(f"ssh {port} hassh", obs.hassh_server)
        new = rules.ssh_findings(obs, sigs)
        for f in new:
            log.step(f"  tell", f.title, flag=True)
        findings += new

        if args.session:
            log.step(f"ssh {port} session", "random-password login + shell checks")
            sess = session.probe(target.host, port, user=args.ssh_user, password=args.ssh_password,
                                 key_file=args.ssh_key, timeout=max(args.timeout, 4.0))
            observations.setdefault("sessions", []).append(sess.to_dict())
            if not sess.available:
                log.step("  session", sess.errors[0], flag=True)
            else:
                accepted = sess.random_login_accepted
                log.step("  random password", {True: "ACCEPTED", False: "rejected", None: "n/a"}[accepted],
                         flag=bool(accepted))
                if sess.commands:
                    log.step("  shell checks", f"{len(sess.commands)} commands as {sess.authenticated_as}")
                new = rules.session_findings(sess, sigs)
                for f in new:
                    if f.category != "auth":
                        log.step("  tell", f.title, flag=True)
                findings += new

    # Dedupe by id, keeping the first.
    seen: set[str] = set()
    findings = [f for f in findings if not (f.id in seen or seen.add(f.id))]
    total, per_cat = rules.score(findings)
    return {
        "target": str(target),
        "host": target.host,
        "score": total,
        "verdict": rules.verdict(total),
        "attribution": rules.attribution(findings),
        "categories": per_cat,
        "findings": [f.to_dict() for f in findings],
        "observations": observations,
    }


def main(argv: list[str] | None = None) -> int:
    rpt.ensure_utf8(sys.stdout)
    args = parse_args(sys.argv[2:] if argv is None else argv)
    if not args.authorized:
        print(SCOPE_NOTICE, file=sys.stderr)
        return 2
    try:
        targets = parse_targets(args.targets)
        ports = parse_ports(args.ports)
    except ScopeError as e:
        print(f"[!] {e}", file=sys.stderr)
        return 2
    try:
        sigs = rules.load_signatures(args.signatures)
    except (OSError, json.JSONDecodeError) as e:
        print(f"[!] Could not load signatures: {e}", file=sys.stderr)
        return 1

    style = rpt.make_style(args.no_color or args.json)
    log = rpt.LiveLog(style, quiet=args.quiet or args.json)
    reports = []
    for target in targets:
        reports.append(probe_target(target, args, sigs, ports, log))
        if not args.json:
            rpt.render(reports[-1], style, animate=not (args.no_anim or args.quiet))

    document = {
        "schema_version": "probe-1.0.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "tool": f"mirage {__version__}",
        "reports": reports,
    }
    text = json.dumps(document, indent=2)
    if args.output:
        Path(args.output).parent.mkdir(parents=True, exist_ok=True)
        Path(args.output).write_text(text, encoding="utf-8")
        if not args.json:
            print(f"  [+] JSON report saved to {args.output}")
    if args.json:
        print(text)
    return 0
