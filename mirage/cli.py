#!/usr/bin/env python3
"""MIRAGE CLI - Command-line interface for environment profiling.

The default command is a passive measurement instrument: it does not detect
honeypots, score or classify the local environment. Active honeypot
fingerprinting of remote hosts you are authorized to test lives in the
separate ``probe`` subcommand (see mirage/probe/).

Usage:
    python -m mirage.cli --output snapshot.json
    python -m mirage probe HOST --authorized
    python -m mirage.cli --output snapshot.json --collectors system,network
    python -m mirage.cli --help
"""

import argparse
import json
import sys
from pathlib import Path
from typing import Optional

# Import collectors
from mirage.collectors import system, users, filesystem, software, runtime, network
from mirage.models.snapshot import Snapshot
from mirage import __version__
from mirage.compare import diff_snapshots, format_diff


ALL_COLLECTORS = {
    "system": system.collect,
    "users": users.collect,
    "filesystem": filesystem.collect,
    "software": software.collect,
    "runtime": runtime.collect,
    "network": network.collect,
}


def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        prog="mirage",
        description=(
            f"MIRAGE v{__version__} - Passive Linux Environment Profiler\n\n"
            "Collects read-only environmental measurements for cybersecurity research.\n"
            "The profiler does NOT score or classify the local environment.\n\n"
            "Honeypot realism audit of hosts you are authorized to test:\n"
            "  mirage probe HOST[:SSHPORT] --authorized [--session]   (see: mirage probe --help)"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    
    parser.add_argument(
        "-o", "--output",
        type=str,
        default=None,
        help="Output file path for JSON snapshot (default: stdout)",
    )
    
    parser.add_argument(
        "-c", "--collectors",
        type=str,
        default=None,
        help="Comma-separated list of collectors to run (default: all). "
             f"Available: {', '.join(ALL_COLLECTORS.keys())}",
    )
    
    parser.add_argument(
        "--no-users",
        action="store_true",
        help="Skip the users collector (for privacy-sensitive environments)",
    )
    
    parser.add_argument(
        "--no-filesystem",
        action="store_true", 
        help="Skip the filesystem collector (can be slow on large systems)",
    )
    
    parser.add_argument(
        "--notes",
        type=str,
        default=None,
        help="Optional notes to include in the snapshot metadata",
    )
    
    parser.add_argument(
        "-v", "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    
    parser.add_argument(
        "--compact",
        action="store_true",
        help="Emit compact JSON instead of indented output",
    )

    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with status 2 if any collector reported errors",
    )

    snapshot_commands = parser.add_mutually_exclusive_group()
    snapshot_commands.add_argument(
        "--validate",
        metavar="FILE",
        default=None,
        help="Validate the structure of an existing snapshot file and exit",
    )

    snapshot_commands.add_argument(
        "--diff",
        nargs=2,
        metavar=("A", "B"),
        default=None,
        help="Describe measurement differences between two snapshot files and exit "
             "(descriptive only; no scoring or classification)",
    )

    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress progress output to stderr",
    )
    
    return parser.parse_args(argv)


def run_collectors(
    collector_names: list[str],
    quiet: bool = False,
) -> dict[str, dict]:
    """Run specified collectors and return their results.
    
    Args:
        collector_names: List of collector names to run
        quiet: If True, suppress progress messages
    
    Returns:
        Dictionary mapping collector names to their results
    """
    results = {}
    
    for name in collector_names:
        if not quiet:
            print(f"[*] Running collector: {name}", file=sys.stderr)
        
        collect_fn = ALL_COLLECTORS.get(name)
        if collect_fn is None:
            if not quiet:
                print(f"[!] Unknown collector: {name}", file=sys.stderr)
            continue
        
        try:
            result = collect_fn()
            results[name] = result
        except Exception as e:
            results[name] = {
                "errors": [f"{type(e).__name__}: {e}"],
            }
            if not quiet:
                print(f"[!] Collector {name} failed: {e}", file=sys.stderr)
    
    return results


def _cmd_validate(path: str) -> int:
    """Validate a snapshot file's structure. Returns an exit code."""
    try:
        snapshot = Snapshot.from_file(path)
    except json.JSONDecodeError as e:
        print(f"[!] Not valid JSON: {e}", file=sys.stderr)
        return 1
    except (OSError, UnicodeError) as e:
        print(f"[!] Could not read snapshot: {e}", file=sys.stderr)
        return 1
    problems = snapshot.validate()
    if problems:
        for problem in problems:
            print(f"[!] {problem}", file=sys.stderr)
        return 1
    print(f"[+] {path}: valid ({snapshot})")
    return 0


def _cmd_diff(path_a: str, path_b: str) -> int:
    """Print a descriptive diff of two snapshot files. Returns an exit code."""
    try:
        snapshots = [Snapshot.from_file(path) for path in (path_a, path_b)]
    except (OSError, UnicodeError, json.JSONDecodeError) as e:
        print(f"[!] Could not read snapshots: {e}", file=sys.stderr)
        return 1
    for path, snapshot in zip((path_a, path_b), snapshots):
        problems = snapshot.validate()
        if problems:
            print(f"[!] Invalid snapshot {path}:", file=sys.stderr)
            for problem in problems:
                print(f"    - {problem}", file=sys.stderr)
            return 1
    a, b = (snapshot.get_data() for snapshot in snapshots)
    print(format_diff(diff_snapshots(a, b)))
    return 0


def main(argv: Optional[list[str]] = None) -> int:
    """Main entry point for the CLI.
    
    Args:
        argv: Command-line arguments (defaults to sys.argv[1:])
    
    Returns:
        Exit code (0 for success, non-zero for errors)
    """
    raw_args = sys.argv[1:] if argv is None else argv
    if raw_args and raw_args[0] == "probe":
        from mirage.probe.cli import main as probe_main

        return probe_main(raw_args[1:])
    if raw_args and raw_args[0] == "audit":
        from mirage.audit.cli import main as audit_main

        return audit_main(raw_args[1:])

    args = parse_args(argv)

    if args.validate:
        return _cmd_validate(args.validate)
    if args.diff:
        return _cmd_diff(args.diff[0], args.diff[1])

    # Determine which collectors to run
    if args.collectors:
        requested = [c.strip() for c in args.collectors.split(",") if c.strip()]
        invalid = [c for c in dict.fromkeys(requested) if c not in ALL_COLLECTORS]
        if invalid:
            print(f"[!] Unknown collectors: {', '.join(invalid)}", file=sys.stderr)
            print(f"    Available: {', '.join(ALL_COLLECTORS.keys())}", file=sys.stderr)
            return 1
        collector_names = list(dict.fromkeys(requested))  # dedupe, keep order
    else:
        collector_names = list(ALL_COLLECTORS.keys())

    # Exclusion flags apply regardless of how collectors were selected
    if args.no_users:
        collector_names = [c for c in collector_names if c != "users"]
    if args.no_filesystem:
        collector_names = [c for c in collector_names if c != "filesystem"]

    if not collector_names:
        print("[!] No collectors to run", file=sys.stderr)
        return 1
    
    # Create snapshot
    snapshot = Snapshot()
    snapshot.set_metadata(
        collector_name="mirage",
        collector_version=__version__,
        notes=args.notes,
    )
    
    # Run collectors
    results = run_collectors(collector_names, quiet=args.quiet)
    
    # Add results to snapshot
    for name, result in results.items():
        snapshot.add_collector_result(name, result)
    
    # Output
    json_output = (
        snapshot.to_json(indent=None) if args.compact else snapshot.to_json(indent=2)
    )
    
    if args.output:
        output_path = Path(args.output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(json_output)
        if not args.quiet:
            print(f"[+] Snapshot saved to: {args.output}", file=sys.stderr)
    else:
        print(json_output)
    
    # Report any errors
    errors = snapshot.get_data().get("errors", [])
    if errors and not args.quiet:
        print(f"\n[!] Collection completed with {len(errors)} error(s):", file=sys.stderr)
        for error in errors[:10]:  # Show first 10 errors
            print(f"    - {error}", file=sys.stderr)
        if len(errors) > 10:
            print(f"    ... and {len(errors) - 10} more", file=sys.stderr)

    if args.strict and errors:
        return 2

    return 0


if __name__ == "__main__":
    sys.exit(main())
