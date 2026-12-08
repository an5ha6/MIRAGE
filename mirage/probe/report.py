"""Terminal rendering for ``mirage probe`` reports."""

from __future__ import annotations

import os
import sys
import time

from mirage.probe.rules import CATEGORY_LABELS


class Style:
    def __init__(self, enabled: bool):
        self.enabled = enabled

    def __call__(self, text: str, *codes: str) -> str:
        if not self.enabled or not codes:
            return text
        return f"\033[{';'.join(codes)}m{text}\033[0m"


def make_style(no_color: bool, stream=None) -> Style:
    stream = stream or sys.stdout
    if no_color or os.environ.get("NO_COLOR") or not getattr(stream, "isatty", lambda: False)():
        return Style(False)
    if os.name == "nt":
        os.system("")  # enables ANSI escape processing in the Windows console
    return Style(True)


def ensure_utf8(stream) -> None:
    try:
        stream.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass


def score_color(value: int) -> str:
    if value >= 80:
        return "31"  # red
    if value >= 50:
        return "33"  # yellow
    if value >= 20:
        return "36"  # cyan
    return "32"  # green


def bar(value: int, width: int = 40) -> str:
    filled = round(value / 100 * width)
    return "█" * filled + "░" * (width - filled)


class LiveLog:
    """Prints check progress as it happens."""

    def __init__(self, style: Style, quiet: bool = False, stream=None):
        self.s = style
        self.quiet = quiet
        self.out = stream or sys.stdout

    def line(self, text: str = "") -> None:
        if not self.quiet:
            print(text, file=self.out, flush=True)

    def header(self, target: str) -> None:
        self.line()
        self.line(self.s(f"  ◆ MIRAGE probe → {target}", "1", "35"))
        self.line(self.s("  " + "─" * 60, "2"))

    def step(self, label: str, value: str, flag: bool = False) -> None:
        mark = self.s("!", "1", "31") if flag else self.s("·", "2")
        self.line(f"  {mark} {label:<22} {self.s(value, '33' if flag else '0')}")


def render(report: dict, style: Style, animate: bool, stream=None) -> None:
    out = stream or sys.stdout
    s = style
    value = report["score"]
    color = score_color(value)

    print(file=out)
    label = f"  HONEYNESS  {report['target']}"
    print(s(label, "1"), file=out)
    if animate and s.enabled:
        for v in range(0, value + 1, max(1, value // 25 or 1)):
            print(f"\r  {s(bar(v), color)}  {s(f'{v:>3}', '1', color)}/100", end="", file=out, flush=True)
            time.sleep(0.025)
    print(f"\r  {s(bar(value), color)}  {s(f'{value:>3}', '1', color)}/100", file=out)
    verdict = report["verdict"]
    attrib = f"  (looks like {report['attribution']})" if report.get("attribution") else ""
    print(f"  {s(verdict, '1', color)}{s(attrib, '2')}", file=out)

    if report["categories"]:
        print(file=out)
        for cat, v in sorted(report["categories"].items(), key=lambda kv: -kv[1]):
            name = CATEGORY_LABELS.get(cat, cat)
            print(f"  {name:<26} {s(bar(v, 20), score_color(v))} {v:>3}", file=out)

    findings = report["findings"]
    print(file=out)
    if not findings:
        print(s("  No honeypot tells found. Nothing here distinguishes this host from a real one.", "32"), file=out)
    else:
        print(s(f"  Evidence ({len(findings)})", "1"), file=out)
        for f in sorted(findings, key=lambda f: -f["weight"]):
            w = round(f["weight"] * 100)
            print(f"  {s(f'{w:>3}%', score_color(w))}  {s(f['title'], '1')}", file=out)
            print(f"        {s(f['detail'], '2')}", file=out)
    print(file=out)
