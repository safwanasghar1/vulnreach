"""Human-readable terminal output."""

from __future__ import annotations

import os
import sys

from ..models import Status
from ..reachability import AnalysisResult
from .json_report import sort_findings, summarize

_C = {"red": "31", "yellow": "33", "grey": "90", "green": "32", "bold": "1", "cyan": "36", "dim": "2"}


def _color(enabled: bool):
    def c(text: str, *styles: str) -> str:
        if not enabled:
            return text
        return "".join(f"\033[{_C[s]}m" for s in styles) + text + "\033[0m"
    return c


def render_console(result: AnalysisResult, *, color: bool | None = None, verbose: bool = False) -> str:
    if color is None:
        color = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
    c = _color(color)
    s = summarize(result)
    lines = [c("vulnreach", "bold") + f" · mode={result.mode} · {len(result.entry_points)} entry points · "
             f"{result.stats.get('modules')} modules · {result.stats.get('timings', {}).get('total', 0):.1f}s", ""]
    if not result.findings:
        lines.append(c("No known vulnerabilities found.", "green"))
    else:
        lines.append(f"{s['total_alerts']} alerts → " + c(f"{s['reachable']} reachable", "red", "bold") + ", "
                     + c(f"{s['uncertain']} uncertain", "yellow") + ", " + c(f"{s['unreachable']} unreachable", "grey")
                     + f"  ({s['noise_reduction_pct']:.0f}% noise reduction)")
        lines.append("")
    styles = {Status.REACHABLE: ("red", "bold"), Status.UNCERTAIN: ("yellow",), Status.UNREACHABLE: ("grey",)}
    for f in sort_findings(result.findings):
        if f.status == Status.UNREACHABLE and not verbose:
            continue
        sev = f.vuln.severity or "UNKNOWN"
        head = f"[{f.status.value.upper():11}] {f.dependency.label:28} {f.vuln.display_id:22} {sev:9}"
        lines.append(c(head, *styles[f.status]) + (c(" NEW", "cyan", "bold") if f.baseline == "new" else ""))
        lines.append(c(f"    {f.explanation}", "dim"))
        for i, step in enumerate(f.path):
            loc = f"  ({step.file}:{step.line})" if step.file and step.line and not step.display.startswith(
                f"{step.file}:{step.line}") else ""
            lines.append(f"    {'   ' * i}{'└─ ' if i else ''}{step.display}{c(loc, 'grey')}")
        for d in f.dynamic_sites[:2]:
            lines.append(c(f"    dynamic: {d.kind} at {d.file}:{d.line}: {d.snippet}", "yellow"))
    if not verbose and s["unreachable"]:
        lines.append(c(f"\n{s['unreachable']} unreachable alerts hidden (use -v to show)", "grey"))
    if result.warnings:
        lines.append("")
        for w in result.warnings:
            lines.append(c(f"warning: {w[:300]}", "yellow"))
    return "\n".join(lines)
