"""Markdown report, designed to be posted (and updated in place) as a single PR comment."""

from __future__ import annotations

from collections import OrderedDict

from .. import __version__
from ..models import Finding, Reason, Status
from ..reachability import AnalysisResult
from ..vulns.cvss import SEVERITY_RANK
from .json_report import sort_findings, summarize

MARKER = "<!-- vulnreach:report -->"
MAX_CHARS = 60_000  # GitHub caps comments at 65,536 characters

REASON_LABEL = {
    Reason.CALL_PATH: "static call path",
    Reason.TRANSITIVE_PATH: "via a reachable dependency",
    Reason.RUNTIME_LAUNCHER: "process runner in deployment config",
    Reason.DYNAMIC_DISPATCH: "dynamic dispatch / dynamic import",
    Reason.STRING_REFERENCE: "named in a string (settings / registry)",
    Reason.NO_DEPENDENCY_GRAPH: "transitive, dependency graph unknown",
    Reason.LAUNCHER_UNCONFIRMED: "likely process runner (unconfirmed)",
    Reason.OPTIONAL_INTEGRATION: "optional integration of a reachable framework",
    Reason.SIDE_EFFECT_IMPORT: "side-effect import",
    Reason.NOT_IMPORTED: "never imported",
    Reason.IMPORTED_NOT_REACHED: "only in unreachable code",
    Reason.TEST_ONLY: "tests / dev only",
    Reason.SYMBOL_NOT_REACHED: "vulnerable function never called",
    Reason.TRANSITIVE_NOT_REACHED: "transitive, dependents unreachable",
}


def _link(link_base: str | None, file: str | None, line: int | None, text: str) -> str:
    if link_base and file:
        return f"[{text}]({link_base.rstrip('/')}/{file}{f'#L{line}' if line else ''})"
    return text


def _sev(f: Finding) -> str:
    s = f.vuln.severity if f.vuln.severity not in (None, "UNKNOWN") else "—"
    if f.vuln.cvss_score is not None:
        return f"{s} {f.vuln.cvss_score:.1f}"
    return s


def _adv(f: Finding) -> str:
    v = f.vuln
    label = v.display_id
    txt = f"[{label}]({v.url})" if v.url else label
    if f.baseline in ("new", "newly_reachable") and f.status != Status.UNREACHABLE:
        txt += " 🆕"
    return txt


def _summary_text(f: Finding, limit: int = 110) -> str:
    from .json_report import first_sentence

    s = (first_sentence(f.vuln.summary) or first_sentence(f.vuln.details) or "").replace("|", "\\|")
    return s[:limit] + ("…" if len(s) > limit else "")


def _fix(fs: list[Finding]) -> str | None:
    """Smallest version that fixes every advisory for the package (max over per-advisory minimums)."""
    from packaging.version import InvalidVersion, Version

    best = None
    for f in fs:
        cands = []
        for x in f.vuln.fixed_versions:
            try:
                cands.append(Version(x))
            except InvalidVersion:
                continue
        if not cands:
            return None
        m = min(cands)
        best = m if best is None or m > best else best
    return str(best) if best else None


def _render_path(f: Finding) -> str:
    lines = []
    for i, step in enumerate(f.path):
        loc = f"{step.file}:{step.line}" if step.file and step.line else (step.file or "")
        indent = "" if i == 0 else "   " * (i - 1) + " └─ "
        name = step.display[len(step.file) + 1:] if step.file and step.display.startswith(f"{step.file}:") \
            else step.display
        tag = ""
        if step.edge in ("heuristic", "framework", "decorator", "string"):
            tag = f"   [{step.edge}]"
        if i == len(f.path) - 1 and f.status == Status.REACHABLE and f.reason == Reason.CALL_PATH:
            tag += "   ← vulnerable" + (" symbol" if f.vuln.symbols else " package")
        lines.append(f"{indent}{name}{('   ' + loc) if loc else ''}{tag}")
    return "```text\n" + "\n".join(lines) + "\n```"


def _group(findings: list[Finding]) -> OrderedDict[str, list[Finding]]:
    g: OrderedDict[str, list[Finding]] = OrderedDict()
    for f in findings:
        g.setdefault(f.dependency.name, []).append(f)
    return g


def render_markdown(result: AnalysisResult, *, link_base: str | None = None, title: str | None = None,
                    max_packages: int = 25) -> str:
    s = summarize(result)
    fs = sort_findings(result.findings)
    reach = [f for f in fs if f.status == Status.REACHABLE]
    unc = [f for f in fs if f.status == Status.UNCERTAIN]
    unr = [f for f in fs if f.status == Status.UNREACHABLE]
    out: list[str] = [MARKER, f"### 🛡️ {title or 'vulnreach: reachability-aware dependency triage'}", ""]

    if s["total_alerts"] == 0:
        out += ["✅ **No known vulnerabilities** in the "
                f"{len(result.dependencies.deps)} dependencies scanned.", ""]
    else:
        headline = (f"> **{s['total_alerts']} alert{'s' if s['total_alerts'] != 1 else ''} → "
                    f"{s['reachable']} actionable.** {s['unreachable']} unreachable from any entry point "
                    f"(**{s['noise_reduction_pct']:.0f}% noise reduction**)")
        headline += f"; {s['uncertain']} need{'s' if s['uncertain'] == 1 else ''} review." if s["uncertain"] else "."
        if s["new_in_pr"]:
            headline += f" 🆕 {s['new_in_pr']} new in this PR."
        out += [headline, "",
                "| 🔴 Reachable | 🟡 Uncertain | ⚪ Unreachable | Vulnerable packages | Entry points |",
                "|---:|---:|---:|---:|---:|",
                f"| **{s['reachable']}** | {s['uncertain']} | {s['unreachable']} | {s['vulnerable_packages']} | "
                f"{s['entry_points']} |", ""]

    # ---- reachable
    if reach:
        groups = _group(reach)
        out += [f"#### 🔴 Actionable: reachable ({len(reach)} alert{'s' if len(reach) != 1 else ''} in "
                f"{len(groups)} package{'s' if len(groups) != 1 else ''})", ""]
        for n, (_pkg, items) in enumerate(groups.items()):
            if n >= max_packages:
                out.append(f"_…and {len(groups) - max_packages} more packages (see the JSON report)._")
                break
            dep = items[0].dependency
            fix = _fix(items)
            top = max(items, key=lambda f: SEVERITY_RANK.get(f.vuln.severity, -1))
            sev = f"· <code>{top.vuln.severity}</code>" if top.vuln.severity and top.vuln.severity != "UNKNOWN" else ""
            fix_txt = f" → upgrade to <b>{fix}</b>" if fix else " → no fixed release yet"
            kind = "direct" if dep.direct else "transitive"
            out += ["<details open>",
                    f"<summary><b>{dep.display_name or dep.name} {dep.version or ''}</b>{fix_txt} · "
                    f"{len(items)} advisor{'ies' if len(items) != 1 else 'y'} · {kind} {sev}</summary>", "",
                    "| Advisory | Severity | Fixed in | Summary |", "|---|---|---|---|"]
            for f in items:
                out.append(f"| {_adv(f)} | {_sev(f)} | {', '.join(f.vuln.fixed_versions[:2]) or '—'} | "
                           f"{_summary_text(f)} |")
            out.append("")
            seen_paths: set[tuple] = set()
            for f in items:
                sig = tuple(p.display for p in f.path)
                if not f.path or sig in seen_paths:
                    continue
                seen_paths.add(sig)
                ids = ", ".join(x.vuln.display_id for x in items if tuple(p.display for p in x.path) == sig)
                conf = f"{f.confidence} confidence"
                ep = (f" `{f.entry_point}`" if f.reason == Reason.RUNTIME_LAUNCHER else f" from `{f.entry_point}`") \
                    if f.entry_point else ""
                label = {Reason.TRANSITIVE_PATH: "Dependency path", Reason.RUNTIME_LAUNCHER: "Launched by"}.get(
                    f.reason, "Execution path")
                if len(seen_paths) > 1 or len(items) > 1 and f.vuln.symbols:
                    label += f" ({ids})"
                out += [f"**{label}**{ep} · {conf}", "", _render_path(f)]
                last_repo = next((p for p in reversed(f.path) if p.file and p.line), None)
                if last_repo and f.reason == Reason.CALL_PATH:
                    out.append(f"Vulnerable call site: {_link(link_base, last_repo.file, last_repo.line, f'{last_repo.file}:{last_repo.line}')}")
                out.append("")
                if len(seen_paths) >= 3:
                    break
            out += ["</details>", ""]

    # ---- uncertain
    if unc:
        groups = _group(unc)
        out += [f"#### 🟡 Needs review: uncertain ({len(unc)})", "", "| Package | Advisories | Why |", "|---|---|---|"]
        for n, (_pkg, items) in enumerate(groups.items()):
            if n >= max_packages:
                out.append(f"| _…{len(groups) - max_packages} more_ | | |")
                break
            dep = items[0].dependency
            advs = ", ".join(_adv(f) for f in items[:3]) + (f" +{len(items) - 3} more" if len(items) > 3 else "")
            why = items[0].explanation.replace("|", "\\|")
            site = items[0].dynamic_sites[0] if items[0].dynamic_sites else None
            if site:
                why += f" ({_link(link_base, site.file, site.line, f'{site.file}:{site.line}')})"
            out.append(f"| **{dep.display_name or dep.name}** {dep.version or ''} | {advs} | {why} |")
        out.append("")

    # ---- unreachable
    if unr:
        groups = _group(unr)
        out += ["#### ⚪ Noise: unreachable", "", "<details>",
                f"<summary>{len(unr)} alert{'s' if len(unr) != 1 else ''} in {len(groups)} "
                f"package{'s' if len(groups) != 1 else ''} filtered out: no static path from any entry point</summary>",
                "", "| Package | Advisories | Reason |", "|---|---|---|"]
        for n, (_pkg, items) in enumerate(groups.items()):
            if n >= max_packages * 2:
                out.append(f"| _…{len(groups) - max_packages * 2} more_ | | |")
                break
            dep = items[0].dependency
            advs = ", ".join(_adv(f) for f in items[:3]) + (f" +{len(items) - 3} more" if len(items) > 3 else "")
            reasons = sorted({REASON_LABEL[f.reason] for f in items})
            detail = items[0].explanation.replace("|", "\\|")
            out.append(f"| {dep.display_name or dep.name} {dep.version or ''} | {advs} | "
                       f"**{', '.join(reasons)}**: {detail} |")
        out += ["", "</details>", ""]

    # ---- footer
    eps = result.entry_points
    out += ["<details>", f"<summary>How this was analysed · {len(eps)} entry point{'s' if len(eps) != 1 else ''} · "
            f"{result.stats.get('modules', 0)} modules · {result.stats.get('timings', {}).get('total', 0):.1f}s</summary>",
            ""]
    if eps:
        out.append("**Entry points**")
        out.append("")
        for e in eps[:30]:
            out.append(f"- `{e.kind}` {_link(link_base, e.file, e.line, f'{e.file}:{e.line}' if e.file else '')} {e.label}")
        if len(eps) > 30:
            out.append(f"- …and {len(eps) - 30} more")
        out.append("")
    st = result.stats
    out.append(f"Advisories: `{st.get('source')}` · mode: `{result.mode}` · dependencies: {st.get('dependencies')} "
               f"({'with' if st.get('dependency_graph') else 'without'} dependency graph) · functions: "
               f"{st.get('functions')} · graph nodes reached: {st.get('nodes_reached')}")
    if result.warnings:
        out += ["", "**Warnings**", ""] + [f"- {w[:300]}" for w in result.warnings[:10]]
    out += ["", "</details>", "",
            f"<sub>vulnreach {__version__} · *Unreachable* means no static path was found from a detected entry "
            "point; it is a prioritisation signal, not proof of safety. Dynamic features (getattr, importlib, "
            "plugins) are flagged as *uncertain*.</sub>"]
    text = "\n".join(out)
    if len(text) > MAX_CHARS:
        text = text[: MAX_CHARS - 200] + "\n\n_…report truncated; see the full JSON/SARIF artifact._\n"
    return text
