"""Machine-readable report (also the baseline format for PR diffing)."""

from __future__ import annotations

import datetime as dt
from dataclasses import asdict

from .. import __version__
from ..models import Finding, Status
from ..reachability import AnalysisResult
from ..vulns.cvss import SEVERITY_RANK

STATUS_ORDER = {Status.REACHABLE: 0, Status.UNCERTAIN: 1, Status.UNREACHABLE: 2}


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (STATUS_ORDER[f.status], f.baseline != "new" if f.baseline else True,
                                           -SEVERITY_RANK.get(f.vuln.severity, -1), -(f.vuln.cvss_score or 0),
                                           f.dependency.name, f.vuln.display_id))


def summarize(result: AnalysisResult) -> dict:
    fs = result.findings
    total = len(fs)
    by = {s.value: sum(1 for f in fs if f.status == s) for s in Status}
    pkgs = {s.value: len({f.dependency.name for f in fs if f.status == s}) for s in Status}
    return {
        "total_alerts": total,
        "reachable": by["reachable"],
        "uncertain": by["uncertain"],
        "unreachable": by["unreachable"],
        "noise_reduction_pct": round(100.0 * by["unreachable"] / total, 1) if total else 0.0,
        "vulnerable_packages": len({f.dependency.name for f in fs}),
        "packages_by_status": pkgs,
        "new_in_pr": sum(1 for f in fs if f.baseline in ("new", "newly_reachable") and f.status != Status.UNREACHABLE),
        "entry_points": len(result.entry_points),
        "mode": result.mode,
    }


def finding_to_dict(f: Finding) -> dict:
    v = f.vuln
    return {
        "id": v.id, "display_id": v.display_id, "aliases": v.aliases, "package": f.dependency.name,
        "package_display": f.dependency.display_name or f.dependency.name, "version": f.dependency.version,
        "direct": f.dependency.direct, "dev": f.dependency.dev, "severity": v.severity,
        "cvss_score": v.cvss_score, "cvss_vector": v.cvss_vector, "summary": v.summary or _first_line(v.details),
        "fixed_versions": v.fixed_versions, "url": v.url, "symbols": v.symbols, "symbols_source": v.symbols_source,
        "status": f.status.value, "reason": f.reason.value, "confidence": f.confidence,
        "explanation": f.explanation, "entry_point": f.entry_point,
        "path": [asdict(s) for s in f.path], "via": f.via,
        "dynamic_sites": [asdict(d) for d in f.dynamic_sites], "usage_sites": f.usage_sites,
        "baseline": f.baseline,
    }


def first_sentence(text: str | None) -> str | None:
    """First meaningful line of an advisory body (skips markdown headings like '### Impact')."""
    if not text:
        return None
    for raw in text.strip().splitlines():
        line = raw.strip().lstrip(">*- ").strip()
        if not line or line.startswith("#") or line.lower().rstrip(":") in ("impact", "summary", "details",
                                                                               "description", "overview"):
            continue
        return line[:240] + ("…" if len(line) > 240 else "")
    return None


_first_line = first_sentence


def to_dict(result: AnalysisResult, root: str | None = None) -> dict:
    return {
        "tool": {"name": "vulnreach", "version": __version__},
        "generated_at": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
        "root": root,
        "summary": summarize(result),
        "findings": [finding_to_dict(f) for f in sort_findings(result.findings)],
        "entry_points": [asdict(e) for e in result.entry_points],
        "test_entry_points": len(result.test_entry_points),
        "dependencies": [{"name": d.name, "version": d.version, "direct": d.direct, "dev": d.dev,
                          "requires": sorted(d.requires)} for d in sorted(result.dependencies.deps.values(),
                                                                          key=lambda d: d.name)],
        "dependency_graph": result.dependencies.has_graph,
        "warnings": result.warnings,
        "stats": result.stats,
    }
