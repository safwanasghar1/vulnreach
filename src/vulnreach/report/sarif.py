"""SARIF 2.1.0 output for GitHub code scanning. Each reachable/uncertain finding is located at the
vulnerable call site, and the full entry-point -> sink path is attached as a codeFlow."""

from __future__ import annotations

import hashlib

from .. import __version__
from ..models import Finding, Status
from ..reachability import AnalysisResult
from .json_report import sort_findings

_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MODERATE": "warning", "MEDIUM": "warning", "LOW": "note"}
_SEC_SEVERITY = {"CRITICAL": "9.5", "HIGH": "8.0", "MODERATE": "5.5", "MEDIUM": "5.5", "LOW": "2.0"}


def _location(file: str, line: int | None, message: str | None = None) -> dict:
    loc = {"physicalLocation": {"artifactLocation": {"uri": file, "uriBaseId": "%SRCROOT%"},
                                "region": {"startLine": max(1, line or 1)}}}
    if message:
        loc["message"] = {"text": message}
    return loc


def _primary(f: Finding, fallback: str) -> tuple[str, int]:
    for step in reversed(f.path):
        if step.file and (step.line or step.def_line):
            return step.file, step.line or step.def_line or 1
    if f.usage_sites:
        return f.usage_sites[0]["file"], f.usage_sites[0]["line"]
    src = next(iter(f.dependency.source_files), fallback)
    return src, 1


def to_sarif(result: AnalysisResult, *, include_unreachable: bool = False, root=None) -> dict:
    rules: dict[str, dict] = {}
    results = []
    for f in sort_findings(result.findings):
        if f.status == Status.UNREACHABLE and not include_unreachable:
            continue
        v = f.vuln
        rid = v.display_id
        if rid not in rules:
            sev = (v.severity or "UNKNOWN").upper()
            rules[rid] = {
                "id": rid, "name": f"{f.dependency.name}/{rid}",
                "shortDescription": {"text": (v.summary or f"{rid} in {f.dependency.name}")[:200]},
                "fullDescription": {"text": (v.details or v.summary or rid)[:2000]},
                "helpUri": v.url or f"https://osv.dev/vulnerability/{v.id}",
                "help": {"text": f"Upgrade {f.dependency.name} to {', '.join(v.fixed_versions) or 'a fixed version'}.",
                         "markdown": f"Upgrade `{f.dependency.name}` to {', '.join(v.fixed_versions) or 'a fixed version'}."},
                "properties": {"tags": ["security", "dependency", "reachability"],
                               **({"security-severity": str(v.cvss_score)} if v.cvss_score is not None else
                                  ({"security-severity": _SEC_SEVERITY[sev]} if sev in _SEC_SEVERITY else {}))},
            }
        file, line = _primary(f, "requirements.txt")
        level = _LEVEL.get((v.severity or "").upper(), "warning")
        if f.status == Status.UNCERTAIN:
            level = "warning" if level == "error" else "note"
        elif f.status == Status.UNREACHABLE:
            level = "note"
        msg = (f"[{f.status.value.upper()}] {f.dependency.label} {rid}: {f.explanation}"
               f"{' Fixed in ' + ', '.join(v.fixed_versions) + '.' if v.fixed_versions else ''}")
        res = {
            "ruleId": rid, "level": level, "message": {"text": msg},
            "locations": [_location(file, line)],
            "partialFingerprints": {"vulnreach/v1": hashlib.sha256(f"{f.key}".encode()).hexdigest()[:32]},
            "properties": {"reachability": f.status.value, "reason": f.reason.value, "confidence": f.confidence,
                           "package": f.dependency.name, "version": f.dependency.version},
        }
        flow_locs = [{"location": _location(s.file, s.line or s.def_line, s.display)} for s in f.path if s.file]
        if len(flow_locs) >= 2:
            res["codeFlows"] = [{"threadFlows": [{"locations": flow_locs}]}]
        results.append(res)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "vulnreach", "version": __version__, "semanticVersion": __version__,
                                "informationUri": "https://github.com/", "rules": list(rules.values())}},
            "results": results,
        }],
    }
