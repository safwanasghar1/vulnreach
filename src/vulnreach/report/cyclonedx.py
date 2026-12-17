"""CycloneDX 1.5 SBOM with VEX analysis: every advisory carries an `analysis.state` derived from
reachability (exploitable / in_triage / not_affected + code_not_reachable)."""

from __future__ import annotations

import datetime as dt
import uuid

from .. import __version__
from ..models import Reason, Status
from ..reachability import AnalysisResult


def _purl(name: str, version: str | None) -> str:
    return f"pkg:pypi/{name}@{version}" if version else f"pkg:pypi/{name}"


def to_cyclonedx(result: AnalysisResult, *, project_name: str = "project") -> dict:
    components = []
    for d in sorted(result.dependencies.deps.values(), key=lambda d: d.name):
        components.append({
            "type": "library", "bom-ref": _purl(d.name, d.version), "name": d.display_name or d.name,
            **({"version": d.version} if d.version else {}), "purl": _purl(d.name, d.version),
            "scope": "optional" if d.dev else "required",
            "properties": [{"name": "vulnreach:direct", "value": str(d.direct).lower()}],
        })
    dependencies = [{"ref": _purl(d.name, d.version),
                     "dependsOn": sorted(_purl(r, result.dependencies.deps[r].version) for r in d.requires
                                         if r in result.dependencies.deps)}
                    for d in result.dependencies.deps.values()] if result.dependencies.has_graph else []
    vulns = []
    for f in result.findings:
        v = f.vuln
        if f.status == Status.REACHABLE:
            analysis = {"state": "exploitable", "response": ["update"] if v.fixed_versions else ["can_not_fix"]}
        elif f.status == Status.UNCERTAIN:
            analysis = {"state": "in_triage"}
        else:
            analysis = {"state": "not_affected",
                        "justification": "code_not_present" if f.reason == Reason.NOT_IMPORTED else "code_not_reachable"}
        analysis["detail"] = f"vulnreach {f.reason.value} ({f.confidence} confidence): {f.explanation}"[:1000]
        rating = {"source": {"name": "OSV" if not v.id.startswith("GHSA") else "GitHub Advisory Database"},
                  "severity": (v.severity or "unknown").lower().replace("moderate", "medium")}
        if v.cvss_score is not None:
            rating.update({"score": v.cvss_score, "method": "CVSSv31" if (v.cvss_vector or "").startswith("CVSS:3.1")
                           else "CVSSv3", "vector": v.cvss_vector})
        vulns.append({
            "bom-ref": f"{f.dependency.name}::{v.id}", "id": v.display_id,
            "source": {"name": "OSV", "url": v.url or f"https://osv.dev/vulnerability/{v.id}"},
            "references": [{"id": a, "source": {"name": "OSV", "url": f"https://osv.dev/vulnerability/{a}"}}
                           for a in v.aliases[:10]],
            "ratings": [rating],
            "description": (v.summary or v.details or "")[:2000],
            **({"recommendation": f"Upgrade {f.dependency.name} to {v.fixed_versions[0]} or later."}
               if v.fixed_versions else {}),
            "affects": [{"ref": _purl(f.dependency.name, f.dependency.version)}],
            "analysis": analysis,
        })
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {
            "timestamp": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
            "tools": {"components": [{"type": "application", "name": "vulnreach", "version": __version__}]},
            "component": {"type": "application", "name": project_name, "bom-ref": "root"},
        },
        "components": components,
        "dependencies": dependencies,
        "vulnerabilities": vulns,
    }
