"""OSV.dev: REST API (querybatch + vulns/{id}) and offline OSV database exports.

API reference: https://google.github.io/osv.dev/api/
"""

from __future__ import annotations

import json
import zipfile
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from packaging.version import InvalidVersion, Version

from ..models import Dependency, Vulnerability, normalize_name
from .cvss import cvss3_base_score, severity_from_score
from .http import HttpClient
from .symbols import symbols_from_osv

OSV_API = "https://api.osv.dev/v1"
BATCH_LIMIT = 1000


def _v(s: str) -> Version | None:
    try:
        return Version(s)
    except InvalidVersion:
        return None


def osv_to_vulnerability(record: dict, dep: Dependency) -> Vulnerability:
    """Normalise an OSV record into our model, scoped to *dep* (fixed versions etc.)."""
    fixed: set[str] = set()
    vectors: list[str] = []
    for sev in record.get("severity", []) or []:
        if sev.get("type", "").startswith("CVSS"):
            vectors.append(sev.get("score", ""))
    for aff in record.get("affected", []) or []:
        if normalize_name((aff.get("package") or {}).get("name", "")) != dep.name:
            continue
        for sev in aff.get("severity", []) or []:
            vectors.append(sev.get("score", ""))
        for rng in aff.get("ranges", []) or []:
            for ev in rng.get("events", []) or []:
                if "fixed" in ev:
                    fixed.add(ev["fixed"])
    score = None
    vector = None
    for vec in vectors:
        s = cvss3_base_score(vec)
        if s is not None and (score is None or s > score):
            score, vector = s, vec
    if vector is None and vectors:
        vector = vectors[0]  # e.g. CVSS v4 vector we do not score
    db_sev = (record.get("database_specific") or {}).get("severity")
    severity = severity_from_score(score) or (db_sev.upper() if isinstance(db_sev, str) else None) or "UNKNOWN"
    cur = _v(dep.version or "")
    fixed_sorted = sorted(fixed, key=lambda s: (_v(s) is None, _v(s) or Version("0")))
    if cur is not None:
        newer = [f for f in fixed_sorted if (_v(f) or Version("0")) > cur]
        fixed_sorted = newer or fixed_sorted
    v = Vulnerability(
        id=record["id"], package=dep.name, version=dep.version,
        aliases=[a for a in record.get("aliases", []) or [] if a != record["id"]],
        summary=record.get("summary"), details=record.get("details"), severity=severity,
        cvss_score=score, cvss_vector=vector, fixed_versions=fixed_sorted,
        references=[r.get("url") for r in record.get("references", []) or [] if r.get("url")][:5],
        url=f"https://osv.dev/vulnerability/{record['id']}",
    )
    v.symbols = symbols_from_osv(record, dep.name)
    if v.symbols:
        v.symbols_source = "osv"
    return v


# --------------------------------------------------------------------------- online API


class OsvApiSource:
    name = "osv"

    def __init__(self, http: HttpClient | None = None, base_url: str = OSV_API, workers: int = 8):
        self.http = http or HttpClient()
        self.base_url = base_url.rstrip("/")
        self.workers = workers

    def _querybatch(self, deps: list[Dependency]) -> dict[str, set[str]]:
        """dep name -> vuln ids, following next_page_token pagination."""
        out: dict[str, set[str]] = defaultdict(set)
        pending = [(d, None) for d in deps]
        while pending:
            chunk, pending = pending[:BATCH_LIMIT], pending[BATCH_LIMIT:]
            queries = []
            for d, token in chunk:
                q = {"package": {"name": d.display_name or d.name, "ecosystem": "PyPI"}, "version": d.version}
                if token:
                    q["page_token"] = token
                queries.append(q)
            resp = self.http.request_json(f"{self.base_url}/querybatch", method="POST",
                                          body={"queries": queries}, cache=False)
            for (d, _), result in zip(chunk, resp.get("results", []), strict=False):
                for v in result.get("vulns", []) or []:
                    out[d.name].add(v["id"])
                if result.get("next_page_token"):
                    pending.append((d, result["next_page_token"]))
        return out

    def _get(self, vid: str) -> dict | None:
        try:
            return self.http.request_json(f"{self.base_url}/vulns/{vid}")
        except Exception:  # noqa: BLE001
            return None

    def fetch(self, deps: list[Dependency]) -> tuple[dict[str, list[Vulnerability]], list[str]]:
        deps = [d for d in deps if d.version]
        ids = self._querybatch(deps)
        unique = sorted({i for s in ids.values() for i in s})
        with ThreadPoolExecutor(max_workers=self.workers) as ex:
            records = dict(zip(unique, ex.map(self._get, unique), strict=True))
        by_name = {d.name: d for d in deps}
        out: dict[str, list[Vulnerability]] = {}
        warnings: list[str] = []
        for name, vids in ids.items():
            for vid in sorted(vids):
                rec = records.get(vid)
                if rec is None:
                    warnings.append(f"could not fetch OSV record {vid}")
                    rec = {"id": vid}
                if rec.get("withdrawn"):
                    continue
                out.setdefault(name, []).append(osv_to_vulnerability(rec, by_name[name]))
        return out, warnings


# --------------------------------------------------------------------------- offline database


def _event_key(ev: dict) -> tuple[int, Version | None]:
    val = next(iter(ev.values()))
    if val == "0":
        return (0, None)
    return (1, _v(val))


def is_affected(affected: dict, version: str) -> bool:
    """OSV range evaluation for ECOSYSTEM ranges plus the explicit `versions` list."""
    if version in (affected.get("versions") or []):
        return True
    cur = _v(version)
    if cur is None:
        return False
    for rng in affected.get("ranges", []) or []:
        if rng.get("type") not in ("ECOSYSTEM", "SEMVER"):
            continue
        events = [e for e in rng.get("events", []) or [] if e and (next(iter(e.values())) == "0" or _v(next(iter(e.values()))))]
        events.sort(key=lambda e: (_event_key(e)[0], _event_key(e)[1] or Version("0")))
        state = False
        for ev in events:
            kind, val = next(iter(ev.items()))
            ev_v = None if val == "0" else _v(val)
            if kind == "introduced" and (ev_v is None or ev_v <= cur):
                state = True
            elif kind == "fixed" and ev_v is not None and ev_v <= cur:
                state = False
            elif kind == "last_affected" and ev_v is not None and ev_v < cur:
                state = False
        if state:
            return True
    return False


class OsvLocalSource:
    """Offline matching against an OSV export: a directory of JSON records or the ecosystem zip
    (https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip)."""

    name = "osv-local"

    def __init__(self, path: Path):
        self.index: dict[str, list[dict]] = defaultdict(list)
        if path.is_file() and path.suffix == ".zip":
            with zipfile.ZipFile(path) as zf:
                for n in zf.namelist():
                    if n.endswith(".json"):
                        self._add(json.loads(zf.read(n)))
        else:
            for p in sorted(path.rglob("*.json")):
                self._add(json.loads(p.read_text(encoding="utf-8")))

    def _add(self, rec: dict) -> None:
        if rec.get("withdrawn"):
            return
        for aff in rec.get("affected", []) or []:
            pkg = aff.get("package") or {}
            if pkg.get("ecosystem", "PyPI").startswith("PyPI"):
                self.index[normalize_name(pkg.get("name", ""))].append(rec)

    def fetch(self, deps: list[Dependency]) -> tuple[dict[str, list[Vulnerability]], list[str]]:
        out: dict[str, list[Vulnerability]] = {}
        for d in deps:
            if not d.version:
                continue
            seen: set[str] = set()
            for rec in self.index.get(d.name, []):
                if rec["id"] in seen:
                    continue
                for aff in rec.get("affected", []):
                    if normalize_name((aff.get("package") or {}).get("name", "")) == d.name and is_affected(aff, d.version):
                        out.setdefault(d.name, []).append(osv_to_vulnerability(rec, d))
                        seen.add(rec["id"])
                        break
        return out, []
