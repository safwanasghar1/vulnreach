"""PyPI JSON API source: GET https://pypi.org/pypi/<name>/<version>/json -> "vulnerabilities".

PyPI serves OSV advisories (PYSEC + GHSA) per release, so this works on networks where only the
package index is reachable. Records carry no CVSS data, so when the OSV API is reachable we
enrich severity from GET /v1/vulns/{id}; otherwise severity stays UNKNOWN."""

from __future__ import annotations

import urllib.error
from concurrent.futures import ThreadPoolExecutor

from ..models import Dependency, Vulnerability
from .http import HttpClient
from .osv import OSV_API, osv_to_vulnerability

PYPI_JSON = "https://pypi.org/pypi"


class PyPIJsonSource:
    name = "pypi"

    def __init__(self, http: HttpClient | None = None, base_url: str = PYPI_JSON, enrich: bool = True,
                 osv_url: str = OSV_API, workers: int = 8):
        self.http = http or HttpClient()
        self.base_url = base_url.rstrip("/")
        self.enrich = enrich
        self.osv_url = osv_url.rstrip("/")
        self.workers = workers
        self._osv_ok: bool | None = None

    def _one(self, dep: Dependency) -> tuple[Dependency, list[dict], str | None]:
        url = f"{self.base_url}/{dep.display_name or dep.name}/{dep.version}/json"
        try:
            data = self.http.request_json(url)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return dep, [], f"{dep.label}: not found on PyPI (private package or yanked version?)"
            return dep, [], f"{dep.label}: PyPI error {exc.code}"
        except Exception as exc:  # noqa: BLE001
            return dep, [], f"{dep.label}: {exc}"
        return dep, [v for v in data.get("vulnerabilities", []) or [] if not v.get("withdrawn")], None

    def _osv_record(self, vid: str) -> dict | None:
        if self._osv_ok is False:
            return None
        try:
            rec = self.http.request_json(f"{self.osv_url}/vulns/{vid}")
            self._osv_ok = True
            return rec
        except Exception:  # noqa: BLE001
            if self._osv_ok is None:
                self._osv_ok = False
            return None

    def fetch(self, deps: list[Dependency]) -> tuple[dict[str, list[Vulnerability]], list[str]]:
        deps = [d for d in deps if d.version]
        with ThreadPoolExecutor(max_workers=self.workers) as ex:
            results = list(ex.map(self._one, deps))
        out: dict[str, list[Vulnerability]] = {}
        warnings = [w for _, _, w in results if w]
        if self.enrich and any(vs for _, vs, _ in results):
            first = next(v["id"] for _, vs, _ in results for v in vs)
            self._osv_record(first)  # probe once so we do not wait on N timeouts when OSV is blocked
        for dep, vulns, _ in results:
            for raw in vulns:
                rec = self._osv_record(raw["id"]) if self.enrich else None
                if rec is not None:
                    v = osv_to_vulnerability(rec, dep)
                    v.aliases = sorted(set(v.aliases) | set(raw.get("aliases") or []))
                else:
                    v = Vulnerability(
                        id=raw["id"], package=dep.name, version=dep.version,
                        aliases=sorted(set(raw.get("aliases") or [])), summary=raw.get("summary"),
                        details=raw.get("details"), severity="UNKNOWN",
                        fixed_versions=list(raw.get("fixed_in") or []), url=raw.get("link"),
                    )
                out.setdefault(dep.name, []).append(v)
        if self.enrich and self._osv_ok is False:
            warnings.append("OSV API unreachable: severity scores unavailable (PyPI does not publish CVSS)")
        return out, warnings
