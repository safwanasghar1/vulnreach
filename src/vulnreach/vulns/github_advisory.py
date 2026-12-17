"""Optional enrichment from the GitHub Advisory Database (GET /advisories/{ghsa_id}).

Used when a source returned no severity (e.g. PyPI JSON) and a GitHub token is available, which is
always the case inside GitHub Actions. Also picks up `vulnerable_functions` when GitHub curated them,
which upgrades a package-level alert to a precise function-level check."""

from __future__ import annotations

import os
from concurrent.futures import ThreadPoolExecutor

from ..models import Vulnerability
from .cvss import cvss3_base_score, severity_from_score
from .http import HttpClient

GITHUB_API = os.environ.get("GITHUB_API_URL", "https://api.github.com")


class GitHubAdvisoryEnricher:
    def __init__(self, token: str | None, http: HttpClient | None = None, api: str = GITHUB_API):
        self.token = token
        self.http = http or HttpClient()
        self.api = api.rstrip("/")

    def _get(self, ghsa: str) -> dict | None:
        import json
        import urllib.request

        req = urllib.request.Request(f"{self.api}/advisories/{ghsa}", headers={
            "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
            **({"Authorization": f"Bearer {self.token}"} if self.token else {}),
        })
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                return json.loads(resp.read())
        except Exception:  # noqa: BLE001
            return None

    def enrich(self, vulns: list[Vulnerability]) -> int:
        todo = [(v, next((i for i in sorted(v.all_ids) if i.startswith("GHSA-")), None)) for v in vulns
                if v.severity in (None, "UNKNOWN") or not v.symbols]
        todo = [(v, g) for v, g in todo if g]
        if not todo:
            return 0
        with ThreadPoolExecutor(max_workers=6) as ex:
            records = list(ex.map(lambda t: self._get(t[1]), todo))
        n = 0
        for (v, _), rec in zip(todo, records, strict=True):
            if not rec:
                continue
            n += 1
            vector = ((rec.get("cvss_severities") or {}).get("cvss_v3") or {}).get("vector_string") \
                or (rec.get("cvss") or {}).get("vector_string")
            score = cvss3_base_score(vector) if vector else None
            if v.severity in (None, "UNKNOWN"):
                v.cvss_vector = v.cvss_vector or vector
                v.cvss_score = v.cvss_score or score
                sev = (rec.get("severity") or "").upper().replace("MEDIUM", "MODERATE")
                v.severity = severity_from_score(score) or sev or "UNKNOWN"
            if not v.symbols:
                funcs = [f for item in rec.get("vulnerabilities", []) or []
                         for f in item.get("vulnerable_functions") or []]
                if funcs:
                    v.symbols = funcs
                    v.symbols_source = "ghsa"
        return n
