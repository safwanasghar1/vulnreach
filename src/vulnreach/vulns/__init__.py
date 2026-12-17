"""Vulnerability lookup: pluggable sources + alias de-duplication + symbol enrichment."""

from __future__ import annotations

from pathlib import Path

from ..models import DependencySet, Vulnerability
from .cvss import SEVERITY_RANK
from .http import HttpClient, default_cache_dir
from .osv import OsvApiSource, OsvLocalSource
from .pip_audit import PipAuditSource
from .pypi import PyPIJsonSource
from .symbols import apply_symbols

SOURCES = ("auto", "osv", "pypi", "pip-audit", "osv-local")


class AutoSource:
    """OSV API first (richest data); fall back to PyPI JSON when OSV is unreachable."""

    name = "auto"

    def __init__(self, http: HttpClient):
        self.osv = OsvApiSource(http)
        self.pypi = PyPIJsonSource(http)

    def fetch(self, deps):
        try:
            res, warns = self.osv.fetch(deps)
            self.name = "osv"
            return res, warns
        except Exception as exc:  # noqa: BLE001
            self.pypi.enrich = False  # OSV is unreachable; do not probe it again per advisory
            res, warns = self.pypi.fetch(deps)
            self.name = "pypi"
            return res, [f"OSV API unavailable ({type(exc).__name__}); used PyPI JSON advisories", *warns]


def make_source(kind: str = "auto", *, osv_db: Path | None = None, cache: bool = True,
                osv_url: str | None = None, pypi_url: str | None = None):
    http = HttpClient(cache_dir=default_cache_dir() if cache else None)
    if kind == "osv":
        return OsvApiSource(http, **({"base_url": osv_url} if osv_url else {}))
    if kind == "pypi":
        kw = {}
        if pypi_url:
            kw["base_url"] = pypi_url
        if osv_url:
            kw["osv_url"] = osv_url
        return PyPIJsonSource(http, **kw)
    if kind == "pip-audit":
        return PipAuditSource()
    if kind == "osv-local":
        if not osv_db:
            raise ValueError("--osv-db is required for the osv-local source")
        return OsvLocalSource(osv_db)
    if kind == "auto":
        if osv_db:
            return OsvLocalSource(osv_db)
        return AutoSource(http)
    raise ValueError(f"unknown vulnerability source {kind!r}; choose from {SOURCES}")


def dedupe(vulns: list[Vulnerability]) -> list[Vulnerability]:
    """Collapse PYSEC/GHSA/CVE records describing the same issue (they reference each other via aliases)."""
    parent = list(range(len(vulns)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    owner: dict[str, int] = {}
    for i, v in enumerate(vulns):
        for vid in v.all_ids:
            if vid in owner:
                parent[find(i)] = find(owner[vid])
            else:
                owner[vid] = i
    groups: dict[int, list[Vulnerability]] = {}
    for i, v in enumerate(vulns):
        groups.setdefault(find(i), []).append(v)

    merged: list[Vulnerability] = []
    for members in groups.values():
        # canonical record: one with a score, then GHSA ids (best curated metadata), then longest details
        members.sort(key=lambda v: (v.cvss_score is None, not v.id.startswith("GHSA-"), -len(v.details or "")))
        best = members[0]
        ids: set[str] = set()
        fixed: list[str] = []
        for m in members:
            ids |= m.all_ids
            for f in m.fixed_versions:
                if f not in fixed:
                    fixed.append(f)
            if SEVERITY_RANK.get(m.severity, -1) > SEVERITY_RANK.get(best.severity, -1):
                best.severity = m.severity
            if not best.summary and m.summary:
                best.summary = m.summary
            if not best.symbols and m.symbols:
                best.symbols, best.symbols_source = m.symbols, m.symbols_source
        best.aliases = sorted(ids - {best.id})
        best.fixed_versions = fixed
        merged.append(best)
    return merged


def collect_vulnerabilities(ds: DependencySet, source, *, include_dev: bool = True,
                            config_symbols: dict[str, list[str]] | None = None,
                            use_curated_symbols: bool = True,
                            ignore_ids: set[str] | None = None,
                            github_token: str | None = None) -> tuple[dict[str, list[Vulnerability]], list[str]]:
    deps = [d for d in ds.deps.values() if d.version and (include_dev or not d.dev)]
    unpinned = [d.name for d in ds.deps.values() if not d.version and d.direct]
    warnings = []
    if unpinned:
        warnings.append("skipped unpinned dependencies (no exact version; pass --resolve always or add a "
                        "lockfile): " + ", ".join(sorted(unpinned)))
    raw, src_warnings = source.fetch(deps)
    warnings.extend(src_warnings)
    out: dict[str, list[Vulnerability]] = {}
    for name, vulns in raw.items():
        merged = dedupe(vulns)
        if ignore_ids:
            merged = [v for v in merged if not (v.all_ids & ignore_ids)]
        if merged:
            out[name] = merged
    all_vulns = [v for vs in out.values() for v in vs]
    if github_token and any(v.severity in (None, "UNKNOWN") for v in all_vulns):
        from .github_advisory import GitHubAdvisoryEnricher

        GitHubAdvisoryEnricher(github_token).enrich(all_vulns)
    for name, vs in out.items():
        for v in vs:
            apply_symbols(v, config_symbols, use_curated_symbols)
        out[name] = sorted(vs, key=lambda v: (-SEVERITY_RANK.get(v.severity, -1), v.display_id))
    return out, warnings
