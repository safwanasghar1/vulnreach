"""Fallback dependency graph from PyPI metadata (requires_dist of each pinned release).

Used when pip cannot resolve the environment (e.g. very old pins that no longer build on the
current Python). Only adds edges between packages already in the set."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from packaging.requirements import InvalidRequirement, Requirement

from ..models import DependencySet, normalize_name

_ENV = {"extra": "", "sys_platform": "linux", "platform_system": "Linux", "os_name": "posix",
        "implementation_name": "cpython", "platform_python_implementation": "CPython"}


def graph_from_pypi(ds: DependencySet, http=None, base_url: str = "https://pypi.org/pypi") -> DependencySet:
    from ..vulns.http import HttpClient, default_cache_dir

    http = http or HttpClient(cache_dir=default_cache_dir())
    pinned = [d for d in ds.deps.values() if d.version]
    if not pinned:
        return ds

    def fetch(dep):
        try:
            data = http.request_json(f"{base_url}/{dep.display_name or dep.name}/{dep.version}/json")
            return dep, data.get("info", {}).get("requires_dist") or []
        except Exception:  # noqa: BLE001
            return dep, None

    with ThreadPoolExecutor(max_workers=8) as ex:
        results = list(ex.map(fetch, pinned))
    ok = 0
    for dep, reqs in results:
        if reqs is None:
            continue
        ok += 1
        for spec in reqs:
            try:
                r = Requirement(spec)
            except InvalidRequirement:
                continue
            try:
                if r.marker is not None and not r.marker.evaluate(_ENV):
                    continue
            except Exception:  # noqa: BLE001
                pass
            n = normalize_name(r.name)
            if n in ds.deps:
                dep.requires.add(n)
    if ok:
        ds.has_graph = True
        ds.sources.append("pypi-metadata")
    return ds
