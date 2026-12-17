"""Find and merge every dependency manifest/lockfile in a repository."""

from __future__ import annotations

import configparser
import fnmatch
from dataclasses import dataclass, field
from pathlib import Path

from ..models import DependencySet
from . import parsers
from .pypi_graph import graph_from_pypi
from .resolve import resolve_with_pip

REQUIREMENTS_GLOBS = ["requirements*.txt", "requirements/*.txt", "requirements*.in", "requirements/*.in"]


@dataclass
class ProjectMetadata:
    """Bits of packaging metadata the call-graph stage cares about."""

    console_scripts: dict[str, str] = field(default_factory=dict)  # name -> "pkg.mod:func"
    entry_point_groups: dict[str, dict[str, str]] = field(default_factory=dict)
    is_library: bool = False


def _merge_versions(manifest: DependencySet, lock: DependencySet, lock_roots: set[str] | None = None) -> DependencySet:
    """Lockfile supplies versions + graph; manifest decides what is 'direct'."""
    out = DependencySet(sources=[*manifest.sources, *lock.sources], has_graph=lock.has_graph,
                        warnings=[*manifest.warnings, *lock.warnings])
    declared = set(manifest.deps)
    for d in lock.deps.values():
        if declared:
            d.direct = d.name in declared
            d.dev = manifest.deps[d.name].dev if d.name in declared else d.dev
        elif lock_roots is not None:
            d.direct = d.name in lock_roots
        else:
            d.direct = True
        if d.name in manifest.deps:
            d.specifier = manifest.deps[d.name].specifier
            d.source_files = [*manifest.deps[d.name].source_files, *d.source_files]
        out.add(d)
    for d in manifest.deps.values():  # declared but missing from the lock (stale lock)
        if d.name not in out.deps:
            out.add(d)
            out.warnings.append(f"{d.name} is declared but not present in the lockfile")
    return out


def collect_dependencies(root: Path, *, resolve: str = "auto", include_dev: bool = False,
                         requirement_files: list[Path] | None = None) -> tuple[DependencySet, ProjectMetadata]:
    """Discover manifests under *root* and return a merged DependencySet.

    resolve: "auto"  - run pip's resolver only if a direct dependency is unpinned or the graph is unknown
             "always"/"never"
    """
    root = root.resolve()
    meta = ProjectMetadata()
    manifest = DependencySet()
    lock: DependencySet | None = None
    lock_roots: set[str] | None = None

    def merge_into(target: DependencySet, src: DependencySet) -> None:
        for d in src.deps.values():
            target.add(d)
        target.has_graph = target.has_graph or src.has_graph
        target.sources.extend(src.sources)
        target.warnings.extend(src.warnings)

    # ---- manifests
    pyproject = root / "pyproject.toml"
    if pyproject.is_file():
        try:
            ds, data = parsers.parse_pyproject(pyproject)
            merge_into(manifest, ds)
            proj = data.get("project", {})
            meta.console_scripts.update(proj.get("scripts", {}) or {})
            meta.console_scripts.update(proj.get("gui-scripts", {}) or {})
            for grp, eps in (proj.get("entry-points", {}) or {}).items():
                meta.entry_point_groups[grp] = dict(eps)
            meta.console_scripts.update(data.get("tool", {}).get("poetry", {}).get("scripts", {}) or {})
            meta.is_library = bool(proj.get("name") or data.get("tool", {}).get("poetry", {}).get("name"))
        except Exception as exc:  # noqa: BLE001
            manifest.warnings.append(f"could not parse {pyproject.name}: {exc}")
    setup_cfg = root / "setup.cfg"
    if setup_cfg.is_file():
        ds, cp = parsers.parse_setup_cfg(setup_cfg)
        merge_into(manifest, ds)
        if cp.has_section("options.entry_points"):
            try:
                for line in cp.get("options.entry_points", "console_scripts", fallback="").splitlines():
                    if "=" in line:
                        k, v = line.split("=", 1)
                        meta.console_scripts[k.strip()] = v.strip()
            except configparser.Error:
                pass
        meta.is_library = meta.is_library or cp.has_option("metadata", "name")
    setup_py = root / "setup.py"
    if setup_py.is_file():
        merge_into(manifest, parsers.parse_setup_py(setup_py))
        meta.is_library = True

    req_files = requirement_files or sorted({p for g in REQUIREMENTS_GLOBS for p in root.glob(g) if p.is_file()})
    # prefer compiled .txt over .in when both exist (the .txt has exact pins and the graph)
    txt_stems = {p.with_suffix("").name for p in req_files if p.suffix == ".txt"}
    for rf in req_files:
        if rf.suffix == ".in" and rf.with_suffix("").name in txt_stems:
            continue
        merge_into(manifest, parsers.parse_requirements(rf))

    # ---- lockfiles (first match wins)
    if (root / "uv.lock").is_file():
        lock, lock_roots = parsers.parse_uv_lock(root / "uv.lock")
    elif (root / "poetry.lock").is_file():
        lock = parsers.parse_poetry_lock(root / "poetry.lock")
    elif (root / "pylock.toml").is_file():
        lock = parsers.parse_pylock(root / "pylock.toml")
    elif (root / "Pipfile.lock").is_file():
        lock = parsers.parse_pipfile_lock(root / "Pipfile.lock")
    else:
        for p in root.glob("pylock.*.toml"):
            lock = parsers.parse_pylock(p)
            break

    ds = _merge_versions(manifest, lock, lock_roots) if lock is not None else manifest

    needs_resolve = any(d.version is None for d in ds.deps.values() if d.direct and (include_dev or not d.dev)) \
        or not ds.has_graph
    if resolve == "always" or (resolve == "auto" and needs_resolve and ds.deps):
        ds = resolve_with_pip(ds, include_dev=include_dev)
        if not ds.has_graph:
            ds = graph_from_pypi(ds)

    if not ds.deps:
        ds.warnings.append("no dependency manifests found (looked for pyproject.toml, requirements*.txt, "
                           "setup.py/cfg, uv.lock, poetry.lock, Pipfile.lock, pylock.toml)")
    return ds, meta


def matches_any(path: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatch(path, p) for p in patterns)
