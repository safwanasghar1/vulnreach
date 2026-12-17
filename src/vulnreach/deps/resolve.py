"""Resolve unpinned requirements and recover the transitive dependency graph using pip's own
resolver (`pip install --dry-run --report`), without installing anything."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement

from ..models import Dependency, DependencySet, normalize_name

_ENV = {"sys_platform": "linux", "platform_system": "Linux", "os_name": "posix",
        "implementation_name": "cpython", "platform_python_implementation": "CPython"}


def _req_line(dep: Dependency) -> str:
    if dep.version:
        return f"{dep.display_name or dep.name}=={dep.version}"
    spec = dep.specifier or ""
    # Poetry caret/tilde constraints are not PEP 440; drop them rather than fail the whole resolve
    if any(c in spec for c in "^~") and "~=" not in spec:
        spec = ""
    return f"{dep.display_name or dep.name}{spec}"


_FAIL_RE = re.compile(r"(?:No matching distribution found for|Could not find a version that satisfies the requirement)"
                      r"\s+([A-Za-z0-9][A-Za-z0-9._\-]*)")


def _run_pip(wanted: list[Dependency], python: str | None, timeout: int) -> tuple[dict | None, str | None, str]:
    """Returns (report, name of the requirement pip choked on, error tail)."""
    with tempfile.TemporaryDirectory() as tmp:
        req = Path(tmp, "requirements.txt")
        req.write_text("\n".join(_req_line(d) for d in wanted) + "\n")
        report = Path(tmp, "report.json")
        cmd = [python or sys.executable, "-m", "pip", "install", "--dry-run", "--ignore-installed", "--quiet",
               "--disable-pip-version-check", "--ignore-requires-python", "--report", str(report),
               "-r", str(req)]
        env = {**os.environ, "PIP_NO_INPUT": "1"}
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return None, None, str(exc)
        if proc.returncode == 0 and report.exists():
            return json.loads(report.read_text()), None, ""
        text = proc.stderr or proc.stdout
        m = _FAIL_RE.search(text)
        name = m.group(1) if m else None
        tail = " | ".join(text.strip().splitlines()[-2:])[:400]
        return None, name, tail


def resolve_with_pip(ds: DependencySet, *, include_dev: bool = False, python: str | None = None,
                     timeout: int = 600) -> DependencySet:
    """Return a new DependencySet with exact versions and dependency edges from pip's resolver.

    Direct/dev flags from the input are preserved. On failure the input is returned unchanged with
    a warning attached."""
    wanted = [d for d in ds.deps.values() if d.direct and (include_dev or not d.dev)]
    if not wanted:
        return ds
    dropped: list[str] = []
    data = None
    for _attempt in range(6):
        data, failing, err = _run_pip(wanted, python, timeout)
        if data is not None:
            break
        bad = [d for d in wanted if failing and normalize_name(failing) == d.name]
        if not bad:
            ds.warnings.append("pip resolution failed: " + err)
            return ds
        dropped.append(bad[0].label)
        wanted = [d for d in wanted if d is not bad[0]]
        if not wanted:
            break
    if data is None:
        ds.warnings.append("pip resolution failed for every requirement")
        return ds
    if dropped:
        ds.warnings.append("pip could not resolve (kept as pinned, transitive deps unknown): " + ", ".join(dropped))

    out = DependencySet(sources=[*ds.sources, "pip-resolver"], has_graph=True, warnings=list(ds.warnings))
    installed = {normalize_name(i["metadata"]["name"]): i for i in data.get("install", [])}
    for name, item in installed.items():
        meta = item["metadata"]
        extras = set(item.get("requested_extras") or [])
        requires: set[str] = set()
        for spec in meta.get("requires_dist") or []:
            try:
                r = Requirement(spec)
            except InvalidRequirement:
                continue
            if r.marker is not None:
                envs = [{**_ENV, "extra": e} for e in (extras or {""})]
                try:
                    if not any(r.marker.evaluate(e) for e in envs):
                        continue
                except Exception:  # noqa: BLE001
                    pass
            requires.add(normalize_name(r.name))
        original = ds.deps.get(name)
        out.add(Dependency(
            name=name, display_name=meta["name"], version=meta["version"],
            specifier=original.specifier if original else None,
            direct=bool(original and original.direct) or bool(item.get("requested")),
            dev=bool(original and original.dev),
            source_files=list(original.source_files) if original else ["pip-resolver"],
            requires={r for r in requires if r in installed},
        ))
    # keep dev deps we did not resolve so they still get scanned if pinned
    for d in ds.deps.values():
        if d.name not in out.deps and d.version:
            out.add(d)
    return out
