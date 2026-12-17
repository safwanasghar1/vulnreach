"""Parsers for the Python dependency manifests and lockfiles we understand.

Each parser returns a DependencySet. They never execute project code (setup.py is read with ast).
"""

from __future__ import annotations

import ast
import configparser
import json
import re
import tomllib
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement

from ..models import Dependency, DependencySet, normalize_name

DEV_GROUP_RE = re.compile(r"^(dev|test|tests|testing|lint|linting|docs?|typing|mypy|ci|style|format|benchmark|bench|qa)([-_].*)?$", re.I)


def _exact_version(req: Requirement) -> str | None:
    specs = list(req.specifier)
    if len(specs) == 1 and specs[0].operator in ("==", "===") and "*" not in specs[0].version:
        return specs[0].version
    return None


def _marker_applies(req: Requirement) -> bool:
    """Evaluate environment markers against the *target* platform we assume (linux, CPython 3.11+).

    Markers that only reference `extra` are treated as applying (we do not know which extras the
    user installs, so we stay conservative)."""
    if req.marker is None:
        return True
    try:
        return req.marker.evaluate({"extra": "", "sys_platform": "linux", "platform_system": "Linux",
                                    "os_name": "posix", "implementation_name": "cpython",
                                    "platform_python_implementation": "CPython"})
    except Exception:  # noqa: BLE001 - unknown marker variable: be conservative
        return True


def _parse_req_string(line: str) -> Requirement | None:
    try:
        return Requirement(line)
    except InvalidRequirement:
        return None


# --------------------------------------------------------------------------- requirements.txt

_VIA_RE = re.compile(r"^\s*#\s+via\s*(.*)$")
_VIA_ITEM_RE = re.compile(r"^\s*#\s{2,}(\S.*)$")


def parse_requirements(path: Path, *, dev: bool | None = None, _seen: set[Path] | None = None) -> DependencySet:
    """requirements.txt incl. `-r`/`-c` includes, line continuations, hashes and pip-compile
    `# via` annotations (which give us the dependency graph for free)."""
    _seen = _seen or set()
    path = path.resolve()
    ds = DependencySet(sources=[str(path)])
    if path in _seen or not path.is_file():
        return ds
    _seen.add(path)
    if dev is None:
        dev = bool(re.search(r"(dev|test|lint|doc|ci)", path.name, re.I))

    raw = path.read_text(encoding="utf-8", errors="replace").splitlines()
    # join continuation lines but keep comment lines intact for `# via` parsing
    lines: list[str] = []
    buf = ""
    for ln in raw:
        if ln.rstrip().endswith("\\") and not ln.lstrip().startswith("#"):
            buf += ln.rstrip()[:-1] + " "
            continue
        lines.append(buf + ln)
        buf = ""
    if buf:
        lines.append(buf)

    via_graph: dict[str, set[str]] = {}  # child -> parents
    saw_via = False
    current: Dependency | None = None
    in_via_block = False

    for ln in lines:
        stripped = ln.strip()
        if not stripped:
            in_via_block = False
            continue
        if stripped.startswith("#"):
            if current is None:
                continue
            m = _VIA_RE.match(ln)
            if m:
                saw_via = True
                in_via_block = True
                rest = m.group(1).strip()
                if rest:
                    via_graph.setdefault(current.name, set()).add(rest)
                    in_via_block = False
                continue
            m = _VIA_ITEM_RE.match(ln)
            if m and in_via_block:
                via_graph.setdefault(current.name, set()).add(m.group(1).strip())
            continue
        in_via_block = False
        m_inc = re.match(r"^(?:-r|--requirement)(?:\s+|=)?(\S.*)$", stripped)
        if m_inc:
            target = re.split(r"\s+#", m_inc.group(1), maxsplit=1)[0].strip()
            sub = parse_requirements(path.parent / target, dev=dev, _seen=_seen)
            _merge(ds, sub)
            current = None
            continue
        if stripped.startswith(("-c ", "--constraint")):
            current = None
            continue  # constraints files pin versions but do not add deps
        if stripped.startswith("-"):  # -e, --index-url, --hash-only lines, etc.
            current = None
            continue
        line_no_comment = re.split(r"\s+#", stripped, maxsplit=1)[0]
        line_no_hash = re.sub(r"\s--hash[=\s]\S+", "", line_no_comment).strip()
        if "://" in line_no_hash and "@" not in line_no_hash:
            current = None
            continue  # bare URL requirement, unknown name
        req = _parse_req_string(line_no_hash)
        if req is None or not _marker_applies(req):
            current = None
            continue
        dep = Dependency(name=normalize_name(req.name), display_name=req.name, version=_exact_version(req),
                         specifier=str(req.specifier) or None, direct=True, dev=dev,
                         source_files=[str(path)])
        current = ds.add(dep)

    if saw_via:
        ds.has_graph = True
        for child, parents in via_graph.items():
            direct = False
            for p in parents:
                if p.startswith(("-r", "-c")) or p.endswith((".in", ".txt", ".toml", ".cfg")) or "(" in p:
                    direct = True  # "-r requirements.in" or "pyproject.toml" => declared by the project
                    continue
                pname = normalize_name(p.split()[0])
                if pname in ds.deps:
                    ds.deps[pname].requires.add(child)
            if child in ds.deps:
                ds.deps[child].direct = direct
    return ds


def _merge(into: DependencySet, other: DependencySet) -> None:
    for d in other.deps.values():
        into.add(d)
    into.has_graph = into.has_graph or other.has_graph
    into.sources.extend(s for s in other.sources if s not in into.sources)
    into.warnings.extend(other.warnings)


# --------------------------------------------------------------------------- pyproject.toml


def parse_pyproject(path: Path) -> tuple[DependencySet, dict]:
    """PEP 621, PEP 735 dependency groups, Poetry, PDM and uv dev groups.

    Returns the DependencySet and the parsed TOML (callers use it for console-script entry points)."""
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    ds = DependencySet(sources=[str(path)])
    project = data.get("project", {})

    def add(spec: str, dev: bool) -> None:
        req = _parse_req_string(spec)
        if req is None or not _marker_applies(req):
            return
        ds.add(Dependency(name=normalize_name(req.name), display_name=req.name, version=_exact_version(req),
                          specifier=str(req.specifier) or None, direct=True, dev=dev, source_files=[str(path)]))

    for spec in project.get("dependencies", []) or []:
        add(spec, False)
    for group, specs in (project.get("optional-dependencies", {}) or {}).items():
        for spec in specs:
            add(spec, bool(DEV_GROUP_RE.match(group)))
    for group, specs in (data.get("dependency-groups", {}) or {}).items():  # PEP 735
        for spec in specs:
            if isinstance(spec, str):
                add(spec, bool(DEV_GROUP_RE.match(group)) or group == "dev")
    tool = data.get("tool", {})
    for spec in (tool.get("uv", {}).get("dev-dependencies", []) or []):
        add(spec, True)
    for _group, specs in (tool.get("pdm", {}).get("dev-dependencies", {}) or {}).items():
        for spec in specs:
            add(spec, True)

    poetry = tool.get("poetry", {})
    if poetry:
        def add_poetry(table: dict, dev: bool) -> None:
            for name, val in (table or {}).items():
                if name.lower() == "python":
                    continue
                version = val if isinstance(val, str) else (val.get("version") if isinstance(val, dict) else None)
                exact = None
                if version and re.fullmatch(r"=?=?\s*\d[\w.\-+!]*", version.strip()):
                    exact = version.strip().lstrip("=").strip()
                ds.add(Dependency(name=normalize_name(name), display_name=name, version=exact, specifier=version,
                                  direct=True, dev=dev, source_files=[str(path)]))
        add_poetry(poetry.get("dependencies", {}), False)
        add_poetry(poetry.get("dev-dependencies", {}), True)
        for gname, group in (poetry.get("group", {}) or {}).items():
            add_poetry(group.get("dependencies", {}), gname != "main")
    return ds, data


# --------------------------------------------------------------------------- lockfiles


def parse_poetry_lock(path: Path) -> DependencySet:
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    ds = DependencySet(sources=[str(path)], has_graph=True)
    for pkg in data.get("package", []):
        name = normalize_name(pkg["name"])
        dep = Dependency(name=name, display_name=pkg["name"], version=pkg.get("version"), direct=False,
                         dev=pkg.get("category") == "dev", source_files=[str(path)])
        dep.requires = {normalize_name(n) for n in (pkg.get("dependencies") or {})}
        for extra_deps in (pkg.get("extras") or {}).values():
            for spec in extra_deps:
                r = _parse_req_string(spec)
                if r:
                    dep.requires.add(normalize_name(r.name))
        ds.add(dep)
    return ds


def parse_uv_lock(path: Path) -> tuple[DependencySet, set[str]]:
    """Returns (deps, names directly required by the workspace root packages)."""
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    ds = DependencySet(sources=[str(path)], has_graph=True)
    roots: set[str] = set()
    dev_roots: set[str] = set()
    for pkg in data.get("package", []):
        name = normalize_name(pkg["name"])
        src = pkg.get("source", {}) or {}
        deps = {normalize_name(d["name"]) for d in pkg.get("dependencies", []) or []}
        for extra in (pkg.get("optional-dependencies") or {}).values():
            deps |= {normalize_name(d["name"]) for d in extra}
        if "editable" in src or "virtual" in src:  # the project itself
            roots |= deps
            for _group, items in (pkg.get("dev-dependencies") or {}).items():
                dev_roots |= {normalize_name(d["name"]) for d in items}
            continue
        dep = Dependency(name=name, display_name=pkg["name"], version=pkg.get("version"), direct=False,
                         source_files=[str(path)])
        dep.requires = deps
        ds.add(dep)
    for n in roots | dev_roots:
        if n in ds.deps:
            ds.deps[n].direct = True
            ds.deps[n].dev = n in dev_roots and n not in roots
    return ds, roots | dev_roots


def parse_pipfile_lock(path: Path) -> DependencySet:
    data = json.loads(path.read_text(encoding="utf-8"))
    ds = DependencySet(sources=[str(path)])
    for section, dev in (("default", False), ("develop", True)):
        for name, info in (data.get(section) or {}).items():
            v = (info.get("version") or "").lstrip("=") or None
            ds.add(Dependency(name=normalize_name(name), display_name=name, version=v, dev=dev,
                              source_files=[str(path)]))
    return ds


def parse_pylock(path: Path) -> DependencySet:
    """PEP 751 pylock.toml."""
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    ds = DependencySet(sources=[str(path)])
    graph = False
    for pkg in data.get("packages", []):
        dep = Dependency(name=normalize_name(pkg["name"]), display_name=pkg["name"], version=pkg.get("version"),
                         source_files=[str(path)])
        if "dependencies" in pkg:
            graph = True
            dep.requires = {normalize_name(d["name"]) for d in pkg["dependencies"] if "name" in d}
        ds.add(dep)
    ds.has_graph = graph
    return ds


# --------------------------------------------------------------------------- setup.py / setup.cfg


def parse_setup_py(path: Path) -> DependencySet:
    """Statically read install_requires / extras_require literals from setup.py (never executed)."""
    ds = DependencySet(sources=[str(path)])
    try:
        tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
    except SyntaxError:
        return ds
    consts: dict[str, ast.AST] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            consts[node.targets[0].id] = node.value

    def literal(node: ast.AST):
        if isinstance(node, ast.Name) and node.id in consts:
            node = consts[node.id]
        try:
            return ast.literal_eval(node)
        except Exception:  # noqa: BLE001
            return None

    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and getattr(node.func, "id", getattr(node.func, "attr", None)) == "setup":
            for kw in node.keywords:
                if kw.arg == "install_requires":
                    for spec in literal(kw.value) or []:
                        _add_spec(ds, spec, False, path)
                elif kw.arg in ("extras_require", "tests_require"):
                    val = literal(kw.value)
                    if isinstance(val, dict):
                        for group, specs in val.items():
                            for spec in specs or []:
                                _add_spec(ds, spec, bool(DEV_GROUP_RE.match(str(group))), path)
                    elif isinstance(val, list):
                        for spec in val:
                            _add_spec(ds, spec, True, path)
    return ds


def parse_setup_cfg(path: Path) -> tuple[DependencySet, configparser.ConfigParser]:
    cp = configparser.ConfigParser(interpolation=None)
    ds = DependencySet(sources=[str(path)])
    try:
        cp.read(path, encoding="utf-8")
    except configparser.Error:
        return ds, cp
    if cp.has_option("options", "install_requires"):
        for spec in cp.get("options", "install_requires").splitlines():
            _add_spec(ds, spec.strip(), False, path)
    if cp.has_section("options.extras_require"):
        for group, specs in cp.items("options.extras_require"):
            for spec in specs.splitlines():
                _add_spec(ds, spec.strip(), bool(DEV_GROUP_RE.match(group)), path)
    return ds, cp


def _add_spec(ds: DependencySet, spec: str, dev: bool, path: Path) -> None:
    if not spec or not isinstance(spec, str) or spec.startswith("#"):
        return
    req = _parse_req_string(spec)
    if req is None or not _marker_applies(req):
        return
    ds.add(Dependency(name=normalize_name(req.name), display_name=req.name, version=_exact_version(req),
                      specifier=str(req.specifier) or None, direct=True, dev=dev, source_files=[str(path)]))
