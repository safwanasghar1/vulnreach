"""Discover Python modules in a repository (and, in deep mode, in site-packages) and map file
paths <-> dotted module names."""

from __future__ import annotations

import fnmatch
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_EXCLUDES = [
    ".git", ".hg", ".svn", ".tox", ".nox", ".venv", "venv", "env", ".env", "virtualenv", "site-packages",
    "node_modules", "__pycache__", "build", "dist", ".eggs", "*.egg-info", ".mypy_cache", ".pytest_cache",
    ".ruff_cache", "htmlcov", ".idea", ".vscode", "docs/_build",
]
TEST_PATTERNS = ["test_*.py", "*_test.py", "tests.py", "conftest.py"]
TEST_DIRS = {"tests", "test", "testing", "unittests", "integration_tests", "functional_tests"}

STDLIB = set(getattr(sys, "stdlib_module_names", ())) | {"__future__", "builtins"}


@dataclass
class ModuleInfo:
    name: str  # canonical dotted name
    path: Path
    rel_path: str  # relative to repo root (or site-packages dir for library modules)
    is_package: bool
    library: bool = False  # from site-packages (deep mode)
    is_test: bool = False
    aliases: list[str] = field(default_factory=list)


def _is_excluded(rel_parts: tuple[str, ...], patterns: list[str]) -> bool:
    rel = "/".join(rel_parts)
    for pat in patterns:
        if any(fnmatch.fnmatch(p, pat) for p in rel_parts):
            return True
        if "/" in pat and (fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(rel, pat + "/*")):
            return True
    return False


def _is_test_path(rel_parts: tuple[str, ...]) -> bool:
    if any(p in TEST_DIRS for p in rel_parts[:-1]):
        return True
    return any(fnmatch.fnmatch(rel_parts[-1], p) for p in TEST_PATTERNS)


def _package_name(path: Path, stop: Path) -> str:
    """Dotted name from the top-most chain of __init__.py packages (never climbing above *stop*)."""
    parts = [] if path.name == "__init__.py" else [path.stem]
    d = path.parent
    while (d / "__init__.py").is_file():
        parts.append(d.name)
        if d == stop:
            break
        d = d.parent
    return ".".join(reversed(parts))


class ModuleIndex:
    """All analysable modules, addressable by dotted name (with aliases for src/ layouts and
    namespace packages)."""

    def __init__(self, root: Path, *, exclude: list[str] | None = None, include_tests: bool = True,
                 site_packages: list[Path] | None = None, deep_packages: set[str] | None = None):
        self.root = root.resolve()
        self.modules: dict[str, ModuleInfo] = {}  # canonical name -> info
        self._by_name: dict[str, list[ModuleInfo]] = {}  # name or alias -> infos
        self.by_path: dict[Path, ModuleInfo] = {}
        self.site_packages = [p.resolve() for p in site_packages or []]
        self.deep_packages = deep_packages  # top-level import names allowed from site-packages
        self._lib_cache: dict[str, ModuleInfo | None] = {}
        self.parse_errors: list[str] = []
        self._discover(exclude if exclude is not None else DEFAULT_EXCLUDES, include_tests)

    # ------------------------------------------------------------------ repo discovery
    def _discover(self, exclude: list[str], include_tests: bool) -> None:
        for dirpath, dirnames, filenames in os.walk(self.root):
            dp = Path(dirpath)
            rel_dir = dp.relative_to(self.root).parts
            # prune excluded dirs and nested virtualenvs
            keep = []
            for dn in dirnames:
                if _is_excluded((*rel_dir, dn), exclude) or (dp / dn / "pyvenv.cfg").exists():
                    continue
                keep.append(dn)
            dirnames[:] = sorted(keep)
            for fn in sorted(filenames):
                if not fn.endswith(".py"):
                    continue
                rel_parts = (*rel_dir, fn)
                if _is_excluded(rel_parts, exclude):
                    continue
                is_test = _is_test_path(rel_parts)
                if is_test and not include_tests:
                    continue
                self._register(dp / fn, rel_parts, is_test)

    def _register(self, path: Path, rel_parts: tuple[str, ...], is_test: bool) -> None:
        name = _package_name(path, self.root)
        if not name:  # an __init__.py at the repo root
            name = self.root.name
        rel = "/".join(rel_parts)
        info = ModuleInfo(name=name, path=path, rel_path=rel, is_package=path.name == "__init__.py",
                          is_test=is_test)
        # alias names: relative to repo root and to src/ (namespace packages, scripts run from root)
        stem_parts = list(rel_parts[:-1]) + ([] if path.name == "__init__.py" else [path.stem])
        aliases = {".".join(stem_parts)}
        if stem_parts and stem_parts[0] in ("src", "lib", "app", "python"):
            aliases.add(".".join(stem_parts[1:]))
        aliases.discard(name)
        aliases.discard("")
        canonical = name
        if canonical in self.modules:  # two scripts with the same stem in different dirs
            canonical = ".".join(stem_parts) or name
            if canonical in self.modules:
                canonical = rel
            aliases.add(name)
            aliases.discard(canonical)
        info.name = canonical
        info.aliases = sorted(a for a in aliases if all(p.isidentifier() for p in a.split(".")))
        self.modules[canonical] = info
        self.by_path[path] = info
        for n in [canonical, *info.aliases]:
            self._by_name.setdefault(n, []).append(info)

    # ------------------------------------------------------------------ lookup
    def get(self, name: str, near: ModuleInfo | None = None) -> ModuleInfo | None:
        cands = self._by_name.get(name)
        if cands:
            if len(cands) == 1 or near is None:
                # prefer canonical matches over aliases
                exact = [c for c in cands if c.name == name]
                return (exact or cands)[0]
            # prefer the candidate sharing the longest directory prefix with the importer
            def shared(c: ModuleInfo) -> int:
                a, b = c.path.parts, near.path.parts
                n = 0
                while n < min(len(a), len(b)) and a[n] == b[n]:
                    n += 1
                return n
            return max(cands, key=shared)
        return self._library(name)

    def has(self, name: str) -> bool:
        return self.get(name) is not None

    def repo_modules(self) -> list[ModuleInfo]:
        return list(self.modules.values())

    def top_level_names(self) -> set[str]:
        out = set()
        for n in self._by_name:
            out.add(n.split(".")[0])
        return out

    # ------------------------------------------------------------------ deep mode (site-packages)
    def _library(self, name: str) -> ModuleInfo | None:
        if not self.site_packages:
            return None
        if name in self._lib_cache:
            return self._lib_cache[name]
        top = name.split(".")[0]
        result = None
        if top not in STDLIB and (self.deep_packages is None or top in self.deep_packages
                                  or any(name == p or name.startswith(p + ".") for p in self.deep_packages)):
            parts = name.split(".")
            for sp in self.site_packages:
                f = sp.joinpath(*parts).with_suffix(".py")
                pkg = sp.joinpath(*parts, "__init__.py")
                if pkg.is_file():
                    result = ModuleInfo(name, pkg, str(pkg.relative_to(sp)), True, library=True)
                    break
                if f.is_file():
                    result = ModuleInfo(name, f, str(f.relative_to(sp)), False, library=True)
                    break
                if sp.joinpath(*parts).is_dir() and len(parts) == 1:  # PEP 420 namespace package
                    continue
        self._lib_cache[name] = result
        return result
