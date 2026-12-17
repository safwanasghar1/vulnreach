"""Core data model shared by every stage of the pipeline.

Pipeline:  dependencies -> vulnerabilities -> call graph -> reachability -> findings -> reports
"""

from __future__ import annotations

import enum
import re
from dataclasses import dataclass, field
from typing import Any

_NORMALIZE_RE = re.compile(r"[-_.]+")


def normalize_name(name: str) -> str:
    """PEP 503 normalisation: 'PyYAML' -> 'pyyaml', 'python_dateutil' -> 'python-dateutil'."""
    return _NORMALIZE_RE.sub("-", name).lower().strip()


# --------------------------------------------------------------------------- dependencies


@dataclass
class Dependency:
    name: str  # normalised distribution name
    version: str | None = None  # exact resolved version, if known
    display_name: str | None = None
    specifier: str | None = None  # original constraint, e.g. ">=2.0,<3"
    direct: bool = True  # declared by the project (vs. pulled in transitively)
    dev: bool = False  # only in a dev / test dependency group
    source_files: list[str] = field(default_factory=list)
    requires: set[str] = field(default_factory=set)  # normalised names this dist depends on

    @property
    def label(self) -> str:
        return f"{self.display_name or self.name}=={self.version}" if self.version else (self.display_name or self.name)


@dataclass
class DependencySet:
    deps: dict[str, Dependency] = field(default_factory=dict)
    # True when we know the dependency edges (lockfile / resolver / pip-compile "via" comments)
    has_graph: bool = False
    sources: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def add(self, dep: Dependency) -> Dependency:
        existing = self.deps.get(dep.name)
        if existing is None:
            self.deps[dep.name] = dep
            return dep
        # merge: exact version wins, direct wins, union of edges/sources
        existing.version = existing.version or dep.version
        existing.specifier = existing.specifier or dep.specifier
        existing.display_name = existing.display_name or dep.display_name
        existing.direct = existing.direct or dep.direct
        existing.dev = existing.dev and dep.dev
        existing.requires |= dep.requires
        for s in dep.source_files:
            if s not in existing.source_files:
                existing.source_files.append(s)
        return existing

    def dependents_of(self, name: str) -> list[str]:
        return sorted(d.name for d in self.deps.values() if name in d.requires)


# --------------------------------------------------------------------------- vulnerabilities


@dataclass
class Vulnerability:
    id: str
    package: str  # normalised dist name
    version: str | None
    aliases: list[str] = field(default_factory=list)
    summary: str | None = None
    details: str | None = None
    severity: str | None = None  # CRITICAL / HIGH / MODERATE / LOW / UNKNOWN
    cvss_score: float | None = None
    cvss_vector: str | None = None
    fixed_versions: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    # Known vulnerable symbols, e.g. ["yaml.full_load", "yaml.FullLoader"]. Empty => package-level.
    symbols: list[str] = field(default_factory=list)
    symbols_source: str | None = None  # "osv" | "curated" | "config"
    url: str | None = None

    @property
    def display_id(self) -> str:
        """Prefer a GHSA/CVE id for humans, keep the canonical id otherwise."""
        for prefix in ("GHSA-", "CVE-"):
            for a in [self.id, *self.aliases]:
                if a.startswith(prefix):
                    return a
        return self.id

    @property
    def all_ids(self) -> set[str]:
        return {self.id, *self.aliases}


# --------------------------------------------------------------------------- findings


class Status(enum.StrEnum):
    REACHABLE = "reachable"
    UNCERTAIN = "uncertain"
    UNREACHABLE = "unreachable"


class Reason(enum.StrEnum):
    # reachable
    CALL_PATH = "call_path"  # static path from an entry point into the package / symbol
    TRANSITIVE_PATH = "transitive_path"  # path into a dependency that depends on the vulnerable package
    RUNTIME_LAUNCHER = "runtime_launcher"  # server/runner invoked by the deployment (gunicorn, uvicorn, ...)
    # uncertain
    DYNAMIC_DISPATCH = "dynamic_dispatch"  # getattr / importlib / eval on a reachable path
    STRING_REFERENCE = "string_reference"  # module named in a string literal (settings, plugin registry)
    NO_DEPENDENCY_GRAPH = "no_dependency_graph"  # transitive dep but edges unknown
    LAUNCHER_UNCONFIRMED = "launcher_unconfirmed"
    OPTIONAL_INTEGRATION = "optional_integration"  # loaded at runtime by a reachable framework (DB driver, ...)
    SIDE_EFFECT_IMPORT = "side_effect_import"  # imported by reachable code, never referenced
    # unreachable
    NOT_IMPORTED = "not_imported"
    IMPORTED_NOT_REACHED = "imported_not_reached"
    TEST_ONLY = "test_only"
    SYMBOL_NOT_REACHED = "symbol_not_reached"
    TRANSITIVE_NOT_REACHED = "transitive_not_reached"


@dataclass
class PathStep:
    node: str  # node id
    display: str  # "app/auth.py:verify()"
    file: str | None = None
    line: int | None = None  # line of the call site that leads to the *next* step
    def_line: int | None = None
    edge: str | None = None  # kind of edge leaving this step: call / reference / import / dependency / heuristic


@dataclass
class DynamicSite:
    file: str
    line: int
    kind: str  # getattr, import_module, __import__, eval, exec, entry_points, import_string, ...
    snippet: str
    function: str  # node id


@dataclass
class Finding:
    vuln: Vulnerability
    dependency: Dependency
    status: Status
    reason: Reason
    explanation: str
    confidence: str = "high"  # high / medium / low
    path: list[PathStep] = field(default_factory=list)
    entry_point: str | None = None
    usage_sites: list[dict[str, Any]] = field(default_factory=list)  # where the package is referenced at all
    dynamic_sites: list[DynamicSite] = field(default_factory=list)
    via: list[str] = field(default_factory=list)  # dependency chain for transitive findings
    baseline: str | None = None  # "new" | "existing" | None

    @property
    def key(self) -> str:
        return f"{self.dependency.name}::{self.vuln.id}"
