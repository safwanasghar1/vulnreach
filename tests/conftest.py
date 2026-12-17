from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from vulnreach.analysis.callgraph import Program
from vulnreach.analysis.deploy import scan_deployment
from vulnreach.analysis.entrypoints import detect_entry_points
from vulnreach.analysis.modules import ModuleIndex
from vulnreach.config import Options
from vulnreach.models import Dependency, DependencySet, Vulnerability
from vulnreach.reachability import bfs
from vulnreach.scan import run_scan

FIXTURES = Path(__file__).parent / "fixtures"


def write_tree(root: Path, files: dict[str, str]) -> Path:
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(content).lstrip("\n"))
    return root


@pytest.fixture
def make_repo(tmp_path):
    def _make(files: dict[str, str]) -> Path:
        return write_tree(tmp_path / "repo", files)
    return _make


class Analysis:
    """Convenience wrapper: program + entry points + BFS from them."""

    def __init__(self, root: Path, mode: str = "auto", **kw):
        self.index = ModuleIndex(root)
        self.program = Program(self.index, watch_names=kw.get("watch", set()))
        self.program.load_repo()
        self.entries, self.tests, self.mode = detect_entry_points(
            self.program, console_scripts=kw.get("console_scripts"), deploy=scan_deployment(root), mode=mode)
        self.bfs = bfs(self.program, [e.node for e in self.entries])

    def reached(self, node: str) -> bool:
        return node in self.bfs.parent

    def ext_used(self, dotted: str) -> bool:
        return f"ext:{dotted}" in self.bfs.ext_use

    def edges(self, node: str) -> set[tuple[str, str]]:
        return {(e.target, e.kind) for e in self.program.edges(node)}

    def entry_nodes(self) -> set[str]:
        return {e.node for e in self.entries}

    def path_to_ext(self, dotted: str) -> list[str]:
        src, _ = self.bfs.ext_use[f"ext:{dotted}"]
        out = []
        cur = src
        while cur is not None:
            out.append(cur)
            p = self.bfs.parent.get(cur)
            cur = p[0] if p else None
        return list(reversed(out))


@pytest.fixture
def analyze():
    return Analysis


def vuln(pkg: str, vid: str, symbols: list[str] | None = None, version: str = "1.0", **kw) -> Vulnerability:
    return Vulnerability(id=vid, package=pkg, version=version, symbols=symbols or [],
                         symbols_source="config" if symbols else None, severity=kw.pop("severity", "HIGH"), **kw)


def deps(*specs: str, graph: dict[str, set[str]] | None = None, transitive: set[str] = frozenset(),
         dev: set[str] = frozenset()) -> DependencySet:
    ds = DependencySet(has_graph=graph is not None)
    for s in specs:
        name, _, ver = s.partition("==")
        ds.add(Dependency(name=name, version=ver or "1.0", direct=name not in transitive, dev=name in dev,
                          requires=set((graph or {}).get(name, set()))))
    return ds


@pytest.fixture
def scan():
    """Run the full pipeline with in-memory deps/vulns (no network)."""
    def _scan(root: Path, ds: DependencySet, vulns: dict[str, list[Vulnerability]], **opts):
        o = Options(resolve="never", cache=False, **opts)
        res = run_scan(root, o, vulns_override=vulns, deps_override=ds)
        return res, {(f.dependency.name, f.vuln.id): f for f in res.findings}
    return _scan
