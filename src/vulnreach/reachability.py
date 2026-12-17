"""Reachability engine: BFS from entry points over the call graph, then classify every
(dependency, vulnerability) pair as reachable / uncertain / unreachable with an explanation."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field

from .analysis.callgraph import STRONG_EDGES, Edge, Program
from .analysis.deploy import DEV_LAUNCHERS, LAUNCHERS, DeployHints
from .analysis.entrypoints import EntryPoint
from .analysis.modules import STDLIB
from .models import (
    Dependency,
    DependencySet,
    DynamicSite,
    Finding,
    PathStep,
    Reason,
    Status,
    Vulnerability,
)

# Packages that load other (optional) packages at runtime without a static import in *your* code.
IMPLICIT_LOADS: dict[str, set[str]] = {
    "django": {"psycopg2", "psycopg2-binary", "psycopg", "psycopg-binary", "mysqlclient", "pymysql", "oracledb",
               "cx-oracle", "mssql-django", "pillow", "argon2-cffi", "bcrypt", "pylibmc", "pymemcache", "redis",
               "jinja2", "pyyaml", "sqlparse", "asgiref", "tzdata", "whitenoise"},
    "sqlalchemy": {"psycopg2", "psycopg2-binary", "psycopg", "psycopg-binary", "pymysql", "mysqlclient", "asyncpg",
                   "aiosqlite", "aiomysql", "pyodbc", "oracledb", "cx-oracle", "pg8000", "greenlet"},
    "starlette": {"python-multipart", "itsdangerous", "jinja2", "httpx", "pyyaml"},
    "fastapi": {"python-multipart", "itsdangerous", "jinja2", "email-validator", "orjson", "ujson", "httpx"},
    "flask": {"python-dotenv", "watchdog", "asgiref", "cryptography"},
    "werkzeug": {"watchdog", "cryptography"},
    "uvicorn": {"uvloop", "httptools", "websockets", "wsproto", "watchfiles", "python-dotenv", "pyyaml"},
    "gunicorn": {"gevent", "eventlet", "tornado", "setproctitle", "uvicorn-worker"},
    "pydantic": {"email-validator", "python-dotenv"},
    "pydantic-settings": {"python-dotenv", "pyyaml", "toml"},
    "requests": {"pysocks", "chardet", "cryptography", "pyopenssl", "brotli", "brotlicffi"},
    "urllib3": {"pysocks", "brotli", "brotlicffi", "zstandard", "pyopenssl", "h2"},
    "httpx": {"h2", "brotli", "brotlicffi", "socksio", "zstandard"},
    "aiohttp": {"aiodns", "brotli", "brotlicffi", "cchardet"},
    "celery": {"redis", "librabbitmq", "pyyaml", "msgpack", "sqlalchemy", "boto3", "pycurl", "eventlet", "gevent"},
    "kombu": {"redis", "librabbitmq", "pyyaml", "msgpack", "boto3", "pycurl"},
    "jinja2": {"markupsafe"},
    "wtforms": {"email-validator"},
    "flask-wtf": {"email-validator"},
    "mako": {"pygments", "babel"},
    "markdown": {"pygments"},
    "docutils": {"pygments"},
    "paramiko": {"cryptography", "bcrypt", "pynacl", "gssapi", "pywin32"},
    "boto3": {"awscrt"},
    "pandas": {"openpyxl", "xlrd", "xlsxwriter", "pyarrow", "lxml", "html5lib", "beautifulsoup4", "sqlalchemy",
               "tables", "fsspec", "s3fs", "gcsfs", "odfpy", "pyxlsb", "tabulate", "jinja2"},
    "jwt": set(), "pyjwt": {"cryptography"}, "python-jose": {"cryptography", "pycryptodome", "rsa", "ecdsa"},
    "channels": {"daphne", "channels-redis", "redis"},
    "alembic": {"mako"},
    "sphinx": {"jinja2", "pygments", "docutils"},
}
LAUNCHER_DISTS = {d for w, d in LAUNCHERS.items() if w not in DEV_LAUNCHERS}

IMPORT_CAPABLE = {"import", "eval", "exec", "plugins"}
_DYN_EXT_SUFFIXES = {
    "importlib.import_module": "import", "importlib.__import__": "import", "import_string": "import",
    "pydoc.locate": "import", "spec_from_file_location": "import", "runpy.run_path": "import",
    "runpy.run_module": "import", "entry_points": "plugins", "iter_entry_points": "plugins",
    "load_entry_point": "plugins", "pkgutil.iter_modules": "plugins", "pkgutil.walk_packages": "plugins",
}
_DYN_BUILTINS = {"getattr": "getattr", "__import__": "import", "eval": "eval", "exec": "exec",
                 "globals": "globals", "locals": "globals", "vars": "globals"}


@dataclass
class BfsResult:
    parent: dict[str, tuple[str, Edge] | None] = field(default_factory=dict)  # node -> (prev node, edge)
    origin: dict[str, str] = field(default_factory=dict)  # node -> entry node
    ext_use: dict[str, tuple[str, Edge]] = field(default_factory=dict)  # ext node -> (from node, edge)
    ext_import: dict[str, tuple[str, Edge]] = field(default_factory=dict)
    ext_string: dict[str, tuple[str, Edge]] = field(default_factory=dict)
    depth: dict[str, int] = field(default_factory=dict)


def bfs(program: Program, entries: list[str], *, kinds: set[str] | None = None, max_nodes: int = 2_000_000) -> BfsResult:
    r = BfsResult()
    q: deque[str] = deque()
    for e in entries:
        if e not in r.parent:
            r.parent[e] = None
            r.origin[e] = e
            r.depth[e] = 0
            q.append(e)
    while q and len(r.parent) < max_nodes:
        u = q.popleft()
        for edge in program.edges(u):
            if kinds is not None and edge.kind not in kinds:
                continue
            v = edge.target
            if v.startswith("ext:"):
                if edge.kind == "import":
                    r.ext_import.setdefault(v, (u, edge))
                elif edge.kind == "string":
                    r.ext_string.setdefault(v, (u, edge))
                else:
                    r.ext_use.setdefault(v, (u, edge))
                continue
            if v not in r.parent:
                r.parent[v] = (u, edge)
                r.origin[v] = r.origin[u]
                r.depth[v] = r.depth[u] + 1
                q.append(v)
    return r


def _path_nodes(res: BfsResult, node: str) -> list[tuple[str, Edge | None]]:
    """[(node, edge that leads *into* it)] from entry to node."""
    out: list[tuple[str, Edge | None]] = []
    cur: str | None = node
    guard = 0
    while cur is not None and guard < 10_000:
        p = res.parent.get(cur)
        out.append((cur, p[1] if p else None))
        cur = p[0] if p else None
        guard += 1
    out.reverse()
    return out


@dataclass
class AnalysisResult:
    findings: list[Finding]
    entry_points: list[EntryPoint]
    test_entry_points: list[EntryPoint]
    mode: str
    stats: dict
    warnings: list[str]
    dependencies: DependencySet
    deploy: DeployHints | None = None


class ReachabilityEngine:
    def __init__(self, program: Program, entries: list[EntryPoint], tests: list[EntryPoint],
                 deps: DependencySet, import_map: dict[str, str], *, deploy: DeployHints | None = None,
                 strict_dynamic: bool = False, deep: bool = False):
        self.p = program
        self.entries = entries
        self.tests = tests
        self.deps = deps
        self.import_map = import_map  # import name (maybe dotted) -> dist
        self.deploy = deploy or DeployHints()
        self.strict_dynamic = strict_dynamic
        self.deep = deep
        self._hit_index: dict[int, dict[str, list[tuple[str, Edge | None, str]]]] = {}
        entry_nodes = [e.node for e in entries]
        self.strong = bfs(program, entry_nodes, kinds=STRONG_EDGES)
        self.full = bfs(program, entry_nodes)
        self.test = bfs(program, [e.node for e in tests])
        self.entry_label = {e.node: e for e in entries}
        self._usage: dict[str, list[dict]] | None = None
        self._dyn: list[tuple[DynamicSite, str, str | None]] | None = None

    # ------------------------------------------------------------------ helpers
    def dist_of(self, dotted: str) -> str | None:
        parts = dotted.split(".")
        for i in range(len(parts), 0, -1):
            d = self.import_map.get(".".join(parts[:i]))
            if d:
                return d
        return None

    def dist_of_node(self, node: str) -> str | None:
        if node.startswith("ext:"):
            return self.dist_of(node[4:])
        if self.p.is_library_node(node):
            return self.dist_of(node.split(":", 1)[0])
        return None

    @staticmethod
    def node_dotted(node: str) -> str:
        if node.startswith("ext:"):
            return node[4:]
        mod, _, qual = node.partition(":")
        qual = qual.replace(".<locals>", "").replace(".<body>", "")
        if qual in ("<module>", "<main>"):
            return mod
        return f"{mod}.{qual}"

    @staticmethod
    def symbol_match(dotted: str, symbols: list[str]) -> bool:
        """Does a reached name correspond to a vulnerable symbol?

        Exact / prefix matches always count (`jinja2.sandbox.SandboxedEnvironment` matches the symbol
        `jinja2.sandbox`). Re-export spellings are tolerated: a *class* symbol (`yaml.FullLoader`) matches
        `yaml.loader.FullLoader` and its attributes; a *function* symbol (`yaml.full_load`) matches
        `yaml.main.full_load`, but not a same-named method on some class (`yaml.YAML.load`)."""
        parts = dotted.split(".")
        for s in symbols:
            if dotted == s or dotted.startswith(s + "."):
                return True
            sp = s.split(".")
            if parts[0] != sp[0] or len(parts) < 2:
                continue
            last = sp[-1]
            if last[:1].isupper():
                if last in parts[1:]:
                    return True
            elif parts[-1] == last and all(not p[:1].isupper() for p in parts[1:-1]):
                return True
        return False

    def usage_sites(self, dist: str) -> list[dict]:
        """Every place in *repo* code that statically references the dist (reachable or not)."""
        if self._usage is None:
            self._usage = {}
            for sid, sc in list(self.p.scopes.items()):
                info = self.p.infos.get(sc.module)
                if info is None or info.library:
                    continue
                for e in self.p.edges(sid):
                    d = self.dist_of_node(e.target)
                    if d:
                        self._usage.setdefault(d, []).append({
                            "file": info.rel_path, "line": e.line, "kind": e.kind,
                            "symbol": self.node_dotted(e.target), "scope": self.p.display(sid),
                            "test": info.is_test,
                        })
        return self._usage.get(dist, [])

    def reached_dynamic_sites(self) -> list[tuple[DynamicSite, str, str | None]]:
        """(site, kind, dist-of-receiver) for dynamic features inside reachable repo code."""
        if self._dyn is not None:
            return self._dyn
        out = []
        for node in self.full.parent:
            sc = self.p.scopes.get(node)
            if sc is None or not sc.dynamic:
                continue
            info = self.p.infos.get(sc.module)
            if info is None or info.library:
                continue
            for d in sc.dynamic:
                try:
                    targets = self.p.walk(sc, d.chain, 0, None)
                except RecursionError:
                    targets = []
                kind = None
                for tk, tv in targets:
                    if tk == "builtin" and tv in _DYN_BUILTINS:
                        kind = _DYN_BUILTINS[tv]
                    elif tk == "ext":
                        kind = next((k for suf, k in _DYN_EXT_SUFFIXES.items() if tv.endswith(suf)), kind)
                if kind is None:
                    continue
                if kind == "getattr" and not d.nonconst:
                    continue
                if kind in ("import", "eval", "exec") and not d.nonconst and d.const_arg is not None:
                    continue  # constant import: already resolved statically
                recv = None
                if kind == "getattr" and d.first_arg_chain:
                    for tk, tv in self.p.walk(sc, d.first_arg_chain, 0, None):
                        if tk == "ext":
                            recv = self.dist_of(tv)
                site = DynamicSite(file=info.rel_path, line=d.line, kind=kind, snippet=d.snippet,
                                   function=self.p.display(node))
                out.append((site, kind, recv))
        self._dyn = out
        return out

    def _build_path(self, res: BfsResult, last_node: str, final_edge: Edge | None, final_target: str | None) -> list[PathStep]:
        steps: list[PathStep] = []
        nodes = _path_nodes(res, last_node)
        for i, (node, _in_edge) in enumerate(nodes):
            out_edge = nodes[i + 1][1] if i + 1 < len(nodes) else final_edge
            f, ln = self.p.location(node)
            steps.append(PathStep(node=node, display=self.p.display(node), file=f, def_line=ln,
                                  line=out_edge.line if out_edge else None, edge=out_edge.kind if out_edge else None))
        if final_target:
            steps.append(PathStep(node=final_target, display=self.p.display(final_target)))
        return steps

    @staticmethod
    def _confidence(path: list[PathStep]) -> str:
        return "high" if all(s.edge in (None, *STRONG_EDGES) for s in path) else "medium"

    def _index(self, res: BfsResult) -> dict[str, list[tuple[str, Edge | None, str]]]:
        """dist -> [(source node, edge, target)] for every reachable *use* of that dist."""
        key = id(res)
        if key in self._hit_index:
            return self._hit_index[key]
        idx: dict[str, list[tuple[str, Edge | None, str]]] = {}
        for ext, (src, edge) in res.ext_use.items():
            d = self.dist_of(ext[4:])
            if d:
                idx.setdefault(d, []).append((src, edge, ext))
        if self.deep:
            for node, par in res.parent.items():
                if par is None or par[1].kind == "import" or not self.p.is_library_node(node):
                    continue
                if node.endswith(":<module>") or node.endswith(".<body>"):
                    continue
                d = self.dist_of_node(node)
                if d:
                    idx.setdefault(d, []).append((par[0], par[1], node))
        for hits in idx.values():
            hits.sort(key=lambda h: (res.depth.get(h[0], 1 << 30), h[2]))
        self._hit_index[key] = idx
        return idx

    def _find_hit(self, res: BfsResult, dist: str, symbols: list[str] | None) -> tuple[str, Edge | None, str] | None:
        """Shortest reachable use of the dist (optionally restricted to vulnerable symbols).
        Returns (last analysed node, edge into target, target node)."""
        for src, edge, target in self._index(res).get(dist, ()):
            if not symbols or self.symbol_match(self.node_dotted(target), symbols):
                return src, edge, target
        return None

    def _dist_used(self, res: BfsResult) -> dict[str, tuple[str, Edge | None, str]]:
        return {d: hits[0] for d, hits in self._index(res).items() if hits}

    def _transitive(self, target: str, used: set[str], implicit: bool = False) -> list[str] | None:
        """Shortest dependency chain from a used dist to *target* (inclusive) over `requires` edges,
        optionally also over IMPLICIT_LOADS (optional integrations loaded at runtime)."""
        q: deque[list[str]] = deque([[u] for u in sorted(used) if u != target])
        seen = set(used)
        while q:
            chain = q.popleft()
            nxt_set = set(self.deps.deps.get(chain[-1], Dependency(chain[-1])).requires)
            if implicit:
                nxt_set |= {d for d in IMPLICIT_LOADS.get(chain[-1], ()) if d in self.deps.deps}
            for nxt in sorted(nxt_set):
                if nxt == target:
                    return [*chain, nxt]
                if nxt not in seen:
                    seen.add(nxt)
                    q.append([*chain, nxt])
        return None

    # ------------------------------------------------------------------ classification
    def classify(self, vulns: dict[str, list[Vulnerability]]) -> list[Finding]:
        used_full = self._dist_used(self.full)
        launchers_confirmed = {d for d in self.deploy.launchers if d in self.deps.deps}
        reach_dists = set(used_full) | launchers_confirmed
        dyn = self.reached_dynamic_sites()
        import_capable = [s for s, k, _ in dyn if k in IMPORT_CAPABLE]
        findings: list[Finding] = []
        for dist, vlist in sorted(vulns.items()):
            dep = self.deps.deps.get(dist) or Dependency(dist)
            for v in vlist:
                findings.append(self._classify_one(dep, v, used_full, reach_dists, launchers_confirmed, dyn,
                                                   import_capable))
        return findings

    def _classify_one(self, dep: Dependency, v: Vulnerability, used_full, reach_dists, launchers_confirmed, dyn,
                      import_capable) -> Finding:
        dist = dep.name
        symbols = v.symbols or None
        usage = self.usage_sites(dist)
        prod_usage = [u for u in usage if not u["test"]]

        def finding(status: Status, reason: Reason, text: str, **kw) -> Finding:
            return Finding(vuln=v, dependency=dep, status=status, reason=reason, explanation=text,
                           usage_sites=prod_usage[:8] or usage[:8], **kw)

        # 1. direct static path (strong edges first, then including heuristic edges)
        for res, label in ((self.strong, "high"), (self.full, "medium")):
            hit = self._find_hit(res, dist, symbols)
            if hit:
                src, edge, target = hit
                path = self._build_path(res, src, edge, target)
                entry = self.entry_label.get(res.origin.get(src, ""))
                what = f"vulnerable symbol `{self.node_dotted(target)}`" if symbols else f"`{self.node_dotted(target)}`"
                return finding(Status.REACHABLE, Reason.CALL_PATH,
                               f"Reachable from {entry.kind.replace('_', ' ') if entry else 'an entry point'} "
                               f"`{entry.label if entry else path[0].display}`: {len(path) - 1} hop(s) to {what}.",
                               confidence=self._confidence(path) if label == "high" else "medium",
                               path=path, entry_point=entry.label if entry else None)

        # 2. process launcher referenced by deployment config (gunicorn/uvicorn/celery ...)
        if dist in launchers_confirmed:
            f, ln, text = self.deploy.launchers[dist][0]
            return finding(Status.REACHABLE, Reason.RUNTIME_LAUNCHER,
                           f"`{dep.display_name or dist}` is the process runner: `{text.strip()}` ({f}:{ln}).",
                           path=[PathStep(node=f"deploy:{f}", display=text.strip(), file=f, line=ln)],
                           confidence="high", entry_point=f"{f}:{ln}")

        # 3. symbol-level: package is used on a reachable path but not the vulnerable API
        pkg_hit = self._find_hit(self.full, dist, None) if symbols else None
        if symbols and pkg_hit:
            dyn_on_pkg = [s for s, k, recv in dyn if k == "getattr" and recv == dist]
            if dyn_on_pkg:
                return finding(Status.UNCERTAIN, Reason.DYNAMIC_DISPATCH,
                               f"`{dist}` is used on a reachable path and accessed with a dynamic attribute name, "
                               f"which may resolve to a vulnerable symbol ({', '.join(symbols[:3])}).",
                               dynamic_sites=dyn_on_pkg[:5], confidence="low")
            src, edge, target = pkg_hit
            if not self.deep:
                # your code avoids the vulnerable API, but a reachable dependency also uses this package
                # and its code is not analysed without --deep: the vulnerable API may be called there
                chain = self._transitive(dist, reach_dists - {dist})
                if chain:
                    via = " → ".join(chain)
                    return finding(Status.UNCERTAIN, Reason.TRANSITIVE_PATH,
                                   f"Your code uses `{dist}` without the vulnerable symbols, but reachable "
                                   f"`{chain[0]}` also depends on it ({via}); use --deep to check its code.",
                                   via=chain, confidence="low", path=self._build_path(self.full, src, edge, target))
            return finding(Status.UNREACHABLE, Reason.SYMBOL_NOT_REACHED,
                           f"`{dist}` is used (e.g. `{self.node_dotted(target)}`) but none of the vulnerable symbols "
                           f"({', '.join(sorted(set(symbols))[:4])}) are reachable.", confidence="medium",
                           path=self._build_path(self.full, src, edge, target))

        # 4. transitive dependency of something that is reachable
        if not dep.direct or dist not in used_full:
            chain = self._transitive(dist, reach_dists)
            if chain:
                head = chain[0]
                hit = used_full.get(head)
                path = self._build_path(self.full, hit[0], hit[1], hit[2]) if hit else []
                via = " → ".join(chain)
                path.append(PathStep(node=f"dep:{via}", display=f"{via} (dependency chain)", edge="dependency"))
                if symbols or self.deep:
                    why = ("vulnerable symbols are known but the dependency's own code is not analysed (use --deep)"
                           if symbols and not self.deep else "no static path into its code was found by --deep")
                    return finding(Status.UNCERTAIN, Reason.TRANSITIVE_PATH,
                                   f"Pulled in by reachable `{head}` ({via}); {why}.", via=chain, path=path,
                                   confidence="low")
                return finding(Status.REACHABLE, Reason.TRANSITIVE_PATH,
                               f"Transitively reachable: your code uses `{head}`, which depends on `{dist}` ({via}).",
                               via=chain, path=path, confidence="medium",
                               entry_point=(self.entry_label.get(self.full.origin.get(hit[0], "")).label
                                            if hit and self.entry_label.get(self.full.origin.get(hit[0], "")) else None))

        # 5. optional runtime integrations loaded by a reachable framework (possibly via other deps)
        chain = self._transitive(dist, reach_dists, implicit=True)
        if chain:
            via = " → ".join(chain)
            return finding(Status.UNCERTAIN, Reason.OPTIONAL_INTEGRATION,
                           f"Not imported by your code, but reachable `{chain[0]}` can load it at runtime as an "
                           f"optional integration ({via}); use --deep to check the actual code path.",
                           confidence="low", via=chain)

        # 6. referenced by a string on a reachable path (settings, plugin registries)
        str_hits = [(ext, src) for ext, (src, _e) in self.full.ext_string.items() if self.dist_of(ext[4:]) == dist]
        if str_hits:
            ext, src = str_hits[0]
            return finding(Status.UNCERTAIN, Reason.STRING_REFERENCE,
                           f"`{ext[4:]}` is named in a string in reachable code ({self.p.display(src)}); "
                           f"it is likely loaded dynamically (settings / plugin registry).", confidence="low")

        # 7. dynamic import machinery on a reachable path + the package is named in a string somewhere
        #    (or --strict-dynamic: any reachable dynamic import makes everything below uncertain)
        named_in_string = any(u["kind"] == "string" for u in usage)
        if import_capable and (self.strict_dynamic or named_in_string):
            return finding(Status.UNCERTAIN, Reason.DYNAMIC_DISPATCH,
                           f"No static path, but reachable code loads modules dynamically "
                           f"({import_capable[0].kind} at {import_capable[0].file}:{import_capable[0].line})"
                           + (f" and `{dist}` is named in a string in the repo." if named_in_string else "."),
                           dynamic_sites=import_capable[:5], confidence="low")

        # 8. imported by reachable code but never used there
        imp_hits = [(ext, src) for ext, (src, _e) in self.full.ext_import.items() if self.dist_of(ext[4:]) == dist]
        if imp_hits:
            ext, src = imp_hits[0]
            non_import_usage = [u for u in prod_usage if u["kind"] != "import"]
            if not non_import_usage:
                return finding(Status.UNCERTAIN, Reason.SIDE_EFFECT_IMPORT,
                               f"Imported by reachable `{self.p.display(src)}` but never referenced: a side-effect "
                               f"import runs the package's import-time code.", confidence="low")
            return finding(Status.UNREACHABLE, Reason.IMPORTED_NOT_REACHED,
                           f"Imported by reachable code ({self.p.display(src)}), but every call into `{dist}` is in "
                           f"code that no entry point reaches.", confidence="medium")

        # 9. only tests / dev tooling reach it
        test_hit = self._find_hit(self.test, dist, symbols)
        if test_hit or dep.dev:
            return finding(Status.UNREACHABLE, Reason.TEST_ONLY,
                           f"Only used by tests / development tooling{' (dev dependency)' if dep.dev else ''}; "
                           f"not reachable from production entry points.", confidence="high" if dep.dev else "medium")

        # 10. used only in dead code
        if prod_usage:
            u = prod_usage[0]
            return finding(Status.UNREACHABLE, Reason.IMPORTED_NOT_REACHED,
                           f"Referenced in {len({x['file'] for x in prod_usage})} file(s) (e.g. {u['file']}:{u['line']}) "
                           f"but no entry point reaches that code.", confidence="medium")

        # 11. launcher dependency with no deployment evidence
        if dist in LAUNCHER_DISTS:
            return finding(Status.UNCERTAIN, Reason.LAUNCHER_UNCONFIRMED,
                           f"`{dist}` is usually the process runner (started from the command line, never imported); "
                           f"no Procfile/Dockerfile/compose command was found to confirm.", confidence="low")

        # 12. transitive dependency without a known graph
        if not dep.direct and not self.deps.has_graph:
            return finding(Status.UNCERTAIN, Reason.NO_DEPENDENCY_GRAPH,
                           "Transitive dependency and the dependency graph is unknown (add a lockfile or allow "
                           "--resolve).", confidence="low")
        if not dep.direct:
            parents = self.deps.dependents_of(dist)
            return finding(Status.UNREACHABLE, Reason.TRANSITIVE_NOT_REACHED,
                           f"Transitive dependency (required by {', '.join(parents[:3]) or 'unknown'}) and none of "
                           f"its dependents are used on a reachable path.", confidence="medium",
                           via=[*parents[:1], dist])
        return finding(Status.UNREACHABLE, Reason.NOT_IMPORTED,
                       f"Installed but never imported or referenced by the code (looked for "
                       f"{', '.join(sorted(k for k, d in self.import_map.items() if d == dist)) or dist}).",
                       confidence="high")


def dedupe_stdlib(names: dict[str, str]) -> dict[str, str]:
    return {k: v for k, v in names.items() if k.split(".")[0] not in STDLIB}
