"""Name resolution and the (lazily built) call graph.

Nodes
    "<mod>:<module>"          module body          "<mod>:<main>"   __main__ block
    "<mod>:f" / "<mod>:C.m"   functions/methods    "<mod>:C"        class object
    "<mod>:C.<body>"          class body           "ext:yaml.load"  anything outside the analysed code

Edges carry a *kind* so paths can be explained and graded:
    strong: call, ref, import, def, dunder, dynamic_import
    weak:   heuristic (unknown receiver, name-based), framework (method overriding an external base
            class, may be invoked by the framework), decorator (custom decorator may register the
            function), string (dotted path in a string literal, e.g. Django settings)

Resolution is flow-insensitive with light type inference:
    x = Foo(); x.bar()           -> Foo.bar (+ overrides in subclasses)
    def f(c: Client): c.get()    -> Client.get
    self.s = requests.Session()  -> self.s.get() is ext:requests.Session.get
    from .utils import parse     -> follows re-export chains across __init__.py files
"""

from __future__ import annotations

import builtins
from dataclasses import dataclass

from .modules import STDLIB, ModuleIndex, ModuleInfo
from .scopes import CALL, EXPR_HEAD, SUB, ClassInfo, ModuleAnalyzer, ModuleResult, Scope

BUILTINS = set(dir(builtins))
STRONG_EDGES = {"call", "ref", "import", "def", "dunder", "dynamic_import", "entry"}
WEAK_EDGES = {"heuristic", "framework", "decorator", "string"}
USE_EDGES = {"call", "ref", "dynamic_import", "heuristic", "framework", "decorator", "string"}

TRANSPARENT_DECORATORS = {
    "staticmethod", "classmethod", "property", "cached_property", "abstractmethod", "abstractproperty",
    "abstractclassmethod", "abstractstaticmethod", "wraps", "lru_cache", "cache", "total_ordering",
    "dataclass", "overload", "override", "final", "contextmanager", "asynccontextmanager", "setter", "getter",
    "deleter", "unique", "runtime_checkable", "no_type_check", "deprecated", "singledispatch",
    "singledispatchmethod", "login_required", "csrf_exempt", "csrf_protect", "require_http_methods",
    "require_GET", "require_POST", "require_safe", "permission_required", "user_passes_test", "never_cache",
    "cache_page", "vary_on_headers", "atomic", "method_decorator", "sensitive_variables",
    "sensitive_post_parameters", "xframe_options_exempt", "gzip_page", "cached", "memoize", "dataclass_transform",
    "validate_call", "validate_arguments", "typechecked", "jit", "njit", "timeit", "profile", "traced",
}
DATA_EXTENSIONS = {"py", "txt", "html", "htm", "json", "yaml", "yml", "cfg", "ini", "toml", "md", "rst", "csv",
                   "xml", "js", "css", "png", "jpg", "jpeg", "gif", "svg", "log", "db", "sqlite", "sqlite3", "pem",
                   "key", "crt", "env", "sh", "j2", "jinja", "jinja2", "conf", "lock", "pdf", "zip", "gz", "tar",
                   "pkl", "pickle", "parquet", "com", "org", "net", "io", "dev", "ai", "local", "example", "jsx",
                   "ts", "tsx", "mo", "po", "pot", "wav", "mp3", "mp4", "ico", "woff", "ttf", "bin", "so", "whl"}
_MAX_TARGETS = 48

Target = tuple[str, str]  # (kind, value)


@dataclass(frozen=True)
class Edge:
    target: str
    kind: str
    line: int


def _dedup(ts: list[Target]) -> list[Target]:
    seen: set[Target] = set()
    out = []
    for t in ts:
        if t not in seen:
            seen.add(t)
            out.append(t)
    return out[:_MAX_TARGETS]


class Program:
    """Analysed modules + resolver + lazy edge computation."""

    def __init__(self, index: ModuleIndex, *, watch_names: set[str] | None = None, cha: bool = True):
        self.index = index
        self.watch_names = set(watch_names or ())
        self.cha = cha
        self.results: dict[str, ModuleResult] = {}
        self.infos: dict[str, ModuleInfo] = {}
        self.scopes: dict[str, Scope] = {}
        self.classes: dict[str, ClassInfo] = {}
        self.parse_errors: dict[str, str] = {}
        self.methods_by_name: dict[str, set[str]] = {}
        self._subclasses: dict[str, set[str]] = {}
        self._memo_name: dict[tuple[str, str], list[Target]] = {}
        self._active: set[tuple[str, str]] = set()
        self._mro_memo: dict[str, list[str]] = {}
        self._attr_memo: dict[tuple, list[Target]] = {}
        self._attr_active: set[tuple] = set()
        self._edges_memo: dict[str, list[Edge]] = {}
        self._failed_modules: set[str] = set()

    # ------------------------------------------------------------------ loading
    def load_repo(self) -> None:
        for info in self.index.repo_modules():
            self._analyze(info)
        # class hierarchy + method name index for the CHA fallback (repo classes only)
        for cid, info in list(self.classes.items()):
            if self.infos[info.module].library:
                continue
            for mname, mid in info.methods.items():
                self.methods_by_name.setdefault(mname, set()).add(mid)
            for base in self.mro(cid)[1:]:
                if base in self.classes:
                    self._subclasses.setdefault(base, set()).add(cid)

    def _analyze(self, info: ModuleInfo) -> ModuleResult | None:
        if info.name in self.results:
            return self.results[info.name]
        if info.name in self._failed_modules:
            return None
        try:
            src = info.path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            self._failed_modules.add(info.name)
            self.parse_errors[info.rel_path] = str(exc)
            return None
        try:
            res = ModuleAnalyzer(info.name, info.is_package, src, str(info.path), self.watch_names).analyze()
        except (RecursionError, MemoryError, UnicodeError, ValueError) as exc:  # pathological / generated files
            self._failed_modules.add(info.name)
            self.parse_errors[info.rel_path] = f"{type(exc).__name__}: {exc}"[:200]
            return None
        if res.error:
            self.parse_errors[info.rel_path] = res.error
        self.results[info.name] = res
        self.infos[info.name] = info
        self.scopes.update(res.scopes)
        self.classes.update(res.classes)
        return res

    def module(self, name: str, near: str | None = None) -> ModuleResult | None:
        if name in self.results:
            return self.results[name]
        info = self.index.get(name, self.infos.get(near) if near else None)
        if info is None:
            return None
        if info.name in self.results:
            return self.results[info.name]
        return self._analyze(info)

    def module_info(self, name: str, near: str | None = None) -> ModuleInfo | None:
        if name in self.infos:
            return self.infos[name]
        return self.index.get(name, self.infos.get(near) if near else None)

    def is_library_node(self, node: str) -> bool:
        mod = node.split(":", 1)[0]
        info = self.infos.get(mod)
        return bool(info and info.library)

    # ------------------------------------------------------------------ name resolution
    def resolve_name(self, scope: Scope, name: str) -> list[Target]:
        key = (scope.id, name)
        if key in self._memo_name:
            return self._memo_name[key]
        if key in self._active:
            return []
        self._active.add(key)
        try:
            res = self._resolve_name(scope, name)
        finally:
            self._active.discard(key)
        self._memo_name[key] = res
        return res

    def _resolve_name(self, scope: Scope, name: str) -> list[Target]:
        s: Scope | None = scope
        first = True
        while s is not None:
            if s.kind == "class" and not first:
                s = s.parent
                continue
            if s.self_name == name and s.class_id:
                return [("inst", s.class_id)]
            if s.cls_name == name and s.class_id:
                return [("class", s.class_id)]
            bs = s.bindings.get(name)
            if bs:
                out: list[Target] = []
                for b in bs:
                    out.extend(self._resolve_binding(s, b))
                return _dedup(out)
            if s.kind in ("module", "main"):
                for star in s.star_imports:
                    r = self.module_attr(star, name, s.module, from_star=True)
                    if r:
                        return r
                break
            first = False
            s = s.parent
        if name in BUILTINS:
            return [("builtin", name)]
        return []

    def _resolve_binding(self, scope: Scope, b) -> list[Target]:
        k = b.kind
        if k == "module":
            return self.module_target(b.data, scope.module)
        if k == "from":
            mod, attr = b.data
            return self.module_attr(mod, attr, scope.module)
        if k == "node":
            return [("node", b.data)]
        if k == "class":
            return [("class", b.data)]
        if k == "expr" and b.data:
            return self.walk(scope, b.data, 0, None)
        if k == "instance" and b.data:
            out = []
            for t in self.walk(scope, b.data, 0, None):
                if t[0] == "class":
                    out.append(("inst", t[1]))
                elif t[0] == "ext":
                    out.append(t)
            return out
        return []

    def module_target(self, mod: str, near: str | None = None) -> list[Target]:
        res = self.module(mod, near)
        if res is not None:
            return [("module", res.name)]
        return [("ext", mod)]

    def module_attr(self, mod: str, attr: str, near: str | None = None, from_star: bool = False) -> list[Target]:
        res = self.module(mod, near)
        if res is not None:
            ms = res.module_scope
            if from_star and attr.startswith("_"):
                return []
            if from_star and res.all_names is not None and attr not in res.all_names:
                return []
            if attr in ms.bindings:
                return self.resolve_name(ms, attr)
            sub = self.module(f"{res.name}.{attr}", near)
            if sub is not None:
                return [("module", sub.name)]
            for star in ms.star_imports:
                r = self.module_attr(star, attr, res.name, from_star=True)
                if r:
                    return r
            return []
        sub = self.module(f"{mod}.{attr}", near)
        if sub is not None:
            return [("module", sub.name)]
        if from_star:
            # `from external import *`: we cannot know the names; only claim it for non-builtins
            return [] if attr in BUILTINS else [("ext", f"{mod}.{attr}")]
        return [("ext", f"{mod}.{attr}")]

    # ------------------------------------------------------------------ classes
    def mro(self, cid: str) -> list[str]:
        """Approximate MRO: repo class ids and 'ext:<dotted>' entries for external bases."""
        if cid in self._mro_memo:
            return self._mro_memo[cid]
        self._mro_memo[cid] = [cid]  # cycle guard
        out = [cid]
        info = self.classes.get(cid)
        if info:
            scope = self.scopes.get(info.base_scope)
            for chain in info.bases:
                if scope is None:
                    break
                for t in self.walk(scope, chain, 0, None):
                    if t[0] == "class":
                        for c in self.mro(t[1]):
                            if c not in out:
                                out.append(c)
                    elif t[0] == "ext":
                        e = f"ext:{t[1]}"
                        if e not in out:
                            out.append(e)
        self._mro_memo[cid] = out
        return out

    def subclasses(self, cid: str) -> set[str]:
        out: set[str] = set()
        stack = [cid]
        while stack:
            c = stack.pop()
            for s in self._subclasses.get(c, ()):
                if s not in out:
                    out.add(s)
                    stack.append(s)
        return out

    def has_external_base(self, cid: str) -> bool:
        return any(c.startswith("ext:") and c not in ("ext:object",) for c in self.mro(cid)[1:])

    def class_attr(self, cid: str, name: str, instance: bool, skip_self: bool = False) -> list[Target]:
        key = (cid, name, instance, skip_self)
        if key in self._attr_memo:
            return self._attr_memo[key]
        if key in self._attr_active:  # self.x = self.x.y style cycles
            return []
        self._attr_active.add(key)
        try:
            res = self._class_attr(cid, name, instance, skip_self)
        finally:
            self._attr_active.discard(key)
        self._attr_memo[key] = res
        return res

    def _class_attr(self, cid: str, name: str, instance: bool, skip_self: bool) -> list[Target]:
        out: list[Target] = []
        found = False
        for c in self.mro(cid)[1 if skip_self else 0:]:
            if c.startswith("ext:"):
                if not found:
                    out.append(("ext", f"{c[4:]}.{name}"))
                continue
            info = self.classes.get(c)
            if info is None:
                continue
            if name in info.methods:
                out.append(("node", info.methods[name]))
                found = True
                break
            if instance and name in info.attr_types:
                for chain, sid in info.attr_types[name]:
                    sc = self.scopes.get(sid)
                    if sc is not None:
                        out.extend(self._instance_of(self.walk(sc, chain, 0, None)))
                found = True
                break
            body = self.scopes.get(info.body_id)
            if body is not None and name in body.bindings:
                out.extend(self.resolve_name(body, name))
                found = True
                break
        if instance and not skip_self:  # virtual dispatch: overrides in repo subclasses
            for sub in self.subclasses(cid):
                m = self.classes[sub].methods.get(name)
                if m:
                    out.append(("node", m))
        return _dedup(out)

    @staticmethod
    def _instance_of(ts: list[Target]) -> list[Target]:
        return [("inst", t[1]) if t[0] == "class" else t for t in ts]

    def _class_of_scope(self, scope: Scope) -> str | None:
        s: Scope | None = scope
        while s is not None:
            if s.class_id:
                return s.class_id
            s = s.parent
        return None

    # ------------------------------------------------------------------ chain walking
    def walk(self, scope: Scope, chain: tuple[str, ...], line: int, emit: list[Edge] | None,
             in_repo: bool = True) -> list[Target]:
        head, rest = chain[0], chain[1:]
        if head == EXPR_HEAD:
            cur: list[Target] = []
        elif head == "super" and rest and rest[0] == CALL:
            cid = self._class_of_scope(scope)
            cur = [("super", cid)] if cid else []
            rest = rest[1:]
        else:
            cur = self.resolve_name(scope, head)
        prev_attr: str | None = None
        for p in rest:
            if p == CALL:
                if not cur and prev_attr and emit is not None and in_repo and self.cha:
                    for m in sorted(self.methods_by_name.get(prev_attr, ())):
                        emit.append(Edge(m, "heuristic", line))
                new: list[Target] = []
                for t in cur:
                    if emit is not None:
                        self._call_edges(t, line, emit)
                    new.extend(self._call_result(t))
                cur = _dedup(new)
                prev_attr = None
            elif p == SUB:
                if emit is not None:
                    for t in cur:
                        self._ref_edges(t, line, emit)
                cur = []
                prev_attr = None
            else:
                new = []
                for t in cur:
                    if emit is not None and t[0] == "class":
                        # Model.objects / View.as_view(): touching the class object uses the class
                        emit.append(Edge(t[1], "ref", line))
                    new.extend(self._attr(t, p))
                cur = _dedup(new)
                prev_attr = p
        if emit is not None and chain[-1] != CALL:
            for t in cur:
                self._ref_edges(t, line, emit)
        return cur

    def _attr(self, t: Target, name: str) -> list[Target]:
        kind, val = t
        if kind == "module":
            return self.module_attr(val, name)
        if kind == "ext":
            return [("ext", f"{val}.{name}")]
        if kind == "class":
            return self.class_attr(val, name, instance=False)
        if kind == "inst":
            return self.class_attr(val, name, instance=True)
        if kind == "super":
            return self.class_attr(val, name, instance=False, skip_self=True)
        return []

    def _call_result(self, t: Target) -> list[Target]:
        kind, val = t
        if kind == "class":
            return [("inst", val)]
        if kind == "ext":
            return [t]
        if kind == "node":
            sc = self.scopes.get(val)
            if sc is not None and sc.returns:
                return self._instance_of(self.walk(sc, sc.returns, 0, None))
            return []
        if kind == "inst":
            return []
        return []

    def _ext_edge(self, dotted: str, kind: str, line: int, emit: list[Edge]) -> None:
        if dotted.split(".")[0] in STDLIB:
            return
        emit.append(Edge(f"ext:{dotted}", kind, line))

    def _call_edges(self, t: Target, line: int, emit: list[Edge]) -> None:
        kind, val = t
        if kind == "node":
            emit.append(Edge(val, "call", line))
        elif kind == "class":
            emit.append(Edge(val, "call", line))
        elif kind == "inst":
            for m in self.class_attr(val, "__call__", instance=True):
                if m[0] == "node":
                    emit.append(Edge(m[1], "call", line))
        elif kind == "ext":
            self._ext_edge(val, "call", line, emit)

    def _ref_edges(self, t: Target, line: int, emit: list[Edge]) -> None:
        kind, val = t
        if kind in ("node", "class"):
            emit.append(Edge(val, "ref", line))
        elif kind == "ext":
            self._ext_edge(val, "ref", line, emit)

    # ------------------------------------------------------------------ edges
    def edges(self, node: str) -> list[Edge]:
        if node in self._edges_memo:
            return self._edges_memo[node]
        out: list[Edge] = []
        if node.startswith("ext:"):
            pass
        else:
            if node not in self.scopes and node not in self.classes:
                self.module(node.split(":", 1)[0])
            if node in self.classes:
                out = self._class_edges(node)
            elif node in self.scopes:
                out = self._scope_edges(self.scopes[node])
        # stable de-dup (keep first occurrence = earliest line)
        seen: set[tuple[str, str]] = set()
        uniq = []
        for e in out:
            k = (e.target, e.kind)
            if k not in seen and e.target != node:
                seen.add(k)
                uniq.append(e)
        self._edges_memo[node] = uniq
        return uniq

    def _class_edges(self, cid: str) -> list[Edge]:
        info = self.classes[cid]
        out = [Edge(info.body_id, "def", info.line)]
        framework = self.has_external_base(cid)
        for c in self.mro(cid):
            ci = self.classes.get(c)
            if ci is None:
                continue
            for mname, mid in ci.methods.items():
                if mname.startswith("__") and mname.endswith("__"):
                    out.append(Edge(mid, "dunder", ci.line))
                elif framework:
                    out.append(Edge(mid, "framework", ci.line))
        return out

    def _import_edges(self, mod: str, names: tuple[str, ...] | None, line: int, near: str, emit: list[Edge]) -> None:
        if not mod:
            return
        parts = mod.split(".")
        hit = False
        for i in range(1, len(parts) + 1):
            prefix = ".".join(parts[:i])
            res = self.module(prefix, near)
            if res is not None:
                emit.append(Edge(f"{res.name}:<module>", "import", line))
                hit = True
        if not hit:
            self._ext_edge(mod, "import", line, emit)
        if names:
            for n in names:
                sub = self.module(f"{mod}.{n}", near)
                if sub is not None:
                    emit.append(Edge(f"{sub.name}:<module>", "import", line))

    def _scope_edges(self, s: Scope) -> list[Edge]:
        emit: list[Edge] = []
        info = self.infos.get(s.module)
        in_repo = not (info and info.library)
        for imp in s.imports:
            if not imp.type_checking:
                self._import_edges(imp.module, imp.names, imp.line, s.module, emit)
        for r in s.refs:
            self.walk(s, r.chain, r.line, emit, in_repo)
        for body_id, line in s.defines:
            emit.append(Edge(body_id, "def", line))
        for target, decos, line in s.decorated:
            if not all(_deco_name(d) in TRANSPARENT_DECORATORS for d in decos):
                emit.append(Edge(target, "decorator", line))
        for text, line in s.strings:
            self._string_edges(s, text, line, emit)
        for d in s.dynamic:
            if d.chain[-1] in ("import_module", "__import__", "import_string", "locate") and d.const_arg:
                mod = d.const_arg.split(":")[0]
                if mod.startswith("."):
                    continue
                before = len(emit)
                self._import_edges(mod, None, d.line, s.module, emit)
                for e in emit[before:]:
                    emit.append(Edge(e.target, "dynamic_import", e.line))
        return emit

    def _string_edges(self, s: Scope, text: str, line: int, emit: list[Edge]) -> None:
        mod_part, _, attr_part = text.partition(":")
        parts = mod_part.split(".")
        if parts[-1].lower() in DATA_EXTENSIONS or parts[0] in STDLIB:
            return
        attrs = attr_part.split(".") if attr_part else []
        for k in range(len(parts), 0, -1):
            prefix = ".".join(parts[:k])
            res = self.module(prefix, s.module)
            if res is None:
                continue
            if self.infos[res.name].library:
                # strings naming third-party modules are often logger names or config keys
                # ("snowflake.connector"): never traverse into library code through them
                break
            emit.append(Edge(f"{res.name}:<module>", "string", line))
            cur: list[Target] = [("module", res.name)]
            for a in [*parts[k:], *attrs]:
                cur = _dedup([x for t in cur for x in self._attr(t, a)])
            for t in cur:
                if t[0] in ("node", "class"):
                    emit.append(Edge(t[1], "string", line))
                elif t[0] == "module":
                    emit.append(Edge(f"{t[1]}:<module>", "string", line))
            return
        info = self.infos.get(s.module)
        if parts[0] in self.watch_names and not (info and info.library):
            # only the project's own strings count; libraries mention their optional deps in messages
            emit.append(Edge(f"ext:{'.'.join([*parts, *attrs])}", "string", line))

    # ------------------------------------------------------------------ presentation
    def location(self, node: str) -> tuple[str | None, int | None]:
        if node.startswith("ext:"):
            return None, None
        mod = node.split(":", 1)[0]
        info = self.infos.get(mod)
        rel = info.rel_path if info else None
        if node in self.classes:
            return rel, self.classes[node].line
        sc = self.scopes.get(node)
        return rel, (sc.line if sc else None)

    def display(self, node: str) -> str:
        if node.startswith("ext:"):
            return f"{node[4:]}()"
        mod, _, qual = node.partition(":")
        info = self.infos.get(mod)
        rel = info.rel_path if info else mod
        if qual == "<module>":
            return f"{rel} (module)"
        if qual == "<main>":
            return f"{rel}:__main__"
        if qual.endswith(".<body>"):
            return f"{rel}:class {qual[:-7]}"
        if node in self.classes:
            return f"{rel}:{qual}"
        return f"{rel}:{qual.replace('.<locals>', '')}()"


def _deco_name(chain: tuple[str, ...]) -> str:
    for p in reversed(chain):
        if p not in (CALL, SUB):
            return p
    return ""
