"""Single-pass AST analysis of one module into *scopes*.

A scope is anything that executes code and becomes a call-graph node:
    <module>        top-level statements (run on import)
    <main>          the `if __name__ == "__main__":` block
    f / C.m / f.<locals>.g   functions and methods
    C.<body>        class bodies (run when the class statement executes)

For each scope we record, without resolving anything yet:
    bindings   local name -> how it was bound (import, def, assignment, annotation, parameter)
    refs       dotted "chains" that are called or referenced, e.g. ('yaml', 'load', '()')
    imports    modules imported by statements in this scope
    dynamic    getattr / importlib / eval style sites that defeat static resolution
    strings    string literals that look like module paths ('myapp.middleware.Auth')
Resolution happens later (resolver.py), lazily, so cross-module aliases and re-exports work.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field

Chain = tuple[str, ...]

CALL = "()"
SUB = "[]"
EXPR_HEAD = "<expr>"

_DOTTED_RE = re.compile(r"^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+(?::[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)?$")
_EXCEPT_NO_PARENS = re.compile(r"^([ \t]*)except[ \t]+([^\s():#][^():#\n]*,[^():#\n]*?)([ \t]+as[ \t]+\w+)?[ \t]*:",
                               re.M)
_MODATTR_RE = re.compile(r"^[A-Za-z_]\w*:[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*$")

# calls that defeat static analysis (checked against the *resolved* callee later)
DYNAMIC_CANDIDATES = {
    "getattr", "__import__", "eval", "exec", "import_module", "import_string", "locate", "entry_points",
    "iter_entry_points", "load_entry_point", "spec_from_file_location", "iter_modules", "walk_packages",
    "globals", "locals", "vars", "run_path", "run_module",
}


@dataclass
class Binding:
    kind: str  # module | from | node | class | expr | instance | param | unknown
    data: object = None
    line: int = 0


@dataclass
class Ref:
    chain: Chain
    line: int
    col: int = 0


@dataclass
class ImportStmt:
    module: str  # absolute dotted module
    names: tuple[str, ...] | None  # for `from m import a, b`
    line: int
    type_checking: bool = False


@dataclass
class DynCandidate:
    chain: Chain
    line: int
    const_arg: str | None  # first string argument if constant (module name / attribute name)
    nonconst: bool  # True if the interesting argument is not a constant
    snippet: str
    first_arg_chain: Chain | None = None  # getattr(<obj>, ...) receiver
    kw_package: str | None = None  # importlib.import_module(name, package=...)


@dataclass
class Scope:
    id: str
    module: str
    qualname: str
    kind: str  # module | main | function | class
    line: int
    end_line: int = 0
    parent: Scope | None = None  # lexical parent used for name lookup (class scopes are skipped)
    class_id: str | None = None  # for methods: the class object node id
    self_name: str | None = None  # first parameter of a method ("self")
    cls_name: str | None = None  # first parameter of a classmethod ("cls")
    is_static: bool = False
    bindings: dict[str, list[Binding]] = field(default_factory=dict)
    refs: list[Ref] = field(default_factory=list)
    imports: list[ImportStmt] = field(default_factory=list)
    star_imports: list[str] = field(default_factory=list)
    dynamic: list[DynCandidate] = field(default_factory=list)
    strings: list[tuple[str, int]] = field(default_factory=list)
    defines: list[tuple[str, int]] = field(default_factory=list)  # class bodies executed here
    decorated: list[tuple[str, list[Chain], int]] = field(default_factory=list)  # (node, decorators, line)
    returns: Chain | None = None
    decorators: list[Chain] = field(default_factory=list)  # decorators applied to *this* def
    params: list[str] = field(default_factory=list)
    is_async: bool = False

    def bind(self, name: str, b: Binding) -> None:
        self.bindings.setdefault(name, []).append(b)


@dataclass
class ClassInfo:
    id: str  # class object node id  "mod:Outer.Inner"
    body_id: str  # "mod:Outer.Inner.<body>"
    module: str
    qualname: str
    line: int
    bases: list[Chain] = field(default_factory=list)
    base_scope: str = ""  # scope id in which bases are resolved
    methods: dict[str, str] = field(default_factory=dict)  # name -> node id
    attr_types: dict[str, list[tuple[Chain, str]]] = field(default_factory=dict)  # self.x -> [(chain, scope id)]
    decorators: list[Chain] = field(default_factory=list)
    keywords: dict[str, Chain] = field(default_factory=dict)  # metaclass=...


@dataclass
class ModuleResult:
    name: str
    scopes: dict[str, Scope]
    classes: dict[str, ClassInfo]
    module_scope: Scope
    main_scope: Scope | None
    all_names: list[str] | None
    error: str | None = None


def chain_of(e: ast.AST, annotation: bool = False) -> Chain | None:
    """Static chain for a simple expression, or None. With annotation=True, string annotations
    ("pkg.Foo") and typing wrappers (Optional[Foo], Foo | None) are unwrapped."""
    parts: list[str] = []
    cur = e
    while True:
        if isinstance(cur, ast.Call):
            parts.append(CALL)
            cur = cur.func
        elif isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        elif isinstance(cur, ast.Subscript):
            # typing generics: Optional[Foo] / list[Foo] -> keep the inner type for annotations
            sl = cur.slice
            base = chain_of(cur.value)
            if annotation and base and base[-1] in ("Optional", "Annotated", "Type", "type", "Final",
                                                    "ClassVar") and not parts:
                inner = sl.elts[0] if isinstance(sl, ast.Tuple) and sl.elts else sl
                return chain_of(inner, annotation=True)
            parts.append(SUB)
            cur = cur.value
        elif isinstance(cur, ast.Name):
            parts.append(cur.id)
            break
        elif annotation and isinstance(cur, ast.Constant) and isinstance(cur.value, str) and not parts:
            # string annotation "Foo" / "pkg.Foo"
            try:
                return chain_of(ast.parse(cur.value.strip(), mode="eval").body, annotation=True)
            except Exception:  # noqa: BLE001 - SyntaxError, surrogate/encoding errors, ...
                return None
        elif annotation and isinstance(cur, ast.BinOp) and isinstance(cur.op, ast.BitOr) and not parts:
            return chain_of(cur.left, True) if not _is_none(cur.left) else chain_of(cur.right, True)
        else:
            return None
    return tuple(reversed(parts))


def _is_none(e: ast.AST) -> bool:
    return isinstance(e, ast.Constant) and e.value is None


def _is_type_checking(test: ast.AST) -> bool:
    c = chain_of(test)
    return bool(c) and c[-1] == "TYPE_CHECKING"


def _is_main_guard(test: ast.AST) -> bool:
    if not isinstance(test, ast.Compare) or len(test.ops) != 1 or not isinstance(test.ops[0], ast.Eq):
        return False
    sides = [test.left, test.comparators[0]]
    has_name = any(isinstance(s, ast.Name) and s.id == "__name__" for s in sides)
    has_main = any(isinstance(s, ast.Constant) and s.value == "__main__" for s in sides)
    return has_name and has_main


def resolve_relative(module: str, is_package: bool, level: int, target: str | None) -> str:
    if level == 0:
        return target or ""
    pkg_parts = module.split(".") if is_package else module.split(".")[:-1]
    if level > 1:
        pkg_parts = pkg_parts[: len(pkg_parts) - (level - 1)] if level - 1 <= len(pkg_parts) else []
    base = ".".join(pkg_parts)
    if target:
        return f"{base}.{target}" if base else target
    return base


class ModuleAnalyzer:
    def __init__(self, module: str, is_package: bool, source: str, filename: str = "<unknown>",
                 watch_names: set[str] | None = None):
        self.module = module
        self.is_package = is_package
        self.source = source
        self.filename = filename
        self.watch_names = watch_names or set()
        self.scopes: dict[str, Scope] = {}
        self.classes: dict[str, ClassInfo] = {}
        self._lines = source.splitlines()
        self._type_checking = 0

    # ------------------------------------------------------------------ public
    def analyze(self) -> ModuleResult:
        mscope = self._new_scope("<module>", "module", 1, None)
        try:
            tree = ast.parse(self.source, filename=self.filename, type_comments=False)
        except (SyntaxError, ValueError) as exc:
            # Newer syntax than the running interpreter: PEP 758 `except A, B:` (Python 3.14) is the
            # common case; parenthesise it and retry so the analysis does not depend on our Python.
            fixed = _EXCEPT_NO_PARENS.sub(r"\1except (\2)\3:", self.source)
            try:
                tree = ast.parse(fixed, filename=self.filename) if fixed != self.source else None
            except (SyntaxError, ValueError):
                tree = None
            if tree is None:
                return ModuleResult(self.module, self.scopes, self.classes, mscope, None, None, error=str(exc))
        mscope.end_line = len(self._lines)
        self._main: Scope | None = None
        self._stmts(tree.body, mscope, docstring_ok=True)
        all_names = None
        for b in mscope.bindings.get("__all__", []):
            if isinstance(b.data, list):
                all_names = b.data
        return ModuleResult(self.module, self.scopes, self.classes, mscope, self._main, all_names)

    # ------------------------------------------------------------------ helpers
    def _new_scope(self, qualname: str, kind: str, line: int, parent: Scope | None, **kw) -> Scope:
        sid = f"{self.module}:{qualname}"
        s = Scope(id=sid, module=self.module, qualname=qualname, kind=kind, line=line, parent=parent, **kw)
        self.scopes[sid] = s
        return s

    def _snippet(self, node: ast.AST) -> str:
        try:
            seg = ast.get_source_segment(self.source, node) or ""
        except Exception:  # noqa: BLE001
            seg = ""
        if not seg:
            ln = getattr(node, "lineno", 0)
            seg = self._lines[ln - 1].strip() if 0 < ln <= len(self._lines) else ""
        seg = " ".join(seg.split())
        return seg[:120]

    @staticmethod
    def _child_qual(scope: Scope, name: str) -> str:
        if scope.kind in ("module", "main"):
            return name
        if scope.kind == "class":
            return f"{scope.qualname[: -len('.<body>')]}.{name}"
        return f"{scope.qualname}.<locals>.{name}"

    @staticmethod
    def _lexical(scope: Scope) -> Scope:
        """Scope used as the lexical parent of a def nested in *scope* (class bodies are skipped)."""
        while scope.kind == "class" and scope.parent is not None:
            scope = scope.parent
        return scope

    # ------------------------------------------------------------------ statements
    def _stmts(self, body: list[ast.stmt], scope: Scope, docstring_ok: bool = False) -> None:
        for i, st in enumerate(body):
            if docstring_ok and i == 0 and isinstance(st, ast.Expr) and isinstance(st.value, ast.Constant) \
                    and isinstance(st.value.value, str):
                continue
            self._stmt(st, scope)

    def _stmt(self, st: ast.stmt, scope: Scope) -> None:
        if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
            self._funcdef(st, scope)
        elif isinstance(st, ast.ClassDef):
            self._classdef(st, scope)
        elif isinstance(st, ast.Import):
            for alias in st.names:
                if alias.asname:
                    scope.bind(alias.asname, Binding("module", alias.name, st.lineno))
                else:
                    top = alias.name.split(".")[0]
                    scope.bind(top, Binding("module", top, st.lineno))
                scope.imports.append(ImportStmt(alias.name, None, st.lineno, self._type_checking > 0))
        elif isinstance(st, ast.ImportFrom):
            mod = resolve_relative(self.module, self.is_package, st.level, st.module)
            names = []
            for alias in st.names:
                if alias.name == "*":
                    scope.star_imports.append(mod)
                    continue
                scope.bind(alias.asname or alias.name, Binding("from", (mod, alias.name), st.lineno))
                names.append(alias.name)
            scope.imports.append(ImportStmt(mod, tuple(names), st.lineno, self._type_checking > 0))
        elif isinstance(st, ast.If):
            if scope.kind == "module" and _is_main_guard(st.test):
                main = self._main or self._new_scope("<main>", "main", st.lineno, scope)
                main.bindings = scope.bindings  # the main block assigns module globals
                main.star_imports = scope.star_imports
                main.end_line = getattr(st, "end_lineno", st.lineno)
                self._main = main
                self._stmts(st.body, main)
                self._stmts(st.orelse, scope)
            elif _is_type_checking(st.test):
                self._type_checking += 1
                self._stmts(st.body, scope)
                self._type_checking -= 1
                self._stmts(st.orelse, scope)
            else:
                self._expr(st.test, scope)
                self._stmts(st.body, scope)
                self._stmts(st.orelse, scope)
        elif isinstance(st, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            self._assign(st, scope)
        elif isinstance(st, (ast.For, ast.AsyncFor)):
            self._expr(st.iter, scope)
            self._bind_target(st.target, scope, None, st.lineno)
            self._stmts(st.body, scope)
            self._stmts(st.orelse, scope)
        elif isinstance(st, (ast.With, ast.AsyncWith)):
            for item in st.items:
                self._expr(item.context_expr, scope)
                if item.optional_vars is not None:
                    self._bind_target(item.optional_vars, scope, chain_of(item.context_expr), st.lineno)
            self._stmts(st.body, scope)
        elif isinstance(st, ast.While):
            self._expr(st.test, scope)
            self._stmts(st.body, scope)
            self._stmts(st.orelse, scope)
        elif isinstance(st, (ast.Try, getattr(ast, "TryStar", ast.Try))):
            self._stmts(st.body, scope)
            for h in st.handlers:
                if h.type is not None:
                    self._expr(h.type, scope)
                if h.name:
                    scope.bind(h.name, Binding("unknown", None, h.lineno))
                self._stmts(h.body, scope)
            self._stmts(st.orelse, scope)
            self._stmts(st.finalbody, scope)
        elif isinstance(st, ast.Match):
            self._expr(st.subject, scope)
            for case in st.cases:
                if case.guard is not None:
                    self._expr(case.guard, scope)
                self._stmts(case.body, scope)
        elif isinstance(st, (ast.Global, ast.Nonlocal, ast.Pass, ast.Break, ast.Continue)):
            return
        else:
            for child in ast.iter_child_nodes(st):
                if isinstance(child, ast.expr):
                    self._expr(child, scope)
                elif isinstance(child, ast.stmt):
                    self._stmt(child, scope)

    def _funcdef(self, st: ast.FunctionDef | ast.AsyncFunctionDef, scope: Scope) -> None:
        qual = self._child_qual(scope, st.name)
        lexical = self._lexical(scope)
        in_class = scope.kind == "class"
        decos = [c for c in (chain_of(d) for d in st.decorator_list) if c]
        is_static = any(c[-1] == "staticmethod" for c in decos)
        is_classmethod = any(c[-1] == "classmethod" for c in decos)
        fs = self._new_scope(qual, "function", st.lineno, lexical,
                             class_id=f"{self.module}:{scope.qualname[: -len('.<body>')]}" if in_class else None,
                             is_static=is_static, is_async=isinstance(st, ast.AsyncFunctionDef))
        fs.end_line = getattr(st, "end_lineno", st.lineno)
        fs.decorators = decos
        # decorators, defaults and annotations are evaluated in the *enclosing* scope at def time
        for d in st.decorator_list:
            self._expr(d, scope)
        args = st.args
        for d in [*args.defaults, *[d for d in args.kw_defaults if d is not None]]:
            self._expr(d, scope)
        all_args = [*args.posonlyargs, *args.args, *args.kwonlyargs]
        if args.vararg:
            all_args.append(args.vararg)
        if args.kwarg:
            all_args.append(args.kwarg)
        for a in all_args:
            if a.annotation is not None:
                self._expr(a.annotation, scope)
        if st.returns is not None:
            self._expr(st.returns, scope)
            fs.returns = chain_of(st.returns, annotation=True)
        for i, a in enumerate(all_args):
            fs.params.append(a.arg)
            ann = chain_of(a.annotation, annotation=True) if a.annotation is not None else None
            if in_class and i == 0 and not is_static and a in [*args.posonlyargs, *args.args]:
                if is_classmethod:
                    fs.cls_name = a.arg
                else:
                    fs.self_name = a.arg
                fs.bind(a.arg, Binding("param", None, st.lineno))
            elif ann:
                fs.bind(a.arg, Binding("instance", ann, st.lineno))
            else:
                fs.bind(a.arg, Binding("param", None, st.lineno))
        scope.bind(st.name, Binding("node", fs.id, st.lineno))
        if decos:
            scope.decorated.append((fs.id, decos, st.lineno))
        if in_class:
            cls = self.classes[fs.class_id]
            cls.methods.setdefault(st.name, fs.id)
        self._stmts(st.body, fs, docstring_ok=True)

    def _classdef(self, st: ast.ClassDef, scope: Scope) -> None:
        qual = self._child_qual(scope, st.name)
        lexical = self._lexical(scope)
        cid = f"{self.module}:{qual}"
        body = self._new_scope(f"{qual}.<body>", "class", st.lineno, scope)
        body.end_line = getattr(st, "end_lineno", st.lineno)
        info = ClassInfo(id=cid, body_id=body.id, module=self.module, qualname=qual, line=st.lineno,
                         bases=[c for c in (chain_of(b) for b in st.bases) if c], base_scope=lexical.id,
                         decorators=[c for c in (chain_of(d) for d in st.decorator_list) if c])
        for kw in st.keywords:
            c = chain_of(kw.value)
            if c and kw.arg:
                info.keywords[kw.arg] = c
        self.classes[cid] = info
        for d in st.decorator_list:
            self._expr(d, scope)
        for b in st.bases:
            self._expr(b, scope)
        for kw in st.keywords:
            self._expr(kw.value, scope)
        scope.bind(st.name, Binding("class", cid, st.lineno))
        scope.defines.append((body.id, st.lineno))
        if info.decorators:
            scope.decorated.append((cid, info.decorators, st.lineno))
        self._stmts(st.body, body, docstring_ok=True)

    def _assign(self, st: ast.Assign | ast.AnnAssign | ast.AugAssign, scope: Scope) -> None:
        value = st.value
        if value is not None:
            self._expr(value, scope)
        vchain = chain_of(value) if value is not None else None
        if isinstance(st, ast.AnnAssign):
            self._expr(st.annotation, scope)
            ann = chain_of(st.annotation, annotation=True)
            if isinstance(st.target, ast.Name):
                if ann:
                    scope.bind(st.target.id, Binding("instance", ann, st.lineno))
                if vchain:
                    scope.bind(st.target.id, Binding("expr", vchain, st.lineno))
            else:
                self._bind_target(st.target, scope, vchain, st.lineno, ann=ann)
            return
        targets = st.targets if isinstance(st, ast.Assign) else [st.target]
        # m = importlib.import_module("pkg.mod") / __import__("pkg") with a constant: a real module binding
        if isinstance(value, ast.Call) and value.args and isinstance(value.args[0], ast.Constant) \
                and isinstance(value.args[0].value, str):
            fc = chain_of(value.func)
            if fc and fc[-1] in ("import_module", "__import__") and len(targets) == 1 \
                    and isinstance(targets[0], ast.Name):
                mod = value.args[0].value
                if mod.startswith("."):
                    pkg = next((kw.value.value for kw in value.keywords if kw.arg == "package"
                                and isinstance(kw.value, ast.Constant)), None)
                    level = len(mod) - len(mod.lstrip("."))
                    mod = resolve_relative(pkg or self.module, True if pkg else self.is_package, level,
                                           mod.lstrip(".") or None)
                elif fc[-1] == "__import__":
                    mod = mod.split(".")[0]  # __import__("a.b") returns the top-level package
                scope.bind(targets[0].id, Binding("module", mod, st.lineno))
                return
        for t in targets:
            if isinstance(st, ast.AugAssign):
                if not isinstance(t, ast.Name):
                    self._expr(t, scope)
                continue
            if isinstance(t, ast.Name) and t.id == "__all__" and isinstance(value, (ast.List, ast.Tuple)):
                names = [e.value for e in value.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
                scope.bind("__all__", Binding("unknown", names, st.lineno))
                continue
            self._bind_target(t, scope, vchain, st.lineno)

    def _bind_target(self, t: ast.AST, scope: Scope, vchain: Chain | None, line: int, ann: Chain | None = None) -> None:
        if isinstance(t, ast.Name):
            scope.bind(t.id, Binding("expr", vchain, line) if vchain else Binding("unknown", None, line))
        elif isinstance(t, (ast.Tuple, ast.List)):
            for e in t.elts:
                self._bind_target(e.value if isinstance(e, ast.Starred) else e, scope, None, line)
        elif isinstance(t, ast.Attribute):
            # self.x = Foo()  -> instance attribute type for the enclosing class
            if isinstance(t.value, ast.Name) and scope.self_name and t.value.id == scope.self_name \
                    and scope.class_id in self.classes:
                typ = (*ann, CALL) if ann else vchain  # an annotation names a class: model it as an instance
                if typ:
                    self.classes[scope.class_id].attr_types.setdefault(t.attr, []).append((typ, scope.id))
            else:
                self._expr(t.value, scope)
        elif isinstance(t, ast.Subscript):
            self._expr(t.value, scope)
            self._expr(t.slice, scope)
        elif isinstance(t, ast.Starred):
            self._bind_target(t.value, scope, None, line)

    # ------------------------------------------------------------------ expressions
    def _expr(self, e: ast.AST | None, scope: Scope) -> None:
        if e is None:
            return
        if self._type_checking:
            return
        if isinstance(e, (ast.Name, ast.Attribute, ast.Call, ast.Subscript)) and isinstance(getattr(e, "ctx", ast.Load()), ast.Load):
            self._chain_expr(e, scope)
            return
        if isinstance(e, ast.Constant):
            if isinstance(e.value, str) and len(e.value) < 200:
                s = e.value.strip()
                if _DOTTED_RE.match(s) or _MODATTR_RE.match(s) or s in self.watch_names:
                    scope.strings.append((s, e.lineno))
            return
        if isinstance(e, ast.NamedExpr):
            self._expr(e.value, scope)
            scope.bind(e.target.id, Binding("expr", chain_of(e.value), e.lineno) if chain_of(e.value)
                       else Binding("unknown", None, e.lineno))
            return
        if isinstance(e, ast.Lambda):
            for d in [*e.args.defaults, *[d for d in e.args.kw_defaults if d is not None]]:
                self._expr(d, scope)
            self._expr(e.body, scope)
            return
        for child in ast.iter_child_nodes(e):
            if isinstance(child, ast.expr):
                self._expr(child, scope)
            elif isinstance(child, ast.comprehension):
                self._expr(child.iter, scope)
                for cond in child.ifs:
                    self._expr(cond, scope)
            elif isinstance(child, ast.keyword):
                self._expr(child.value, scope)

    def _chain_expr(self, e: ast.AST, scope: Scope) -> None:
        parts: list[str] = []
        extra: list[ast.AST] = []
        calls: list[ast.Call] = []
        cur = e
        while True:
            if isinstance(cur, ast.Call):
                parts.append(CALL)
                calls.append(cur)
                extra.extend(cur.args)
                extra.extend(kw.value for kw in cur.keywords)
                cur = cur.func
            elif isinstance(cur, ast.Attribute):
                parts.append(cur.attr)
                cur = cur.value
            elif isinstance(cur, ast.Subscript):
                parts.append(SUB)
                extra.append(cur.slice)
                cur = cur.value
            elif isinstance(cur, ast.Name):
                parts.append(cur.id)
                break
            else:
                parts.append(EXPR_HEAD)
                extra.append(cur)
                break
        chain = tuple(reversed(parts))
        line = getattr(e, "lineno", 0)
        scope.refs.append(Ref(chain, line, getattr(e, "col_offset", 0)))
        # dynamic-feature candidates: getattr(x, name), importlib.import_module(name), eval(...), ...
        for call in calls:
            fc = chain_of(call.func)
            if not fc or fc[-1] not in DYNAMIC_CANDIDATES:
                continue
            args = call.args
            const = None
            nonconst = False
            first_chain = None
            if fc[-1] == "getattr" and len(args) >= 2:
                first_chain = chain_of(args[0])
                if isinstance(args[1], ast.Constant) and isinstance(args[1].value, str):
                    const = args[1].value
                    if first_chain:  # getattr(obj, "name") is just obj.name
                        scope.refs.append(Ref((*first_chain, const), call.lineno))
                else:
                    nonconst = True
            elif args:
                if isinstance(args[0], ast.Constant) and isinstance(args[0].value, str):
                    const = args[0].value
                else:
                    nonconst = True
            elif fc[-1] in ("globals", "locals", "vars", "entry_points", "iter_entry_points", "iter_modules",
                            "walk_packages"):
                nonconst = True
            pkg_kw = None
            for kw in call.keywords:
                if kw.arg == "package" and isinstance(kw.value, ast.Constant):
                    pkg_kw = kw.value.value
                if kw.arg in ("name", "group") and not args:
                    if isinstance(kw.value, ast.Constant):
                        const = kw.value.value
                    else:
                        nonconst = True
            scope.dynamic.append(DynCandidate(fc, call.lineno, const, nonconst, self._snippet(call), first_chain,
                                              pkg_kw))
        for x in extra:
            self._expr(x, scope)
