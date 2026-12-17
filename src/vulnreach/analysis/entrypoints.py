"""Entry-point detection: where execution can start in production (and, separately, in tests)."""

from __future__ import annotations

from dataclasses import dataclass

from .callgraph import Program, _deco_name
from .deploy import DeployHints
from .scopes import CALL

WEB_FRAMEWORKS = {"fastapi", "starlette", "flask", "quart", "sanic", "aiohttp", "litestar", "bottle", "falcon",
                  "django", "ninja", "rest_framework", "tornado", "pyramid", "connexion", "flask_restful",
                  "flask_restx", "apiflask", "robyn", "blacksheep", "responder", "masonite", "chalice",
                  "functions_framework", "azure", "strawberry", "graphene", "socketio", "flask_socketio", "emmett"}
TASK_FRAMEWORKS = {"celery", "dramatiq", "rq", "huey", "apscheduler", "arq", "taskiq", "prefect", "airflow", "dagster"}
CLI_FRAMEWORKS = {"click", "typer", "cyclopts", "fire", "cleo", "argh", "plac", "rich_click", "asyncclick"}
BOT_FRAMEWORKS = {"discord", "telegram", "slack_bolt", "aiogram", "telebot", "pyrogram"}

ROUTE_NAMES = {"get", "post", "put", "delete", "patch", "options", "head", "trace", "route", "api_route",
               "websocket", "websocket_route", "view", "endpoint", "api_view", "action", "http", "cloud_event",
               "function_name", "schedule", "timer_trigger", "queue_trigger", "blob_trigger", "query", "mutation",
               "field", "subscription", "message", "sio_on"}
CLI_NAMES = {"command", "group", "callback", "result_callback"}
TASK_NAMES = {"task", "shared_task", "actor", "job", "scheduled_job", "periodic_task", "cron", "flow", "asset",
              "op", "dag"}
HOOK_NAMES = {"on_event", "middleware", "exception_handler", "before_request", "after_request", "teardown_request",
              "teardown_appcontext", "before_app_request", "after_app_request", "errorhandler", "app_errorhandler",
              "context_processor", "app_context_processor", "template_filter", "template_global", "receiver",
              "listener", "on", "event", "lifespan", "before_serving", "after_serving", "url_value_preprocessor",
              "url_defaults", "before_first_request", "command_handler", "message_handler", "callback_query_handler",
              "filter", "simple_tag", "inclusion_tag", "tag", "register", "handle_errors"}
APP_FACTORIES = {"FastAPI", "Flask", "Starlette", "Quart", "Sanic", "Litestar", "Bottle", "Celery",
                 "get_wsgi_application", "get_asgi_application", "Robyn", "Chalice", "FunctionApp", "Dramatiq",
                 "Application", "App", "API", "NinjaAPI", "SocketIO", "Typer", "Huey", "Dash"}
RECEIVER_HINTS = {"app", "application", "router", "api", "bp", "blueprint", "api_router", "server", "cli", "web",
                  "routes", "celery", "celery_app", "worker", "bot", "dp", "sio", "socketio", "ns", "namespace", "v1"}
DJANGO_AUTO = {"urls", "wsgi", "asgi", "manage", "settings", "admin", "apps", "models", "signals", "receivers",
               "tasks", "consumers", "routing", "context_processors", "middleware", "checks", "handlers"}


@dataclass
class EntryPoint:
    node: str
    kind: str  # main | script | http_route | cli | task | hook | app | console_script | deploy | django | lambda | library_api | test
    label: str
    file: str | None
    line: int | None


def _framework_of(program: Program, scope, chain: tuple[str, ...]) -> tuple[str | None, str | None]:
    """(top-level package, dotted) of what a decorator/receiver resolves to."""
    base = chain[:-1] if chain and chain[-1] == CALL else chain
    if not base:
        return None, None
    try:
        targets = program.walk(scope, base, 0, None)
    except RecursionError:
        return None, None
    for kind, val in targets:
        if kind == "ext":
            return val.split(".")[0], val
        # --deep: framework code is analysed, so `Flask` resolves to a library class, not an ext name
        mod = val if kind == "module" else val.split(":", 1)[0] if kind in ("class", "inst", "node") else None
        info = program.infos.get(mod) if mod else None
        if info is not None and info.library:
            qual = val.split(":", 1)[1] if ":" in val else ""
            return mod.split(".")[0], f"{mod}.{qual}".rstrip(".")
    return None, None


def _classify_decorator(program: Program, scope, chain: tuple[str, ...]) -> str | None:
    name = _deco_name(chain)
    top, dotted = _framework_of(program, scope, chain)
    receiver = next((p for p in reversed(chain[:-2] if chain[-1] == CALL else chain[:-1]) if p not in (CALL,)), None)
    receiver_hint = bool(receiver and (receiver.lower() in RECEIVER_HINTS or receiver.lower().endswith(
        ("app", "router", "api", "bp", "blueprint", "cli", "bot"))))
    if top == "pytest" or (dotted and dotted.startswith("pytest")):
        return "test"
    if name in ROUTE_NAMES and (top in WEB_FRAMEWORKS or (top is None and receiver_hint)):
        return "http_route"
    if name in CLI_NAMES and (top in CLI_FRAMEWORKS or top in WEB_FRAMEWORKS or (top is None and receiver_hint)):
        return "cli"
    if name in TASK_NAMES and (top in TASK_FRAMEWORKS or top is None and (receiver_hint or name == "shared_task")):
        return "task"
    if name in HOOK_NAMES and (top in WEB_FRAMEWORKS | TASK_FRAMEWORKS | BOT_FRAMEWORKS or (top is None and receiver_hint)):
        return "hook"
    if top in BOT_FRAMEWORKS and name not in ("staticmethod", "classmethod"):
        return "hook"
    if top in WEB_FRAMEWORKS and name in ("route", "get", "post"):
        return "http_route"
    return None


def detect_entry_points(program: Program, *, console_scripts: dict[str, str] | None = None,
                        deploy: DeployHints | None = None, mode: str = "auto") -> tuple[list[EntryPoint], list[EntryPoint], str]:
    """Returns (production entry points, test entry points, effective mode)."""
    prod: list[EntryPoint] = []
    tests: list[EntryPoint] = []
    seen: set[str] = set()

    def add(node: str, kind: str, label: str, bucket: list[EntryPoint] | None = None) -> None:
        if node in seen and bucket is not tests:
            return
        if bucket is not tests:
            seen.add(node)
        f, ln = program.location(node)
        (bucket if bucket is not None else prod).append(EntryPoint(node, kind, label, f, ln))

    uses_django = False
    for name, res in program.results.items():
        info = program.infos[name]
        if info.library:
            continue
        for imp in res.module_scope.imports:
            if imp.module.split(".")[0] == "django":
                uses_django = True
                break

    for name, res in sorted(program.results.items()):
        info = program.infos[name]
        if info.library:
            continue
        mod_node = f"{name}:<module>"
        if info.is_test:
            add(mod_node, "test", info.rel_path, tests)
            for sid, sc in res.scopes.items():
                short = sc.qualname.split(".")[-1]
                if sc.kind == "function" and (short.startswith("test") or any(
                        _deco_name(d) == "fixture" for d in sc.decorators)):
                    add(sid, "test", sc.qualname, tests)
            continue

        # decorated handlers (routes, CLI commands, tasks, hooks)
        for sc in res.scopes.values():
            for target, decos, _line in sc.decorated:
                for d in decos:
                    kind = _classify_decorator(program, sc, d)
                    if kind == "test":
                        add(target, "test", target.split(":")[1], tests)
                        break
                    if kind:
                        add(mod_node, "app", f"{info.rel_path} (registers {kind.replace('_', ' ')}s)")
                        add(target, kind, f"@{'.'.join(p for p in d if p != CALL)}")
                        break

        # app objects: app = FastAPI() / Flask(__name__) / get_wsgi_application() / Celery()
        for bname, bindings in res.module_scope.bindings.items():
            for b in bindings:
                if b.kind != "expr" or not b.data or b.data[-1] != CALL:
                    continue
                factory = b.data[-2] if len(b.data) >= 2 else ""
                if factory not in APP_FACTORIES:
                    continue
                top, dotted = _framework_of(program, res.module_scope, b.data)
                if top in WEB_FRAMEWORKS | TASK_FRAMEWORKS | CLI_FRAMEWORKS | {"dash", "huey"} or (
                        top is None and factory in ("FastAPI", "Flask", "Starlette", "Celery")):
                    add(mod_node, "app", f"{info.rel_path}: {bname} = {dotted or factory}()")

        # script entry points (added after app detection so app modules keep the more specific label)
        if res.main_scope is not None:
            add(mod_node, "script", f"{info.rel_path} (run as script)")
            add(res.main_scope.id, "main", f"{info.rel_path}: if __name__ == '__main__'")
        if info.path.name == "__main__.py":
            add(mod_node, "main", f"python -m {name.removesuffix('.__main__')}")

        # AWS Lambda style handlers
        for sc in res.scopes.values():
            if sc.kind == "function" and sc.parent is not None and sc.parent.kind == "module" \
                    and sc.qualname in ("lambda_handler", "handler", "main_handler") and len(sc.params) == 2 \
                    and sc.params[0] in ("event", "evt", "e", "_event") :
                add(mod_node, "lambda", info.rel_path)
                add(sc.id, "lambda", f"{sc.qualname}(event, context)")

        if uses_django:
            last = name.split(".")[-1]
            if last in DJANGO_AUTO or ".management.commands." in f".{name}." or ".templatetags." in f".{name}." \
                    or ".migrations." in f".{name}.":
                add(mod_node, "django", f"{info.rel_path} (loaded by Django)")

    # console_scripts / [project.scripts]
    for script, target in (console_scripts or {}).items():
        mod, _, attr = target.partition(":")
        attr = attr.split("[")[0].strip()
        res = program.module(mod.strip())
        if res is None:
            continue
        add(f"{res.name}:<module>", "console_script", f"{script} = {target}")
        if attr:
            for kind, val in program.module_attr(res.name, attr.split(".")[0]):
                if kind in ("node", "class"):
                    add(val, "console_script", f"{script} = {target}")

    # deployment files: gunicorn app.main:app, celery -A proj, python -m pkg, python script.py
    if deploy is not None:
        for mod, attr, f, ln in deploy.targets:
            res = program.module(mod) or program.module(f"{mod}.__main__")
            if res is None:
                continue
            add(f"{res.name}:<module>", "deploy", f"{f}:{ln}")
            if res.main_scope is not None and attr is None:
                add(res.main_scope.id, "deploy", f"{f}:{ln}")
            if attr:
                for kind, val in program.module_attr(res.name, attr):
                    if kind in ("node", "class"):
                        add(val, "deploy", f"{f}:{ln}")
        for script, f, ln in deploy.scripts:
            info = next((i for i in program.infos.values() if i.rel_path == script or i.rel_path.endswith("/" + script)), None)
            if info is not None:
                add(f"{info.name}:<module>", "deploy", f"{f}:{ln}")
                res = program.results.get(info.name)
                if res is not None and res.main_scope is not None:
                    add(res.main_scope.id, "deploy", f"{f}:{ln}")

    effective = mode
    if mode == "library" or (mode == "auto" and not prod):
        effective = "library"
        for name, res in sorted(program.results.items()):
            info = program.infos[name]
            if info.library or info.is_test or any(p.startswith("_") and p != "__init__" for p in name.split(".")):
                continue
            if any(seg in ("scripts", "examples", "example", "docs", "benchmarks", "tools", "bin") for seg in
                   info.rel_path.split("/")[:-1]):
                continue
            add(f"{name}:<module>", "library_api", f"import {name}")
            ms = res.module_scope
            for bname, bindings in ms.bindings.items():
                if bname.startswith("_") or (res.all_names is not None and bname not in res.all_names):
                    continue
                for b in bindings:
                    if b.kind in ("node", "class") and str(b.data).startswith(f"{name}:"):
                        add(str(b.data), "library_api", f"{name}.{bname}")
                        if b.kind == "class":  # public methods of public classes
                            ci = program.classes.get(str(b.data))
                            for mname, mid in (ci.methods.items() if ci else []):
                                if not mname.startswith("_") or mname == "__init__":
                                    add(mid, "library_api", f"{name}.{bname}.{mname}")
    elif mode == "auto":
        effective = "app"
    return prod, tests, effective
