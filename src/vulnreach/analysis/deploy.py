"""Read deployment/config files (Procfile, Dockerfile, compose, shell scripts, serverless configs) to
find (a) process launchers such as gunicorn/uvicorn that are never imported but always run, and
(b) the application modules they load (`gunicorn app.main:app` -> app.main is an entry point)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

DEPLOY_GLOBS = [
    "Procfile", "Procfile.*", "Dockerfile", "Dockerfile.*", "*.Dockerfile", "*.dockerfile", "docker/**/Dockerfile*",
    "docker-compose*.yml", "docker-compose*.yaml", "compose*.yml", "compose*.yaml", "Makefile", "*.sh",
    "scripts/*.sh", "bin/*", "fly.toml", "app.yaml", "app.json", "render.yaml", "railway.toml", "railway.json",
    "supervisord.conf", "*.service", "serverless.yml", "serverless.yaml", "template.yaml", "template.yml",
    "zappa_settings.json", "zappa_settings.yml", ".platform/**/*", "deploy/**/*", "k8s/**/*.yaml", "helm/**/*.yaml",
    "entrypoint*", "start*.sh", "run*.sh", "tox.ini", ".env.example", "Taskfile.yml", "justfile",
]

# command word -> distribution that provides it
LAUNCHERS = {
    "gunicorn": "gunicorn", "uvicorn": "uvicorn", "hypercorn": "hypercorn", "daphne": "daphne",
    "waitress-serve": "waitress", "granian": "granian", "celery": "celery", "uwsgi": "uwsgi",
    "dramatiq": "dramatiq", "rq": "rq", "huey_consumer": "huey", "streamlit": "streamlit", "gradio": "gradio",
    "flask": "flask", "fastapi": "fastapi-cli", "alembic": "alembic", "scrapy": "scrapy", "locust": "locust",
    "panel": "panel", "bokeh": "bokeh", "chalice": "chalice", "zappa": "zappa", "mkdocs": "mkdocs",
    "sphinx-build": "sphinx", "jupyter": "jupyter", "supervisord": "supervisor", "honcho": "honcho",
}
# launchers that are only development tooling (never production-reachable)
DEV_LAUNCHERS = {"mkdocs", "sphinx-build", "jupyter", "locust"}

_LAUNCHER_RE = re.compile(r"(?<![\w.\-/])(" + "|".join(re.escape(k) for k in sorted(LAUNCHERS, key=len, reverse=True))
                          + r")(?![\w\-])")
_TARGET_RE = re.compile(r"(?<![\w./\-])([A-Za-z_][\w]*(?:\.[A-Za-z_]\w*)*):([A-Za-z_]\w*)(?:\(\))?(?![\w:/])")
_PY_SCRIPT_RE = re.compile(r"\bpython[\d.]*\s+(?:-\w+\s+)*(?!-m\b)([\w./\-]+\.py)\b")
_PY_MODULE_RE = re.compile(r"\bpython[\d.]*\s+(?:-\w+\s+)*-m\s+([A-Za-z_][\w.]*)")
_CELERY_A_RE = re.compile(r"\bcelery\b.*?(?:-A|--app)[\s=]+([A-Za-z_][\w.]*)")
_FLASK_APP_RE = re.compile(r"FLASK_APP\s*[=:]\s*[\"']?([\w./]+?)(?:\.py)?[\"']?(?:\s|$)|--app[\s=]+([\w.:/]+)")
_HANDLER_RE = re.compile(r"(?:handler|Handler|app_function)\s*[:=]\s*[\"']?([A-Za-z_][\w/]*(?:\.[A-Za-z_]\w*)+)[\"']?")
_RUN_FILE_RE = re.compile(r"\b(?:streamlit|panel|gradio)\s+(?:run|serve)\s+([\w./\-]+\.py)")


@dataclass
class DeployHints:
    launchers: dict[str, list[tuple[str, int, str]]] = field(default_factory=dict)  # dist -> [(file, line, text)]
    targets: list[tuple[str, str | None, str, int]] = field(default_factory=list)  # (module, attr, file, line)
    scripts: list[tuple[str, str, int]] = field(default_factory=list)  # (relative .py path, file, line)
    files_scanned: list[str] = field(default_factory=list)


def scan_deployment(root: Path) -> DeployHints:
    hints = DeployHints()
    seen: set[Path] = set()
    for pat in DEPLOY_GLOBS:
        for p in root.glob(pat):
            if not p.is_file() or p in seen or p.stat().st_size > 512_000:
                continue
            if any(part in ("node_modules", ".git", ".venv", "venv") for part in p.parts):
                continue
            seen.add(p)
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            rel = str(p.relative_to(root))
            hints.files_scanned.append(rel)
            is_ci = rel.startswith(".github")
            for ln_no, line in enumerate(text.splitlines(), 1):
                stripped = line.strip()
                if not stripped or stripped.startswith(("#", "//")) and not stripped.startswith("#!"):
                    continue
                _scan_line(stripped, rel, ln_no, hints, is_ci)
    return hints


def _scan_line(line: str, rel: str, ln: int, hints: DeployHints, is_ci: bool) -> None:
    launched = False
    for m in _LAUNCHER_RE.finditer(line):
        word = m.group(1)
        # "flask" / "celery" etc. also appear in prose and package lists; require a command-ish context
        after = line[m.end():m.end() + 1]
        if word in ("flask", "fastapi", "rq", "panel") and not re.search(rf"\b{word}\s+(run|--app|dev|worker|serve)\b", line):
            continue
        if after not in ("", " ", '"', "'", ",", "]"):
            continue
        hints.launchers.setdefault(LAUNCHERS[word], []).append((rel, ln, line[:160]))
        launched = True
    if launched:
        for m in _TARGET_RE.finditer(line):
            mod, attr = m.group(1), m.group(2)
            if mod.lower() in ("http", "https", "tcp", "unix", "localhost", "redis", "amqp", "postgres", "postgresql"):
                continue
            hints.targets.append((mod, attr, rel, ln))
    for m in _CELERY_A_RE.finditer(line):
        hints.targets.append((m.group(1), None, rel, ln))
    for m in _FLASK_APP_RE.finditer(line):
        val = (m.group(1) or m.group(2) or "").replace("/", ".")
        if val:
            mod, _, attr = val.partition(":")
            hints.targets.append((mod.removesuffix(".py"), attr or None, rel, ln))
    for m in _PY_MODULE_RE.finditer(line):
        hints.targets.append((m.group(1), None, rel, ln))
    for m in _PY_SCRIPT_RE.finditer(line):
        hints.scripts.append((m.group(1).lstrip("./"), rel, ln))
    for m in _RUN_FILE_RE.finditer(line):
        hints.scripts.append((m.group(1).lstrip("./"), rel, ln))
    if rel.split("/")[-1].startswith(("serverless", "template", "zappa")):
        for m in _HANDLER_RE.finditer(line):
            path = m.group(1).replace("/", ".")
            mod, _, func = path.rpartition(".")
            hints.targets.append((mod, func, rel, ln))
