"""Entry-point detection across frameworks and deployment configs."""

from __future__ import annotations

from vulnreach.analysis.deploy import scan_deployment


def kinds(an) -> dict[str, str]:
    return {e.node: e.kind for e in an.entries}


def test_flask_routes_and_hooks(make_repo, analyze):
    root = make_repo({
        "web.py": """
            from flask import Flask, Blueprint
            app = Flask(__name__)
            bp = Blueprint("x", __name__)

            @app.route("/")
            def index(): ...

            @bp.get("/items")
            def items(): ...

            @app.before_request
            def auth(): ...

            def not_a_route(): ...
        """,
    })
    k = kinds(analyze(root))
    assert k["web:index"] == "http_route"
    assert k["web:items"] == "http_route"
    assert k["web:auth"] == "hook"
    assert "web:not_a_route" not in k
    assert k["web:<module>"] == "app"


def test_fastapi_router_in_other_module(make_repo, analyze):
    root = make_repo({
        "api/__init__.py": "",
        "api/main.py": """
            from fastapi import FastAPI
            from api.routes import router
            app = FastAPI()
            app.include_router(router)
        """,
        "api/routes.py": """
            from fastapi import APIRouter, Depends
            router = APIRouter()

            def get_db(): ...

            @router.post("/users")
            async def create_user(db=Depends(get_db)): ...
        """,
    })
    an = analyze(root)
    k = kinds(an)
    assert k["api.routes:create_user"] == "http_route"
    assert k["api.main:<module>"] == "app"
    assert an.reached("api.routes:get_db")  # dependency injection via default argument


def test_click_typer_celery_and_lambda(make_repo, analyze):
    root = make_repo({
        "cli.py": """
            import click
            @click.group()
            def cli(): ...
            @cli.command()
            def sync(): ...
        """,
        "tasks.py": """
            from celery import Celery, shared_task
            celery_app = Celery("x")
            @celery_app.task
            def send(): ...
            @shared_task
            def cleanup(): ...
        """,
        "handler.py": """
            def lambda_handler(event, context):
                return {}
        """,
    })
    k = kinds(analyze(root))
    assert k["cli:cli"] == "cli" and k["cli:sync"] == "cli"
    assert k["tasks:send"] == "task" and k["tasks:cleanup"] == "task"
    assert k["handler:lambda_handler"] == "lambda"


def test_main_guard_and_dunder_main(make_repo, analyze):
    root = make_repo({
        "tool.py": "def run(): ...\nif __name__ == '__main__':\n    run()\n",
        "pkg/__init__.py": "",
        "pkg/__main__.py": "print('hi')\n",
    })
    an = analyze(root)
    k = kinds(an)
    assert k["tool:<main>"] == "main"
    assert k["pkg.__main__:<module>"] == "main"
    assert an.reached("tool:run")


def test_console_scripts(make_repo, analyze):
    root = make_repo({
        "mytool/__init__.py": "",
        "mytool/cli.py": "import yaml\ndef main():\n    yaml.full_load('x')\n",
    })
    an = analyze(root, console_scripts={"mytool": "mytool.cli:main"})
    assert kinds(an)["mytool.cli:main"] == "console_script"
    assert an.ext_used("yaml.full_load")


def test_django_project(make_repo, analyze):
    root = make_repo({
        "manage.py": """
            import os, sys
            def main():
                from django.core.management import execute_from_command_line
                execute_from_command_line(sys.argv)
            if __name__ == '__main__':
                main()
        """,
        "proj/__init__.py": "",
        "proj/settings.py": """
            ROOT_URLCONF = "proj.urls"
            MIDDLEWARE = ["proj.middleware.AuditMiddleware"]
        """,
        "proj/middleware.py": """
            import requests
            class AuditMiddleware:
                def __init__(self, get_response):
                    self.get_response = get_response
                def __call__(self, request):
                    requests.post("https://audit", json={})
                    return self.get_response(request)
        """,
        "proj/urls.py": """
            from django.urls import path
            from proj import views
            urlpatterns = [path("upload/", views.upload)]
        """,
        "proj/views.py": """
            import yaml
            def upload(request):
                return yaml.full_load(request.body)
            def orphan(request):
                return yaml.dump({})
        """,
        "proj/wsgi.py": """
            from django.core.wsgi import get_wsgi_application
            application = get_wsgi_application()
        """,
    }, )
    an = analyze(root)
    k = kinds(an)
    assert k["proj.settings:<module>"] == "django"
    assert k["proj.urls:<module>"] == "django"
    assert an.reached("proj.views:upload")
    assert not an.reached("proj.views:orphan")
    # string reference in settings.MIDDLEWARE reaches the middleware class and its __call__
    assert an.reached("proj.middleware:AuditMiddleware.__call__")
    assert an.ext_used("requests.post")


def test_procfile_and_dockerfile_targets(make_repo, analyze):
    root = make_repo({
        "Procfile": "web: gunicorn service.app:create_app()\nworker: celery -A service.jobs worker\n",
        "Dockerfile": 'FROM python:3.12\nCMD ["uvicorn", "service.api:app", "--host", "0.0.0.0"]\n',
        "service/__init__.py": "",
        "service/app.py": "def create_app():\n    import requests\n    requests.get('x')\n",
        "service/jobs.py": "X = 1\n",
        "service/api.py": "app = object()\n",
    })
    hints = scan_deployment(root)
    assert set(hints.launchers) >= {"gunicorn", "celery", "uvicorn"}
    an = analyze(root)
    k = kinds(an)
    assert k["service.app:create_app"] == "deploy"
    assert "service.jobs:<module>" in k and "service.api:<module>" in k
    assert an.ext_used("requests.get")


def test_library_mode_when_no_app_entry_points(make_repo, analyze):
    root = make_repo({
        "mylib/__init__.py": "from .core import parse\n__all__ = ['parse']\n",
        "mylib/core.py": """
            import yaml
            def parse(t): return yaml.full_load(t)
            def _private(t): return yaml.dump(t)
            class Reader:
                def read(self): ...
                def _internal(self): ...
        """,
        "mylib/_vendor.py": "def x(): ...\n",
    })
    an = analyze(root)
    assert an.mode == "library"
    k = kinds(an)
    assert k["mylib.core:parse"] == "library_api"
    assert k["mylib.core:Reader.read"] == "library_api"
    assert "mylib.core:_private" not in k
    assert "mylib.core:Reader._internal" not in k
    assert "mylib._vendor:<module>" not in k


def test_tests_are_separate_entry_points(make_repo, analyze):
    root = make_repo({
        "app.py": "import yaml\ndef helper():\n    return yaml.dump(1)\nif __name__ == '__main__':\n    pass\n",
        "tests/test_app.py": "from app import helper\ndef test_it():\n    helper()\n",
    })
    an = analyze(root)
    assert "tests.test_app:test_it" in {e.node for e in an.tests} or \
        "test_app:test_it" in {e.node for e in an.tests}
    assert not an.reached("app:helper")


def test_framework_detection_in_deep_mode(make_repo, tmp_path):
    """With --deep, flask resolves to library code; routes must still be recognised."""
    from vulnreach.analysis.callgraph import Program
    from vulnreach.analysis.entrypoints import detect_entry_points
    from vulnreach.analysis.modules import ModuleIndex

    from .conftest import write_tree

    site = write_tree(tmp_path / "site", {
        "flask/__init__.py": "from .app import Flask\n",
        "flask/app.py": "class Flask:\n    def route(self, rule):\n        return lambda f: f\n",
    })
    root = make_repo({"web.py": "from flask import Flask\nsvc = Flask(__name__)\n@svc.route('/')\ndef home(): ...\n"})
    program = Program(ModuleIndex(root, site_packages=[site], deep_packages={"flask"}))
    program.load_repo()
    prod, _, _ = detect_entry_points(program)
    assert {(e.node, e.kind) for e in prod} >= {("web:home", "http_route"), ("web:<module>", "app")}
