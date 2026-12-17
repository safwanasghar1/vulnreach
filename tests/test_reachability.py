"""Classification of (dependency, advisory) pairs into reachable / uncertain / unreachable."""

from __future__ import annotations

from vulnreach.models import Reason, Status

from .conftest import deps, vuln

APP = {
    "app.py": """
        from flask import Flask
        import yaml
        import helpers
        app = Flask(__name__)

        @app.route("/")
        def index():
            return helpers.load(yaml.safe_load("a: 1"))
    """,
    "helpers.py": """
        import requests
        def load(x):
            return x
        def unused():
            return requests.get("https://example.com")
    """,
}


def test_package_level_reachable_with_path(make_repo, scan):
    root = make_repo(APP)
    res, f = scan(root, deps("flask", "pyyaml"), {"pyyaml": [vuln("pyyaml", "V1")]})
    x = f[("pyyaml", "V1")]
    assert x.status == Status.REACHABLE and x.reason == Reason.CALL_PATH
    assert [s.display for s in x.path] == ["app.py:index()", "yaml.safe_load()"]
    assert x.path[0].line == 8 and x.confidence == "high"


def test_symbol_level_vulnerable_function_not_called(make_repo, scan):
    root = make_repo(APP)
    _, f = scan(root, deps("flask", "pyyaml"),
                {"pyyaml": [vuln("pyyaml", "V1", symbols=["yaml.full_load", "yaml.FullLoader"])]})
    x = f[("pyyaml", "V1")]
    assert x.status == Status.UNREACHABLE and x.reason == Reason.SYMBOL_NOT_REACHED
    assert "safe_load" in x.explanation


def test_dead_code_usage_is_unreachable(make_repo, scan):
    root = make_repo(APP)
    _, f = scan(root, deps("flask", "requests"), {"requests": [vuln("requests", "V2")]})
    x = f[("requests", "V2")]
    assert x.status == Status.UNREACHABLE and x.reason == Reason.IMPORTED_NOT_REACHED
    assert x.usage_sites and x.usage_sites[0]["file"] == "helpers.py"


def test_never_imported(make_repo, scan):
    root = make_repo(APP)
    _, f = scan(root, deps("flask", "pillow"), {"pillow": [vuln("pillow", "V3")]})
    x = f[("pillow", "V3")]
    assert x.status == Status.UNREACHABLE and x.reason == Reason.NOT_IMPORTED
    assert "PIL" in x.explanation


def test_transitive_reachable_and_unreachable(make_repo, scan):
    root = make_repo(APP)
    graph = {"flask": {"werkzeug"}, "requests": {"urllib3"}}
    ds = deps("flask", "requests", "werkzeug", "urllib3", graph=graph, transitive={"werkzeug", "urllib3"})
    _, f = scan(root, ds, {"werkzeug": [vuln("werkzeug", "W")], "urllib3": [vuln("urllib3", "U")]})
    w = f[("werkzeug", "W")]
    assert w.status == Status.REACHABLE and w.reason == Reason.TRANSITIVE_PATH and w.via == ["flask", "werkzeug"]
    u = f[("urllib3", "U")]
    assert u.status == Status.UNREACHABLE and u.reason == Reason.TRANSITIVE_NOT_REACHED


def test_transitive_without_graph_is_uncertain(make_repo, scan):
    root = make_repo(APP)
    ds = deps("flask", "markupsafe", transitive={"markupsafe"})
    _, f = scan(root, ds, {"markupsafe": [vuln("markupsafe", "M")]})
    assert f[("markupsafe", "M")].reason == Reason.NO_DEPENDENCY_GRAPH


def test_test_only_and_dev_dependencies(make_repo, scan):
    root = make_repo({**APP, "tests/test_x.py": "import responses\ndef test_a():\n    responses.add('GET', 'x')\n"})
    _, f = scan(root, deps("flask", "responses", "black", dev={"black"}),
                {"responses": [vuln("responses", "R")], "black": [vuln("black", "B")]})
    assert f[("responses", "R")].reason == Reason.TEST_ONLY
    assert f[("black", "B")].reason == Reason.TEST_ONLY


def test_dynamic_import_with_string_registry_is_uncertain(make_repo, scan):
    root = make_repo({
        **APP,
        "plugins.py": """
            import importlib
            BACKENDS = {"fast": "orjson"}
            def load(kind):
                return importlib.import_module(BACKENDS[kind])
        """,
        "app.py": APP["app.py"] + "\nimport plugins\n@app.route('/p')\ndef p():\n    return plugins.load('fast')\n",
    })
    _, f = scan(root, deps("flask", "orjson"), {"orjson": [vuln("orjson", "O")]})
    x = f[("orjson", "O")]
    assert x.status == Status.UNCERTAIN
    assert x.reason in (Reason.STRING_REFERENCE, Reason.DYNAMIC_DISPATCH)


def test_dynamic_getattr_on_package_makes_symbol_vuln_uncertain(make_repo, scan):
    root = make_repo({
        "main.py": """
            import yaml
            def parse(text, how):
                return getattr(yaml, how)(text)
            if __name__ == "__main__":
                yaml.safe_load("x")
                parse("x", "full_load")
        """,
    })
    _, f = scan(root, deps("pyyaml"), {"pyyaml": [vuln("pyyaml", "Y", symbols=["yaml.full_load"])]})
    x = f[("pyyaml", "Y")]
    assert x.status == Status.UNCERTAIN and x.reason == Reason.DYNAMIC_DISPATCH
    assert x.dynamic_sites and x.dynamic_sites[0].kind == "getattr"


def test_strict_dynamic(make_repo, scan):
    root = make_repo({
        "main.py": """
            import importlib
            if __name__ == "__main__":
                importlib.import_module(input())
        """,
    })
    ds = deps("pillow")
    v = {"pillow": [vuln("pillow", "P")]}
    _, relaxed = scan(root, ds, v)
    assert relaxed[("pillow", "P")].status == Status.UNREACHABLE
    _, strict = scan(root, ds, v, strict_dynamic=True)
    assert strict[("pillow", "P")].status == Status.UNCERTAIN


def test_launcher_confirmed_by_procfile_or_not(make_repo, scan):
    root = make_repo({**APP, "Procfile": "web: gunicorn app:app\n"})
    _, f = scan(root, deps("flask", "gunicorn"), {"gunicorn": [vuln("gunicorn", "G")]})
    assert f[("gunicorn", "G")].reason == Reason.RUNTIME_LAUNCHER
    root2 = make_repo({**APP, "Procfile": "web: python app.py\n"})
    _, f2 = scan(root2, deps("flask", "uvicorn"), {"uvicorn": [vuln("uvicorn", "U")]})
    assert f2[("uvicorn", "U")].reason == Reason.LAUNCHER_UNCONFIRMED


def test_optional_integration_of_reachable_framework(make_repo, scan):
    root = make_repo({
        "models.py": """
            from sqlalchemy import create_engine
            engine = create_engine("postgresql://db")
        """,
        "main.py": "import models\nif __name__ == '__main__':\n    pass\n",
    })
    _, f = scan(root, deps("sqlalchemy", "psycopg2-binary"), {"psycopg2-binary": [vuln("psycopg2-binary", "PG")]})
    x = f[("psycopg2-binary", "PG")]
    assert x.status == Status.UNCERTAIN and x.reason == Reason.OPTIONAL_INTEGRATION


def test_side_effect_import_is_uncertain(make_repo, scan):
    root = make_repo({"main.py": "import sentry_sdk_patch\nif __name__ == '__main__':\n    pass\n"})
    _, f = scan(root, deps("sentry-sdk-patch"), {"sentry-sdk-patch": [vuln("sentry-sdk-patch", "S")]})
    assert f[("sentry-sdk-patch", "S")].reason == Reason.SIDE_EFFECT_IMPORT


def test_heuristic_path_is_medium_confidence(make_repo, scan):
    root = make_repo({
        "jobs.py": "import yaml\nclass Job:\n    def execute_import(self):\n        return yaml.full_load('x')\n",
        "main.py": "def go(j):\n    return j.execute_import()\nif __name__ == '__main__':\n    go(None)\n",
    })
    _, f = scan(root, deps("pyyaml"), {"pyyaml": [vuln("pyyaml", "Y")]})
    x = f[("pyyaml", "Y")]
    assert x.status == Status.REACHABLE and x.confidence == "medium"
    assert any(s.edge == "heuristic" for s in x.path)


def test_no_entry_points_falls_back_to_library_mode(make_repo, scan):
    root = make_repo({"lib/__init__.py": "import yaml\ndef parse(t):\n    return yaml.full_load(t)\n"})
    res, f = scan(root, deps("pyyaml"), {"pyyaml": [vuln("pyyaml", "Y")]})
    assert res.mode == "library"
    assert f[("pyyaml", "Y")].status == Status.REACHABLE


def test_configured_entry_point(make_repo, scan):
    root = make_repo({"jobs/__init__.py": "", "jobs/nightly.py": "import yaml\ndef run():\n    yaml.full_load('x')\n",
                      "app.py": APP["app.py"], "helpers.py": APP["helpers.py"]})
    ds = deps("flask", "pyyaml")
    v = {"pyyaml": [vuln("pyyaml", "Y", symbols=["yaml.full_load"])]}
    _, before = scan(root, ds, v)
    assert before[("pyyaml", "Y")].status == Status.UNREACHABLE
    _, after = scan(root, ds, v, entry=["jobs.nightly:run"])
    assert after[("pyyaml", "Y")].status == Status.REACHABLE


def test_deep_mode_follows_paths_into_dependency_code(make_repo, scan, tmp_path):
    from .conftest import write_tree

    site = write_tree(tmp_path / "site", {
        "libhttp/__init__.py": "from .client import fetch\n",
        "libhttp/client.py": "import libidna\ndef fetch(url):\n    return libidna.encode(url)\n",
        "libidna/__init__.py": "def encode(s):\n    return s\ndef decode(s):\n    return s\n",
        "liblog/__init__.py": "import libidna\nlibidna.decode('x')\n",
    })
    root = make_repo({
        "main.py": """
            import logging
            import libhttp
            logging.getLogger("liblog")          # a logger name, not an import
            if __name__ == "__main__":
                libhttp.fetch("x")
        """,
    })
    graph = {"libhttp": {"libidna"}}
    ds = deps("libhttp", "libidna", "liblog", graph=graph, transitive={"libidna"})
    v = {"libidna": [vuln("libidna", "I", symbols=["libidna.encode"]), vuln("libidna", "D", symbols=["libidna.decode"])],
         "liblog": [vuln("liblog", "L")]}
    _, shallow = scan(root, ds, v)
    assert shallow[("libidna", "I")].status == Status.UNCERTAIN       # symbols known, code not analysed
    _, deep = scan(root, ds, v, deep=True, site_packages=[site])
    hit = deep[("libidna", "I")]
    assert hit.status == Status.REACHABLE and hit.reason == Reason.CALL_PATH
    assert [s.display for s in hit.path][-2:] == ["libhttp/client.py:fetch()", "libidna/__init__.py:encode()"]
    assert deep[("libidna", "D")].status == Status.UNREACHABLE        # decode only used by liblog
    assert deep[("liblog", "L")].status != Status.REACHABLE           # logger-name string is not an import


def test_symbol_level_unreachable_needs_library_analysis_when_shared(make_repo, scan):
    root = make_repo({
        "app.py": """
            from flask import Flask
            from jinja2 import Environment
            app = Flask(__name__)
            env = Environment()
            @app.route("/")
            def index():
                return env.from_string("x").render()
        """,
    })
    v = {"jinja2": [vuln("jinja2", "SBX", symbols=["jinja2.sandbox"])]}
    _, alone = scan(root, deps("flask", "jinja2", graph={}), v)
    assert alone[("jinja2", "SBX")].reason == Reason.SYMBOL_NOT_REACHED
    _, shared = scan(root, deps("flask", "jinja2", graph={"flask": {"jinja2"}}), v)
    x = shared[("jinja2", "SBX")]
    assert x.status == Status.UNCERTAIN and x.via == ["flask", "jinja2"]
