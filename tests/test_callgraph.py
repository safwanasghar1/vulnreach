"""Call-graph construction and name resolution."""

from __future__ import annotations


def test_import_aliases_and_from_aliases(make_repo, analyze):
    root = make_repo({
        "main.py": """
            import yaml as y
            from yaml import full_load as fl
            import os.path as osp

            def a(t):
                return y.load(t)

            def b(t):
                return fl(t)

            if __name__ == "__main__":
                a("x"); b("y"); osp.join("a")
        """,
    })
    an = analyze(root)
    assert an.ext_used("yaml.load")
    assert an.ext_used("yaml.full_load")
    # stdlib is never materialised as an external node
    assert not any(k.startswith("ext:os") for k in an.bfs.ext_use)


def test_reexport_chain_across_packages(make_repo, analyze):
    root = make_repo({
        "pkg/__init__.py": "from .api import parse as public_parse\n",
        "pkg/api.py": "from .impl.core import parse\n",
        "pkg/impl/__init__.py": "",
        "pkg/impl/core.py": """
            import yaml
            def parse(t):
                return yaml.unsafe_load(t)
        """,
        "run.py": """
            from pkg import public_parse
            if __name__ == "__main__":
                public_parse("x")
        """,
    })
    an = analyze(root)
    assert an.reached("pkg.impl.core:parse")
    assert an.ext_used("yaml.unsafe_load")
    assert an.path_to_ext("yaml.unsafe_load")[-1] == "pkg.impl.core:parse"


def test_relative_imports_two_levels(make_repo, analyze):
    root = make_repo({
        "a/__init__.py": "",
        "a/b/__init__.py": "",
        "a/b/c.py": """
            from ..util import helper
            from .. import util as u
            def go():
                helper(); u.other()
        """,
        "a/util.py": """
            import requests
            def helper(): requests.get("x")
            def other(): pass
        """,
        "main.py": """
            from a.b.c import go
            if __name__ == "__main__":
                go()
        """,
    })
    an = analyze(root)
    assert an.reached("a.util:helper") and an.reached("a.util:other")
    assert an.ext_used("requests.get")


def test_star_import_respects_all(make_repo, analyze):
    root = make_repo({
        "lib.py": """
            import requests
            __all__ = ["public"]
            def public(): requests.get("x")
            def hidden(): requests.post("x")
        """,
        "main.py": """
            from lib import *
            if __name__ == "__main__":
                public()
                hidden()   # NameError at runtime: not exported by __all__
        """,
    })
    an = analyze(root)
    assert an.reached("lib:public")
    assert not an.reached("lib:hidden")


def test_cycles_terminate_and_shortest_path(make_repo, analyze):
    root = make_repo({
        "a.py": """
            import b
            def ping(n):
                return b.pong(n - 1) if n else ping(n)
        """,
        "b.py": """
            import a
            import yaml
            def pong(n):
                if n > 3:
                    return yaml.full_load("x")
                return a.ping(n)
        """,
        "main.py": """
            import a
            if __name__ == "__main__":
                a.ping(10)
        """,
    })
    an = analyze(root)
    assert an.reached("a:ping") and an.reached("b:pong")
    assert an.path_to_ext("yaml.full_load") == ["main:<main>", "a:ping", "b:pong"]


def test_methods_self_inheritance_super_and_overrides(make_repo, analyze):
    root = make_repo({
        "svc.py": """
            import yaml, requests, pickle

            class Base:
                def __init__(self):
                    self.setup()
                def setup(self):
                    pass
                def run(self):
                    return self.step()
                def step(self):
                    return requests.get("base")

            class Child(Base):
                def __init__(self):
                    super().__init__()
                def step(self):              # override reached through self.step() in Base.run
                    return yaml.full_load("x")

            class Unused(Base):
                def helper(self):
                    return pickle.loads(b"")
        """,
        "main.py": """
            from svc import Child
            if __name__ == "__main__":
                c = Child()
                c.run()
        """,
    })
    an = analyze(root)
    assert an.reached("svc:Child.__init__")
    assert an.reached("svc:Base.__init__")          # via super().__init__()
    assert an.reached("svc:Base.setup")             # self.setup() inside Base.__init__
    assert an.reached("svc:Base.run")               # inherited method on instance
    assert an.reached("svc:Child.step")             # virtual dispatch to override
    assert an.ext_used("yaml.full_load")
    assert not an.reached("svc:Unused.helper")


def test_instance_attribute_and_annotation_types(make_repo, analyze):
    root = make_repo({
        "client.py": """
            import requests

            class Api:
                def __init__(self):
                    self.http = requests.Session()
                def fetch(self):
                    return self.http.get("u")

            def use(api: Api):
                return api.fetch()

            def factory() -> Api:
                return Api()

            def chained():
                return factory().fetch()
        """,
        "main.py": """
            from client import use, chained
            if __name__ == "__main__":
                use(None); chained()
        """,
    })
    an = analyze(root)
    assert an.reached("client:Api.fetch")
    assert an.ext_used("requests.Session.get")
    # the return annotation lets factory().fetch() resolve
    assert ("client:Api.fetch", "call") in an.edges("client:chained")


def test_type_checking_imports_create_no_edges(make_repo, analyze):
    root = make_repo({
        "main.py": """
            from typing import TYPE_CHECKING
            if TYPE_CHECKING:
                import yaml
            def f(x: "yaml.Loader"):
                return 1
            if __name__ == "__main__":
                f(1)
        """,
    })
    an = analyze(root)
    assert "ext:yaml" not in an.bfs.ext_import
    assert not any(k.startswith("ext:yaml") for k in an.bfs.ext_use)


def test_callbacks_closures_and_lambdas(make_repo, analyze):
    root = make_repo({
        "main.py": """
            import threading, yaml, requests

            def worker():
                yaml.full_load("x")

            def outer():
                def inner():
                    return requests.get("x")
                return inner

            if __name__ == "__main__":
                threading.Thread(target=worker).start()   # reference, not a call
                fn = outer()
                fn()
                sorted([1], key=lambda v: yaml.dump(v))
        """,
    })
    an = analyze(root)
    assert an.reached("main:worker")
    assert an.ext_used("yaml.full_load")
    assert an.reached("main:outer.<locals>.inner")
    assert an.ext_used("yaml.dump")


def test_getattr_constant_and_import_module_constant_are_static(make_repo, analyze):
    root = make_repo({
        "main.py": """
            import importlib
            import yaml

            def via_getattr():
                return getattr(yaml, "full_load")("x")

            def via_import():
                m = importlib.import_module("requests")
                return m.get("x")

            if __name__ == "__main__":
                via_getattr(); via_import()
        """,
    })
    an = analyze(root)
    assert an.ext_used("yaml.full_load")
    assert an.ext_used("requests.get")


def test_transparent_vs_registering_decorators(make_repo, analyze):
    root = make_repo({
        "app.py": """
            import functools, requests, yaml
            from registry import register

            @functools.lru_cache
            def cached():
                return requests.get("x")

            @register
            def plugin():
                return yaml.full_load("x")
        """,
        "registry.py": """
            HANDLERS = []
            def register(fn):
                HANDLERS.append(fn)
                return fn
        """,
        "main.py": """
            import app
            if __name__ == "__main__":
                pass
        """,
    })
    an = analyze(root)
    assert not an.reached("app:cached")              # lru_cache does not invoke the function
    assert an.reached("app:plugin")                  # unknown decorators may register it
    assert an.bfs.parent["app:plugin"][1].kind == "decorator"


def test_class_reference_reaches_dunders_and_framework_hooks(make_repo, analyze):
    root = make_repo({
        "views.py": """
            import yaml
            from django.views import View

            class Upload(View):
                def post(self, request):          # called by Django's dispatch(), never by us
                    return yaml.full_load(request.body)
                def __str__(self):
                    return "upload"

            class Plain:
                def method(self):
                    return yaml.dump(1)
        """,
        "urls.py": """
            from views import Upload, Plain
            urlpatterns = [Upload.as_view()]
            p = Plain()
        """,
        "main.py": """
            import urls
            if __name__ == "__main__":
                pass
        """,
    })
    an = analyze(root)
    assert an.reached("views:Upload.post")
    assert an.bfs.parent["views:Upload.post"][1].kind == "framework"
    assert an.reached("views:Upload.__str__")
    assert not an.reached("views:Plain.method")


def test_unknown_receiver_uses_name_based_fallback(make_repo, analyze):
    root = make_repo({
        "handlers.py": """
            import yaml
            class Importer:
                def ingest_document(self, t):
                    return yaml.full_load(t)
        """,
        "main.py": """
            def process(obj):
                return obj.ingest_document("x")   # obj's type is unknown
            if __name__ == "__main__":
                process(None)
        """,
    })
    an = analyze(root)
    assert an.reached("handlers:Importer.ingest_document")
    assert an.bfs.parent["handlers:Importer.ingest_document"][1].kind == "heuristic"


def test_dynamic_sites_are_recorded(make_repo, analyze):
    root = make_repo({
        "main.py": """
            import importlib
            def load(name, attr):
                mod = importlib.import_module(name)
                return getattr(mod, attr)
            def run(code):
                eval(code)
        """,
    })
    an = analyze(root)
    kinds = {d.chain[-1]: d for d in an.program.scopes["main:load"].dynamic}
    assert kinds["import_module"].nonconst
    assert kinds["getattr"].nonconst
    assert an.program.scopes["main:run"].dynamic[0].chain == ("eval",)


def test_src_layout_and_module_aliases(make_repo, analyze):
    root = make_repo({
        "src/proj/__init__.py": "",
        "src/proj/core.py": "import yaml\ndef go():\n    yaml.full_load('x')\n",
        "src/proj/__main__.py": "from proj.core import go\ngo()\n",
    })
    an = analyze(root)
    assert "proj.__main__:<module>" in an.entry_nodes()
    assert an.ext_used("yaml.full_load")


def test_syntax_errors_are_reported_not_fatal(make_repo, analyze):
    root = make_repo({
        "py2.py": "print 'hello'\n",
        "main.py": "import yaml\nif __name__ == '__main__':\n    yaml.full_load('x')\n",
    })
    an = analyze(root)
    assert "py2.py" in an.program.parse_errors
    assert an.ext_used("yaml.full_load")


def test_newer_syntax_fallback_pep758(make_repo, analyze):
    root = make_repo({
        "main.py": """
            import yaml
            def f():
                try:
                    return yaml.full_load("x")
                except ValueError, RecursionError:
                    return None
            if __name__ == "__main__":
                f()
        """,
    })
    an = analyze(root)
    assert not an.program.parse_errors
    assert an.ext_used("yaml.full_load")
