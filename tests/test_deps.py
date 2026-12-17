"""Manifest and lockfile parsing."""

from __future__ import annotations

from vulnreach.deps import collect_dependencies
from vulnreach.deps.imports import ImportNameMap, guess_import_names
from vulnreach.deps.parsers import parse_requirements


def test_requirements_includes_hashes_markers_and_via(make_repo):
    root = make_repo({
        "requirements.txt": """
            -r base.txt
            requests==2.25.1 \\
                --hash=sha256:aaaa \\
                --hash=sha256:bbbb
                # via -r requirements.in
            urllib3==1.26.4
                # via requests
            pywin32==306 ; sys_platform == "win32"
            -e ./local-pkg
            --index-url https://example.invalid/simple
            numpy>=1.20  # unpinned
        """,
        "base.txt": "pyyaml==5.3.1\n",
    })
    ds = parse_requirements(root / "requirements.txt")
    assert ds.deps["requests"].version == "2.25.1"
    assert ds.deps["pyyaml"].version == "5.3.1"
    assert "pywin32" not in ds.deps  # marker excludes it on linux
    assert ds.deps["numpy"].version is None and ds.deps["numpy"].specifier == ">=1.20"
    assert ds.has_graph
    assert ds.deps["requests"].requires == {"urllib3"}
    assert ds.deps["urllib3"].direct is False and ds.deps["requests"].direct is True


def test_pyproject_pep621_groups_and_scripts(make_repo):
    root = make_repo({
        "pyproject.toml": """
            [project]
            name = "svc"
            dependencies = ["PyYAML==5.3.1", "requests>=2"]
            [project.optional-dependencies]
            test = ["pytest==7.0.0"]
            [project.scripts]
            svc = "svc.cli:main"
            [dependency-groups]
            dev = ["ruff==0.5.0"]
        """,
    })
    ds, meta = collect_dependencies(root, resolve="never")
    assert ds.deps["pyyaml"].version == "5.3.1" and not ds.deps["pyyaml"].dev
    assert ds.deps["pytest"].dev and ds.deps["ruff"].dev
    assert meta.console_scripts == {"svc": "svc.cli:main"}


def test_poetry_manifest_and_lock(make_repo):
    root = make_repo({
        "pyproject.toml": """
            [tool.poetry]
            name = "svc"
            [tool.poetry.dependencies]
            python = "^3.11"
            requests = "^2.25"
            [tool.poetry.group.dev.dependencies]
            pytest = "^7"
        """,
        "poetry.lock": """
            [[package]]
            name = "requests"
            version = "2.25.1"
            [package.dependencies]
            urllib3 = ">=1.21.1,<1.27"
            idna = ">=2.5,<3"

            [[package]]
            name = "urllib3"
            version = "1.26.4"

            [[package]]
            name = "idna"
            version = "2.10"

            [[package]]
            name = "pytest"
            version = "7.0.0"
        """,
    })
    ds, _ = collect_dependencies(root, resolve="never")
    assert ds.has_graph
    assert ds.deps["requests"].direct and ds.deps["requests"].version == "2.25.1"
    assert not ds.deps["urllib3"].direct
    assert ds.deps["requests"].requires == {"urllib3", "idna"}
    assert ds.deps["pytest"].dev


def test_uv_lock_roots(make_repo):
    root = make_repo({
        "uv.lock": """
            version = 1
            [[package]]
            name = "svc"
            version = "0.1.0"
            source = { editable = "." }
            dependencies = [{ name = "fastapi" }]
            [package.dev-dependencies]
            dev = [{ name = "pytest" }]

            [[package]]
            name = "fastapi"
            version = "0.100.0"
            source = { registry = "https://pypi.org/simple" }
            dependencies = [{ name = "starlette" }]

            [[package]]
            name = "starlette"
            version = "0.27.0"
            source = { registry = "https://pypi.org/simple" }

            [[package]]
            name = "pytest"
            version = "8.0.0"
            source = { registry = "https://pypi.org/simple" }
        """,
    })
    ds, _ = collect_dependencies(root, resolve="never")
    assert "svc" not in ds.deps
    assert ds.deps["fastapi"].direct and not ds.deps["starlette"].direct
    assert ds.deps["pytest"].dev
    assert ds.deps["fastapi"].requires == {"starlette"}


def test_pipfile_lock(make_repo):
    root = make_repo({
        "Pipfile.lock": '{"default": {"flask": {"version": "==2.0.0"}}, "develop": {"pytest": {"version": "==7.0"}}}',
    })
    ds, _ = collect_dependencies(root, resolve="never")
    assert ds.deps["flask"].version == "2.0.0"
    assert ds.deps["pytest"].dev


def test_setup_py_is_read_without_executing(make_repo):
    root = make_repo({
        "setup.py": """
            import sys
            REQS = ["requests==2.25.1", "pyyaml>=5"]
            sys.exit("setup.py must never be executed by the scanner")
            setup(name="x", install_requires=REQS, extras_require={"test": ["pytest"]})
        """,
    })
    ds, meta = collect_dependencies(root, resolve="never")
    assert ds.deps["requests"].version == "2.25.1"
    assert ds.deps["pytest"].dev
    assert meta.is_library


def test_import_name_mapping():
    assert guess_import_names("PyYAML") >= {"yaml"}
    assert guess_import_names("beautifulsoup4") == {"bs4"}
    assert "dateutil" in guess_import_names("python-dateutil")
    assert "google.cloud.pubsub" in guess_import_names("google-cloud-pubsub")
    rev = ImportNameMap().build_reverse(["pyyaml", "pillow", "psycopg2-binary", "protobuf"])
    assert rev["yaml"] == "pyyaml" and rev["PIL"] == "pillow"
    assert rev["psycopg2"] == "psycopg2-binary" and rev["google.protobuf"] == "protobuf"


def test_import_inference_from_name_tokens():
    from vulnreach.deps.imports import infer_from_imports

    got = infer_from_imports({"snowflake.connector", "jose", "yaml", "totally_unknown"},
                             ["snowflake-connector-python", "python-jose", "pyyaml"], {"yaml": "pyyaml"})
    assert got == {"snowflake.connector": "snowflake-connector-python", "jose": "python-jose"}


def test_unrecognised_import_is_still_attributed(make_repo, scan):
    from vulnreach.models import Status

    from .conftest import deps, vuln

    root = make_repo({"main.py": "import snowflake.connector\nif __name__ == '__main__':\n"
                                 "    snowflake.connector.connect()\n"})
    _, f = scan(root, deps("snowflake-connector-python"),
                {"snowflake-connector-python": [vuln("snowflake-connector-python", "S")]})
    assert f[("snowflake-connector-python", "S")].status == Status.REACHABLE
