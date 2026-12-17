"""End-to-end on the bundled demo service with the offline OSV fixture DB (no network)."""

from __future__ import annotations

import pytest

from vulnreach.config import Options
from vulnreach.models import Reason, Status
from vulnreach.scan import run_scan

from .conftest import FIXTURES

EXPECTED = {
    # (package, advisory): (status, reason)
    ("pyyaml", "GHSA-8q59-q68h-6hv4"): (Status.REACHABLE, Reason.CALL_PATH),        # full_load via route
    ("requests", "GHSA-j8r2-6x86-q33q"): (Status.REACHABLE, Reason.CALL_PATH),      # self.session.post
    ("urllib3", "GHSA-v845-jxx5-vc9f"): (Status.REACHABLE, Reason.TRANSITIVE_PATH),  # requests -> urllib3
    ("idna", "GHSA-jjg7-2v4v-x38h"): (Status.REACHABLE, Reason.TRANSITIVE_PATH),
    ("werkzeug", "GHSA-hrfv-mqp8-q5rw"): (Status.REACHABLE, Reason.TRANSITIVE_PATH),  # flask -> werkzeug
    ("gunicorn", "GHSA-w3h3-4rj7-4ph4"): (Status.REACHABLE, Reason.RUNTIME_LAUNCHER),  # Procfile
    ("jinja2", "GHSA-g3rq-g295-4j3m"): (Status.REACHABLE, Reason.CALL_PATH),        # package-level
    # sandbox unused by the app, but flask (reachable) also depends on jinja2 -> needs --deep to rule out
    ("jinja2", "GHSA-462w-v97r-4m45"): (Status.UNCERTAIN, Reason.TRANSITIVE_PATH),
    ("lxml", "GHSA-wrxv-2j5q-m38w"): (Status.UNCERTAIN, Reason.STRING_REFERENCE),   # importlib registry
    ("pillow", "GHSA-3f63-hfp8-52jq"): (Status.UNREACHABLE, Reason.IMPORTED_NOT_REACHED),  # dead module
    ("babel", "GHSA-h4m5-qpfp-3mpv"): (Status.UNREACHABLE, Reason.NOT_IMPORTED),
    ("pygments", "GHSA-pq64-v7f5-gqh8"): (Status.UNREACHABLE, Reason.TEST_ONLY),
}


@pytest.fixture(scope="module")
def demo():
    opts = Options(source="osv-local", osv_db=FIXTURES / "osv", resolve="never", cache=False)
    return run_scan(FIXTURES / "demo_app", opts)


def test_every_expected_classification(demo):
    got = {(f.dependency.name, f.vuln.id): (f.status, f.reason) for f in demo.findings}
    assert got == EXPECTED


def test_paths_are_exact(demo):
    f = next(x for x in demo.findings if x.dependency.name == "pyyaml")
    assert [s.display for s in f.path] == [
        "app/main.py:upload_config()", "app/config.py:load_config()", "app/config.py:_parse()", "yaml.full_load()"]
    assert [s.line for s in f.path[:-1]] == [14, 7, 11]
    assert f.entry_point == "@app.route"
    req = next(x for x in demo.findings if x.dependency.name == "requests")
    assert req.path[-1].display == "requests.Session.post()"


def test_entry_points_and_graph_metadata(demo):
    kinds = {(e.node, e.kind) for e in demo.entry_points}
    assert ("app.main:upload_config", "http_route") in kinds
    assert ("app.main:parse", "http_route") in kinds
    assert ("app.main:<main>", "main") in kinds
    assert ("app.main", "app", "Procfile", 1) in demo.deploy.targets
    assert "gunicorn" in demo.deploy.launchers
    assert demo.dependencies.has_graph
    assert demo.stats["modules"] == 8


def test_noise_reduction_numbers(demo):
    from vulnreach.report import summarize

    s = summarize(demo)
    assert (s["total_alerts"], s["reachable"], s["uncertain"], s["unreachable"]) == (12, 7, 2, 3)
    assert s["noise_reduction_pct"] == 25.0
