"""Advisory sources, OSV range matching, CVSS scoring, de-duplication and symbol enrichment."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from vulnreach.models import Dependency, DependencySet, Vulnerability
from vulnreach.vulns import collect_vulnerabilities, dedupe
from vulnreach.vulns.cvss import cvss3_base_score, severity_from_score
from vulnreach.vulns.http import HttpClient
from vulnreach.vulns.osv import OsvApiSource, OsvLocalSource, is_affected, osv_to_vulnerability
from vulnreach.vulns.pip_audit import parse_pip_audit_json
from vulnreach.vulns.pypi import PyPIJsonSource
from vulnreach.vulns.symbols import apply_symbols

from .conftest import FIXTURES


@pytest.mark.parametrize("vector,score", [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N", 8.6),
    ("CVSS:3.0/AV:L/AC:H/PR:L/UI:N/S:U/C:N/I:L/A:N", 2.5),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
])
def test_cvss3(vector, score):
    assert cvss3_base_score(vector) == score


def test_cvss_invalid_and_severity_bands():
    assert cvss3_base_score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N") is None
    assert [severity_from_score(s) for s in (9.0, 7.0, 4.0, 0.1)] == ["CRITICAL", "HIGH", "MODERATE", "LOW"]


@pytest.mark.parametrize("events,version,expected", [
    ([{"introduced": "0"}, {"fixed": "5.4"}], "5.3.1", True),
    ([{"introduced": "0"}, {"fixed": "5.4"}], "5.4", False),
    ([{"introduced": "2.3.0"}, {"fixed": "2.31.0"}], "2.2.0", False),
    ([{"introduced": "1.0"}, {"last_affected": "1.5"}], "1.5", True),
    ([{"introduced": "1.0"}, {"last_affected": "1.5"}], "1.6", False),
    ([{"introduced": "0"}, {"fixed": "1.26.17"}, {"introduced": "2.0.0"}, {"fixed": "2.0.6"}], "2.0.3", True),
    ([{"introduced": "0"}, {"fixed": "1.26.17"}, {"introduced": "2.0.0"}, {"fixed": "2.0.6"}], "1.26.18", False),
])
def test_osv_range_evaluation(events, version, expected):
    assert is_affected({"ranges": [{"type": "ECOSYSTEM", "events": events}]}, version) is expected


def test_osv_explicit_versions_list():
    assert is_affected({"versions": ["1.0.0rc1"], "ranges": []}, "1.0.0rc1")


def test_osv_record_conversion_picks_next_fix():
    rec = {
        "id": "GHSA-xxxx", "aliases": ["CVE-1"], "summary": "bad",
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
        "affected": [{"package": {"ecosystem": "PyPI", "name": "Foo_Bar"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.2.0"},
                                                                  {"fixed": "2.1.0"}]}]}],
    }
    v = osv_to_vulnerability(rec, Dependency("foo-bar", "2.0.0"))
    assert v.cvss_score == 9.8 and v.severity == "CRITICAL"
    assert v.fixed_versions == ["2.1.0"]


def test_dedupe_merges_alias_groups():
    a = Vulnerability("PYSEC-1", "x", "1", aliases=["CVE-9"], fixed_versions=["2"])
    b = Vulnerability("GHSA-aaaa", "x", "1", aliases=["CVE-9"], severity="HIGH", fixed_versions=["2", "3"])
    c = Vulnerability("GHSA-other", "x", "1")
    out = dedupe([a, b, c])
    assert len(out) == 2
    merged = next(v for v in out if "CVE-9" in v.all_ids)
    assert merged.id == "GHSA-aaaa" and merged.severity == "HIGH"
    assert set(merged.aliases) == {"PYSEC-1", "CVE-9"}


def test_symbols_priority_config_over_curated():
    v = Vulnerability("GHSA-8q59-q68h-6hv4", "pyyaml", "5.3", aliases=["CVE-2020-14343"])
    apply_symbols(v)
    assert v.symbols_source == "curated" and "yaml.full_load" in v.symbols
    v2 = Vulnerability("GHSA-8q59-q68h-6hv4", "pyyaml", "5.3", aliases=["CVE-2020-14343"])
    apply_symbols(v2, {"CVE-2020-14343": ["yaml.custom"]})
    assert v2.symbols == ["yaml.custom"] and v2.symbols_source == "config"


def test_local_db_source_matches_fixture():
    src = OsvLocalSource(FIXTURES / "osv")
    found, _ = src.fetch([Dependency("pyyaml", "5.3.1"), Dependency("pyyaml-other", "1"), Dependency("requests", "2.31.0")])
    assert [v.id for v in found["pyyaml"]] == ["GHSA-8q59-q68h-6hv4"]
    assert "requests" not in found  # 2.31.0 is the fixed version


def test_pip_audit_json_parsing():
    text = json.dumps({"dependencies": [{"name": "PyYAML", "version": "5.3", "vulns": [
        {"id": "PYSEC-2021-142", "fix_versions": ["5.4"], "aliases": ["CVE-2020-14343"], "description": "x"}]}]})
    out = parse_pip_audit_json(text, {})
    assert out["pyyaml"][0].fixed_versions == ["5.4"]


# ---------------------------------------------------------------- mock HTTP APIs

class _Handler(BaseHTTPRequestHandler):
    routes: dict = {}
    calls: list = []

    def log_message(self, *a):  # silence
        pass

    def _send(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):  # noqa: N802
        self.calls.append(("GET", self.path, None))
        if self.path in self.routes:
            return self._send(200, self.routes[self.path])
        self._send(404, {"message": "not found"})

    def do_POST(self):  # noqa: N802
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.calls.append(("POST", self.path, body))
        handler = self.routes.get(("POST", self.path))
        self._send(200, handler(body) if callable(handler) else handler)


@pytest.fixture
def mock_api():
    _Handler.routes = {}
    _Handler.calls = []
    srv = HTTPServer(("127.0.0.1", 0), _Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_port}", _Handler
    srv.shutdown()


def test_osv_api_querybatch_pagination_and_details(mock_api):
    base, h = mock_api

    def batch(body):
        results = []
        for q in body["queries"]:
            if q["package"]["name"].lower() == "pyyaml" and "page_token" not in q:
                results.append({"vulns": [{"id": "GHSA-1"}], "next_page_token": "p2"})
            elif q["package"]["name"].lower() == "pyyaml":
                results.append({"vulns": [{"id": "PYSEC-2"}]})
            else:
                results.append({})
        return {"results": results}

    h.routes[("POST", "/v1/querybatch")] = batch
    aff = [{"package": {"ecosystem": "PyPI", "name": "PyYAML"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "5.4"}]}]}]
    h.routes["/v1/vulns/GHSA-1"] = {"id": "GHSA-1", "aliases": ["CVE-2020-14343"], "affected": aff,
                                    "database_specific": {"severity": "CRITICAL"}}
    h.routes["/v1/vulns/PYSEC-2"] = {"id": "PYSEC-2", "aliases": ["CVE-2020-14343"], "affected": aff}
    src = OsvApiSource(HttpClient(), base_url=f"{base}/v1")
    ds = DependencySet()
    ds.add(Dependency("pyyaml", "5.3.1", display_name="PyYAML"))
    ds.add(Dependency("six", "1.16.0"))
    out, warnings = collect_vulnerabilities(ds, src)
    assert not warnings
    assert len(out["pyyaml"]) == 1  # PYSEC-2 and GHSA-1 are the same issue
    v = out["pyyaml"][0]
    assert v.id == "GHSA-1" and v.severity == "CRITICAL" and v.fixed_versions == ["5.4"]
    assert v.symbols_source == "curated"
    assert sum(1 for c in h.calls if c[0] == "POST") == 2  # second page fetched


def test_pypi_source_without_osv(mock_api):
    base, h = mock_api
    h.routes["/pypi/PyYAML/5.3.1/json"] = {"vulnerabilities": [
        {"id": "GHSA-8q59-q68h-6hv4", "aliases": ["CVE-2020-14343", "PYSEC-2021-142"], "details": "x",
         "fixed_in": ["5.4"], "link": "https://osv.dev/vulnerability/GHSA-8q59-q68h-6hv4", "withdrawn": None},
        {"id": "PYSEC-2021-142", "aliases": ["CVE-2020-14343", "GHSA-8q59-q68h-6hv4"], "details": "x",
         "fixed_in": ["5.4"], "link": "", "withdrawn": None},
        {"id": "OLD", "aliases": [], "details": "x", "fixed_in": [], "withdrawn": "2021-01-01"},
    ]}
    src = PyPIJsonSource(HttpClient(), base_url=f"{base}/pypi", enrich=False)
    ds = DependencySet()
    ds.add(Dependency("pyyaml", "5.3.1", display_name="PyYAML"))
    ds.add(Dependency("private-pkg", "1.0"))
    out, warnings = collect_vulnerabilities(ds, src)
    assert [v.id for v in out["pyyaml"]] == ["GHSA-8q59-q68h-6hv4"]
    assert any("private-pkg" in w for w in warnings)
