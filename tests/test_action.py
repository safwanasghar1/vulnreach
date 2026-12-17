"""The GitHub Action entrypoint against a mock GitHub API: sticky comment create -> update."""

from __future__ import annotations

import json
import shutil
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from vulnreach.github import action
from vulnreach.report.markdown import MARKER

from .conftest import FIXTURES


class GitHub(BaseHTTPRequestHandler):
    comments: list = []
    log: list = []

    def log_message(self, *a):
        pass

    def _json(self, code, body, headers=None):
        data = json.dumps(body).encode()
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):  # noqa: N802
        self.log.append(("GET", self.path, self.headers.get("Authorization")))
        if self.path.startswith("/repos/o/r/issues/7/comments"):
            return self._json(200, self.comments)
        self._json(404, {})

    def do_POST(self):  # noqa: N802
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.log.append(("POST", self.path, None))
        c = {"id": len(self.comments) + 100, "body": body["body"], "html_url": "https://gh/c"}
        self.comments.append(c)
        self._json(201, c)

    def do_PATCH(self):  # noqa: N802
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.log.append(("PATCH", self.path, None))
        cid = int(self.path.rsplit("/", 1)[1])
        for c in self.comments:
            if c["id"] == cid:
                c["body"] = body["body"]
        self._json(200, {"html_url": "https://gh/c"})


@pytest.fixture
def github():
    GitHub.comments = [{"id": 1, "body": "unrelated human comment"}]
    GitHub.log = []
    srv = HTTPServer(("127.0.0.1", 0), GitHub)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}", GitHub
    srv.shutdown()


def test_action_posts_then_updates_sticky_comment(tmp_path, monkeypatch, github):
    api, gh = github
    ws = tmp_path / "ws"
    shutil.copytree(FIXTURES / "demo_app", ws / "svc")
    event = tmp_path / "event.json"
    event.write_text(json.dumps({"pull_request": {"number": 7, "head": {"sha": "abc123"}, "base": {"sha": "def456"}}}))
    out, summary = tmp_path / "out.txt", tmp_path / "summary.md"
    env = {
        "GITHUB_WORKSPACE": str(ws), "GITHUB_EVENT_PATH": str(event), "GITHUB_REPOSITORY": "o/r",
        "GITHUB_API_URL": api, "GITHUB_OUTPUT": str(out), "GITHUB_STEP_SUMMARY": str(summary),
        "INPUT_PATH": "svc", "INPUT_GITHUB-TOKEN": "t0k3n", "INPUT_COMPARE-BASE": "false",
        "INPUT_FAIL-ON": "reachable", "INPUT_ARGS": f"--source osv-local --osv-db {FIXTURES / 'osv'} --resolve never",
    }
    for k, v in env.items():
        monkeypatch.setenv(k, v)

    assert action.main() == 1  # fail-on reachable
    posted = [c for c in gh.comments if MARKER in c["body"]]
    assert len(posted) == 1
    assert "https://github.com/o/r/blob/abc123/svc/app/config.py#L11" in posted[0]["body"]
    assert ("GET", "/repos/o/r/issues/7/comments?per_page=100", "Bearer t0k3n") in gh.log

    outputs = dict(line.split("=", 1) for line in out.read_text().splitlines())
    assert outputs["reachable"] == "7" and outputs["unreachable"] == "3" and outputs["total"] == "12"
    sarif = json.loads((ws / ".vulnreach" / "vulnreach.sarif").read_text())
    uris = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in sarif["runs"][0]["results"]}
    assert "svc/app/config.py" in uris  # SARIF paths are repo-relative
    assert summary.read_text().startswith(MARKER)

    # second run updates in place instead of posting again
    monkeypatch.setenv("INPUT_FAIL-ON", "none")
    assert action.main() == 0
    assert len([c for c in gh.comments if MARKER in c["body"]]) == 1
    assert any(m == "PATCH" for m, *_ in gh.log)


def test_action_on_push_event_skips_comment(tmp_path, monkeypatch, github, capsys):
    api, gh = github
    ws = tmp_path / "ws"
    shutil.copytree(FIXTURES / "demo_app", ws)
    event = tmp_path / "event.json"
    event.write_text(json.dumps({"ref": "refs/heads/main"}))
    for k, v in {"GITHUB_WORKSPACE": str(ws), "GITHUB_EVENT_PATH": str(event), "GITHUB_REPOSITORY": "o/r",
                 "GITHUB_API_URL": api, "INPUT_GITHUB-TOKEN": "t",
                 "INPUT_ARGS": f"--source osv-local --osv-db {FIXTURES / 'osv'} --resolve never"}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    assert action.main() == 0
    assert not any(m in ("POST", "PATCH") for m, *_ in gh.log)
    assert "::warning file=app/config.py,line=11::" in capsys.readouterr().out
