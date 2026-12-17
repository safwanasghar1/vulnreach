"""Report renderers, baseline diffing and the CLI."""

from __future__ import annotations

import json

import pytest

from vulnreach.cli import main
from vulnreach.config import Options
from vulnreach.report.cyclonedx import to_cyclonedx
from vulnreach.report.json_report import to_dict
from vulnreach.report.markdown import MARKER, render_markdown
from vulnreach.report.sarif import to_sarif
from vulnreach.scan import apply_baseline, run_scan

from .conftest import FIXTURES

DEMO = FIXTURES / "demo_app"
OSV = FIXTURES / "osv"


@pytest.fixture(scope="module")
def result():
    return run_scan(DEMO, Options(source="osv-local", osv_db=OSV, resolve="never", cache=False))


def test_markdown_comment(result):
    md = render_markdown(result, link_base="https://github.com/o/r/blob/abc")
    assert md.startswith(MARKER)
    assert "12 alerts → 7 actionable" in md
    assert "#### 🔴 Actionable: reachable" in md and "#### 🟡 Needs review" in md and "#### ⚪ Noise" in md
    assert "yaml.full_load()   ← vulnerable symbol" in md
    assert "[app/config.py:11](https://github.com/o/r/blob/abc/app/config.py#L11)" in md
    assert "upgrade to <b>5.4</b>" in md
    assert len(md) < 65_536


def test_markdown_clean_repo(result):
    from vulnreach.reachability import AnalysisResult

    empty = AnalysisResult([], result.entry_points, [], "app", result.stats, [], result.dependencies)
    assert "No known vulnerabilities" in render_markdown(empty)


def test_sarif(result):
    sarif = to_sarif(result)
    run = sarif["runs"][0]
    assert sarif["version"] == "2.1.0"
    statuses = {r["properties"]["reachability"] for r in run["results"]}
    assert statuses == {"reachable", "uncertain"}  # unreachable excluded by default
    yaml = next(r for r in run["results"] if r["properties"]["package"] == "pyyaml")
    assert yaml["level"] == "error"
    assert yaml["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "app/config.py"
    assert yaml["locations"][0]["physicalLocation"]["region"]["startLine"] == 11
    flow = yaml["codeFlows"][0]["threadFlows"][0]["locations"]
    assert [loc["location"]["physicalLocation"]["artifactLocation"]["uri"] for loc in flow] == \
        ["app/main.py", "app/config.py", "app/config.py"]
    rule = next(r for r in run["tool"]["driver"]["rules"] if r["id"] == "GHSA-8q59-q68h-6hv4")
    assert rule["properties"]["security-severity"] == "9.8"
    assert len(to_sarif(result, include_unreachable=True)["runs"][0]["results"]) == 12
    assert len(run["results"]) == 9


def test_cyclonedx_vex(result):
    bom = to_cyclonedx(result, project_name="demo")
    assert bom["specVersion"] == "1.5"
    states = {(v["affects"][0]["ref"].split("@")[0], v["id"]): v["analysis"] for v in bom["vulnerabilities"]}
    assert states[("pkg:pypi/pyyaml", "GHSA-8q59-q68h-6hv4")]["state"] == "exploitable"
    pillow = states[("pkg:pypi/pillow", "GHSA-3f63-hfp8-52jq")]
    assert (pillow["state"], pillow["justification"]) == ("not_affected", "code_not_reachable")
    assert states[("pkg:pypi/babel", "GHSA-h4m5-qpfp-3mpv")]["justification"] == "code_not_present"
    assert states[("pkg:pypi/lxml", "GHSA-wrxv-2j5q-m38w")]["state"] == "in_triage"
    assert any(d["dependsOn"] for d in bom["dependencies"])


def test_json_roundtrip_and_baseline(result):
    report = to_dict(result, str(DEMO))
    assert report["summary"]["total_alerts"] == 12
    assert report["findings"][0]["status"] == "reachable"
    json.dumps(report)  # serialisable
    # pretend the base branch already had everything except pyyaml
    base = json.loads(json.dumps(report))
    base["findings"] = [f for f in base["findings"] if f["package"] != "pyyaml"]
    fresh = run_scan(DEMO, Options(source="osv-local", osv_db=OSV, resolve="never", cache=False))
    apply_baseline(fresh.findings, base)
    marks = {f.dependency.name: f.baseline for f in fresh.findings}
    assert marks["pyyaml"] == "new" and marks["requests"] == "existing"
    from vulnreach.report import summarize
    assert summarize(fresh)["new_in_pr"] == 1
    assert "🆕" in render_markdown(fresh)


def test_cli_formats_and_fail_policy(tmp_path, capsys):
    base = [str(DEMO), "--source", "osv-local", "--osv-db", str(OSV), "--resolve", "never", "--no-cache"]
    assert main([*base, "--format", "json", "-o", str(tmp_path / "r.json"),
                 "--sarif-out", str(tmp_path / "r.sarif"), "--vex-out", str(tmp_path / "r.cdx.json"),
                 "--markdown-out", str(tmp_path / "r.md")]) == 0
    for name in ("r.json", "r.sarif", "r.cdx.json", "r.md"):
        assert (tmp_path / name).stat().st_size > 100
    assert main([*base, "--fail-on", "reachable"]) == 1
    assert main([*base, "--fail-on", "reachable", "--fail-min-severity", "critical"]) == 1  # UNKNOWN counts
    assert main([*base, "--fail-on", "reachable", "--ignore", "GHSA-8q59-q68h-6hv4",
                 "--ignore", "GHSA-j8r2-6x86-q33q", "--ignore", "GHSA-v845-jxx5-vc9f", "--ignore",
                 "GHSA-jjg7-2v4v-x38h", "--ignore", "GHSA-hrfv-mqp8-q5rw", "--ignore", "GHSA-w3h3-4rj7-4ph4",
                 "--ignore", "GHSA-g3rq-g295-4j3m"]) == 0
    assert main([*base, "--baseline", str(tmp_path / "r.json"), "--fail-on", "any", "--fail-new-only"]) == 0
    capsys.readouterr()
    assert main([*base, "--no-color"]) == 0
    out = capsys.readouterr().out
    assert "12 alerts → 7 reachable, 2 uncertain, 3 unreachable" in out


def test_cli_paths_and_graph(tmp_path, capsys):
    assert main(["paths", str(DEMO), "pyyaml"]) == 0
    out = capsys.readouterr().out
    assert "app/config.py:_parse() -> yaml.full_load()" in out
    for ext in ("json", "dot", "cypher"):
        assert main(["graph", str(DEMO), "-o", str(tmp_path / f"g.{ext}")]) == 0
    g = json.loads((tmp_path / "g.json").read_text())
    assert any(n["id"] == "ext:yaml.full_load" for n in g["nodes"])
    assert "MERGE" in (tmp_path / "g.cypher").read_text()
    assert "digraph" in (tmp_path / "g.dot").read_text()


def test_project_config_file(make_repo, capsys):
    root = make_repo({
        "jobs.py": "import yaml\ndef nightly():\n    yaml.full_load('x')\n",
        "app.py": "if __name__ == '__main__':\n    pass\n",
        "requirements.txt": "pyyaml==5.3.1\n",
        ".vulnreach.toml": '[tool.vulnreach]\nentry_points = ["jobs:nightly"]\n',
    })
    code = main([str(root), "--source", "osv-local", "--osv-db", str(OSV), "--resolve", "never",
                 "--fail-on", "reachable"])
    assert code == 1
    assert "[REACHABLE  ] pyyaml==5.3.1" in capsys.readouterr().out
