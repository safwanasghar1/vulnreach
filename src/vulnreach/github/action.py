"""GitHub Action entrypoint.

Runs inside the Docker action (see action.yml). Scans the PR head, optionally scans the PR base to
mark findings as new, posts/updates one sticky PR comment, writes the job summary, SARIF/JSON/VEX
artifacts and step outputs, then applies the fail-on policy.
"""

from __future__ import annotations

import json
import os
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

from ..cli import _build_parser, _options, _should_fail
from ..models import Status
from ..report.cyclonedx import to_cyclonedx
from ..report.json_report import summarize, to_dict
from ..report.markdown import render_markdown
from ..report.sarif import to_sarif
from ..scan import apply_baseline, run_scan
from .api import GitHubClient, GitHubError


def _input(name: str, default: str = "") -> str:
    for key in (f"INPUT_{name.upper()}", f"INPUT_{name.upper().replace('-', '_')}"):
        if key in os.environ:
            return os.environ[key].strip()
    return default


def _bool(name: str, default: bool) -> bool:
    v = _input(name, str(default)).lower()
    return v in ("1", "true", "yes", "on")


def _lines(name: str) -> list[str]:
    raw = _input(name)
    return [x.strip() for x in raw.replace(",", "\n").splitlines() if x.strip()]


def annotate(level: str, msg: str) -> None:
    print(f"::{level}::{msg.replace(chr(10), ' ')}", flush=True)


def _set_output(name: str, value) -> None:
    path = os.environ.get("GITHUB_OUTPUT")
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(f"{name}={value}\n")


def _git(*args: str, cwd: Path) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True)


def _scan_base(root: Path, base_sha: str, argv: list[str]) -> dict | None:
    """Scan the PR base commit in a temporary worktree; returns its JSON report or None."""
    _git("config", "--global", "--add", "safe.directory", "*", cwd=root)
    if _git("cat-file", "-e", f"{base_sha}^{{commit}}", cwd=root).returncode != 0:
        fetched = _git("fetch", "--no-tags", "--depth=1", "origin", base_sha, cwd=root)
        if fetched.returncode != 0:
            annotate("notice", f"vulnreach: could not fetch base commit {base_sha[:12]}; skipping new/existing diff")
            return None
    tmp = Path(tempfile.mkdtemp(prefix="vulnreach-base-"))
    wt = tmp / "base"
    if _git("worktree", "add", "--detach", str(wt), base_sha, cwd=root).returncode != 0:
        return None
    try:
        rel = Path(_input("path", ".") or ".")
        args = _build_parser().parse_args(["scan", str(wt / rel), *argv])
        res = run_scan(wt / rel, _options(args, wt / rel))
        return to_dict(res)
    except Exception as exc:  # noqa: BLE001
        annotate("notice", f"vulnreach: base scan failed ({exc}); skipping new/existing diff")
        return None
    finally:
        _git("worktree", "remove", "--force", str(wt), cwd=root)


def main() -> int:
    workspace = Path(os.environ.get("GITHUB_WORKSPACE", "."))
    root = (workspace / (_input("path", ".") or ".")).resolve()
    out_dir = workspace / (_input("output-dir", ".vulnreach") or ".vulnreach")
    out_dir.mkdir(parents=True, exist_ok=True)

    argv: list[str] = []
    for flag, name in (("--source", "source"), ("--mode", "mode"), ("--fail-on", "fail-on"),
                       ("--fail-min-severity", "fail-min-severity"), ("--resolve", "resolve")):
        if _input(name):
            argv += [flag, _input(name)]
    for e in _lines("entry"):
        argv += ["--entry", e]
    for e in _lines("exclude"):
        argv += ["--exclude", e]
    for e in _lines("ignore"):
        argv += ["--ignore", e]
    if _bool("deep", False):
        argv += ["--deep", "--install-deps"]
    if _bool("include-dev", False):
        argv.append("--include-dev")
    if _bool("fail-new-only", False):
        argv.append("--fail-new-only")
    argv += shlex.split(_input("args"))

    event = {}
    if os.environ.get("GITHUB_EVENT_PATH") and Path(os.environ["GITHUB_EVENT_PATH"]).is_file():
        event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())
    pr = event.get("pull_request") or {}
    number = pr.get("number") or (event.get("issue", {}).get("number") if event.get("issue", {}).get("pull_request") else None)
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    head_sha = (pr.get("head") or {}).get("sha") or os.environ.get("GITHUB_SHA", "")
    base_sha = (pr.get("base") or {}).get("sha")
    server = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
    token = _input("github-token") or os.environ.get("GITHUB_TOKEN", "")
    if token:
        os.environ.setdefault("GITHUB_TOKEN", token)  # enables GitHub Advisory enrichment

    args = _build_parser().parse_args(["scan", str(root), *argv])
    opts = _options(args, root)
    print(f"vulnreach: scanning {root}", flush=True)
    result = run_scan(root, opts)

    if base_sha and _bool("compare-base", True):
        print(f"vulnreach: scanning base {base_sha[:12]} for new/existing diff", flush=True)
        baseline = _scan_base(workspace, base_sha, argv)
        if baseline:
            apply_baseline(result.findings, baseline)

    link_base = f"{server}/{repo}/blob/{head_sha}" if repo and head_sha else None
    if link_base and root != workspace.resolve():
        link_base += "/" + str(root.relative_to(workspace.resolve()))
    md = render_markdown(result, link_base=link_base)
    report = to_dict(result, str(root))
    files = {
        "json": out_dir / "vulnreach.json", "markdown": out_dir / "vulnreach.md",
        "sarif": out_dir / "vulnreach.sarif", "vex": out_dir / "vulnreach.cdx.json",
    }
    files["json"].write_text(json.dumps(report, indent=2))
    files["markdown"].write_text(md)
    sarif = to_sarif(result)
    if root != workspace.resolve():  # SARIF paths must be relative to the repository root
        prefix = str(root.relative_to(workspace.resolve())).rstrip("/") + "/"
        for r in sarif["runs"][0]["results"]:
            for loc in r["locations"]:
                al = loc["physicalLocation"]["artifactLocation"]
                al["uri"] = prefix + al["uri"]
    files["sarif"].write_text(json.dumps(sarif, indent=2))
    files["vex"].write_text(json.dumps(to_cyclonedx(result, project_name=repo or root.name), indent=2))

    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as fh:
            fh.write(md + "\n")

    s = summarize(result)
    for k in ("reachable", "uncertain", "unreachable"):
        _set_output(k, s[k])
    _set_output("total", s["total_alerts"])
    _set_output("noise-reduction", s["noise_reduction_pct"])
    _set_output("new", s["new_in_pr"])
    for k, p in files.items():
        _set_output(f"{k}-file", p)

    rel_prefix = "" if root == workspace.resolve() else str(root.relative_to(workspace.resolve())) + "/"
    for f in result.findings[:50]:
        if f.status == Status.REACHABLE:
            step = next((p for p in reversed(f.path) if p.file and p.line), None)
            loc = f" file={rel_prefix}{step.file},line={step.line}" if step else ""
            print(f"::warning{loc}::{f.dependency.label} {f.vuln.display_id} is reachable: "
                  f"{f.explanation}".replace("\n", " "), flush=True)

    comment_mode = _input("comment", "update").lower()
    if number and comment_mode in ("update", "new") and token:
        skip_clean = not _bool("comment-on-clean", True) and s["total_alerts"] == 0
        if not skip_clean:
            try:
                action, url = GitHubClient(token).upsert_comment(repo, int(number), md, mode=comment_mode)
                print(f"vulnreach: {action} PR comment {url}", flush=True)
            except GitHubError as exc:
                hint = (" (pull requests from forks get a read-only token; use the job summary or a "
                        "workflow_run follow-up job to comment)") if exc.status in (403, 404) else ""
                annotate("warning", f"vulnreach: could not post PR comment: {exc}{hint}")
    elif not number:
        print("vulnreach: not a pull_request event; skipping PR comment", flush=True)

    print(f"vulnreach: {s['total_alerts']} alerts -> {s['reachable']} reachable, {s['uncertain']} uncertain, "
          f"{s['unreachable']} unreachable ({s['noise_reduction_pct']}% noise reduction)", flush=True)
    if _should_fail(result, args):
        annotate("error", f"vulnreach: failing because of --fail-on {args.fail_on}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
