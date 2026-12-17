"""Benchmark vulnreach against real open-source Python repositories.

    python benchmark/run.py                      # all repos in benchmark/repos.toml
    python benchmark/run.py --only microblog     # one repo
    python benchmark/run.py --source pypi        # force an advisory source

Writes benchmark/results.json and benchmark/RESULTS.md (the table used in the README).
Each repo is pinned to a commit so the numbers are reproducible; advisory databases keep growing,
so re-running later will report *more* alerts, not different reachability.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
import tomllib
from collections import Counter
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parent / "src"))

from vulnreach.config import Options  # noqa: E402
from vulnreach.report import summarize  # noqa: E402
from vulnreach.report.json_report import to_dict  # noqa: E402
from vulnreach.scan import run_scan  # noqa: E402


def git(*args: str, cwd: Path | None = None) -> str:
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


def checkout(url: str, ref: str | None, dest: Path) -> str:
    if not (dest / ".git").exists():
        dest.mkdir(parents=True, exist_ok=True)
        git("init", "-q", cwd=dest)
        git("remote", "add", "origin", url, cwd=dest)
    git("fetch", "-q", "--depth", "1", "origin", ref or "HEAD", cwd=dest)
    git("checkout", "-q", "--force", "FETCH_HEAD", cwd=dest)
    return git("rev-parse", "HEAD", cwd=dest)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", action="append", default=[])
    ap.add_argument("--source", default="auto")
    ap.add_argument("--work", type=Path, default=HERE / "work")
    ap.add_argument("--deep", action="store_true", help="also analyse dependency source (pip installs into a temp dir)")
    ap.add_argument("--render-only", action="store_true", help="re-render RESULTS*.md from results*.json")
    args = ap.parse_args()
    if args.render_only:
        for suffix in ("", "-deep"):
            p = HERE / f"results{suffix}.json"
            if p.exists():
                (HERE / f"RESULTS{suffix}.md").write_text(render(json.loads(p.read_text()), suffix))
        print((HERE / "RESULTS.md").read_text())
        return 0

    repos = tomllib.loads((HERE / "repos.toml").read_text())["repo"]
    rows = []
    for spec in repos:
        if args.only and spec["name"] not in args.only:
            continue
        dest = args.work / spec["name"]
        print(f"==> {spec['name']}", flush=True)
        try:
            sha = checkout(spec["url"], spec.get("ref"), dest)
        except subprocess.CalledProcessError as exc:
            print(f"    clone failed: {exc.stderr.strip()[:200]}")
            continue
        root = dest / spec.get("subdir", ".")
        opts = Options(source=args.source, mode=spec.get("mode", "auto"), deep=args.deep, install_deps=args.deep)
        for k, v in spec.get("options", {}).items():
            setattr(opts, k, v)
        t = time.perf_counter()
        res = run_scan(root, opts)
        elapsed = time.perf_counter() - t
        s = summarize(res)
        reasons = Counter(f.reason.value for f in res.findings)
        row = {
            "name": spec["name"], "url": spec["url"], "sha": sha, "kind": spec.get("kind", ""),
            "dependencies": len(res.dependencies.deps), "vulnerable_packages": s["vulnerable_packages"],
            "alerts": s["total_alerts"], "reachable": s["reachable"], "uncertain": s["uncertain"],
            "unreachable": s["unreachable"], "noise_reduction_pct": s["noise_reduction_pct"],
            "entry_points": len(res.entry_points), "mode": res.mode, "modules": res.stats["modules"],
            "functions": res.stats["functions"], "seconds": round(elapsed, 1),
            "analysis_seconds": round(res.stats["timings"]["parse"] + res.stats["timings"]["reachability"], 2),
            "source": res.stats["source"], "reasons": dict(reasons), "warnings": res.warnings,
            "packages_by_status": s["packages_by_status"],
        }
        rows.append(row)
        (HERE / "reports").mkdir(exist_ok=True)
        (HERE / "reports" / f"{spec['name']}{'-deep' if args.deep else ''}.json").write_text(json.dumps(to_dict(res, spec["name"]), indent=2))
        print(f"    {row['alerts']} alerts -> {row['reachable']} reachable / {row['uncertain']} uncertain / "
              f"{row['unreachable']} unreachable ({row['noise_reduction_pct']}%) in {row['seconds']}s", flush=True)

    if not args.only:
        suffix = "-deep" if args.deep else ""
        (HERE / f"results{suffix}.json").write_text(json.dumps(rows, indent=2))
        (HERE / f"RESULTS{suffix}.md").write_text(render(rows, suffix))
    print(render(rows, "-deep" if args.deep else ""))
    return 0


def _pkgs(r: dict, suffix: str) -> dict:
    if "packages_by_status" in r:
        return r["packages_by_status"]
    rep = HERE / "reports" / f"{r['name']}{suffix}.json"
    if rep.exists():
        return json.loads(rep.read_text())["summary"]["packages_by_status"]
    return {"reachable": 0, "uncertain": 0, "unreachable": 0}


def render(rows: list[dict], suffix: str = "") -> str:
    lines = ["| Repository | Type | Deps | Alerts | 🔴 Reachable | 🟡 Uncertain | ⚪ Unreachable | Alert noise "
             "reduction | Vulnerable pkgs (unreachable) | Entry points | Analysis time |",
             "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    tot = Counter()
    for r in rows:
        pk = _pkgs(r, suffix)
        lines.append(f"| [{r['name']}]({r['url']}/tree/{r['sha'][:12]}) | {r['kind']} | {r['dependencies']} | "
                     f"{r['alerts']} | {r['reachable']} | {r['uncertain']} | {r['unreachable']} | "
                     f"**{r['noise_reduction_pct']:.0f}%** | {r['vulnerable_packages']} ({pk['unreachable']}) | "
                     f"{r['entry_points']} | {r['analysis_seconds']:.2f}s |")
        for k in ("alerts", "reachable", "uncertain", "unreachable", "dependencies", "vulnerable_packages"):
            tot[k] += r[k]
        tot["pk_unreachable"] += pk["unreachable"]
    if rows:
        pct = 100 * tot["unreachable"] / tot["alerts"] if tot["alerts"] else 0
        lines.append(f"| **Total** | | {tot['dependencies']} | **{tot['alerts']}** | **{tot['reachable']}** | "
                     f"**{tot['uncertain']}** | **{tot['unreachable']}** | **{pct:.0f}%** | "
                     f"{tot['vulnerable_packages']} ({tot['pk_unreachable']}) | | |")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    sys.exit(main())
