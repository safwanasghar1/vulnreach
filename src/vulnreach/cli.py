"""Command-line interface.

    vulnreach scan [PATH]            triage a repository (default command)
    vulnreach graph [PATH] -o g.dot  export the reachable call graph (json / dot / cypher)
    vulnreach paths [PATH] PACKAGE   print every entry-point path into one package
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .config import Options, load_project_config
from .models import Status
from .vulns.cvss import SEVERITY_RANK

FORMATS = ("text", "json", "markdown", "sarif", "cyclonedx")


def _add_common(p: argparse.ArgumentParser) -> None:
    p.add_argument("path", nargs="?", default=".", help="repository root (default: .)")
    g = p.add_argument_group("analysis")
    g.add_argument("--mode", choices=("auto", "app", "library"), help="entry-point strategy (default: auto)")
    g.add_argument("--entry", action="append", default=[], metavar="MOD[:FUNC]", help="extra entry point (repeatable)")
    g.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="exclude paths (repeatable)")
    g.add_argument("--no-tests", action="store_true", help="do not analyse test files at all")
    g.add_argument("--deep", action="store_true", help="also analyse installed dependency source code")
    g.add_argument("--site-packages", action="append", default=[], type=Path, metavar="DIR",
                   help="site-packages directory for --deep and import-name metadata")
    g.add_argument("--python", metavar="EXE", help="interpreter whose site-packages to use")
    g.add_argument("--install-deps", action="store_true", help="with --deep: pip install pinned deps into a temp dir")
    g.add_argument("--strict-dynamic", action="store_true",
                   help="any reachable dynamic import makes every unreachable alert 'uncertain'")
    g.add_argument("--no-heuristics", action="store_true", help="disable name-based unknown-receiver edges")


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="vulnreach", description="Reachability-aware vulnerability triage for Python.")
    ap.add_argument("--version", action="version", version=f"vulnreach {__version__}")
    sub = ap.add_subparsers(dest="command")

    s = sub.add_parser("scan", help="scan a repository")
    _add_common(s)
    d = s.add_argument_group("dependencies & advisories")
    d.add_argument("--source", choices=("auto", "osv", "pypi", "pip-audit", "osv-local"),
                   help="advisory source (default: auto = OSV API, falling back to PyPI JSON)")
    d.add_argument("--osv-db", type=Path, help="offline OSV export (directory of JSON or all.zip)")
    d.add_argument("--requirements", "-r", action="append", default=[], type=Path, help="explicit requirements file(s)")
    d.add_argument("--resolve", choices=("auto", "always", "never"), help="use pip's resolver for versions/graph")
    d.add_argument("--include-dev", action="store_true", help="treat dev dependencies like runtime ones")
    d.add_argument("--ignore", action="append", default=[], metavar="ID", help="suppress an advisory id (repeatable)")
    d.add_argument("--no-cache", action="store_true", help="do not use the on-disk advisory cache")
    d.add_argument("--no-curated-symbols", action="store_true", help="disable built-in vulnerable-function data")
    o = s.add_argument_group("output")
    o.add_argument("--format", "-f", choices=FORMATS, default="text")
    o.add_argument("--output", "-o", type=Path, help="write the --format output to a file")
    o.add_argument("--json-out", type=Path)
    o.add_argument("--markdown-out", type=Path)
    o.add_argument("--sarif-out", type=Path)
    o.add_argument("--vex-out", type=Path, help="CycloneDX 1.5 SBOM + VEX")
    o.add_argument("--sarif-include-unreachable", action="store_true")
    o.add_argument("--link-base", help="URL prefix for file links in markdown (e.g. https://github.com/o/r/blob/SHA)")
    o.add_argument("--baseline", type=Path, help="previous JSON report; marks findings new vs existing")
    o.add_argument("-v", "--verbose", action="store_true", help="show unreachable alerts in text output")
    o.add_argument("--no-color", action="store_true")
    pol = s.add_argument_group("policy")
    pol.add_argument("--fail-on", choices=("none", "reachable", "uncertain", "any"), default="none",
                     help="exit 1 when findings at or above this status exist")
    pol.add_argument("--fail-min-severity", choices=("low", "moderate", "high", "critical"), default=None,
                     help="only count findings at or above this severity for --fail-on")
    pol.add_argument("--fail-new-only", action="store_true", help="with --baseline: only new findings fail")

    g = sub.add_parser("graph", help="export the reachable call graph")
    _add_common(g)
    g.add_argument("--output", "-o", type=Path, required=True, help="*.json, *.dot or *.cypher")

    pth = sub.add_parser("paths", help="show entry-point paths into a package")
    _add_common(pth)
    pth.add_argument("package", help="distribution or import name, e.g. pyyaml or yaml")
    return ap


def _options(args: argparse.Namespace, root: Path) -> Options:
    opts = Options()
    opts.merge_file_config(load_project_config(root))
    if getattr(args, "mode", None):
        opts.mode = args.mode
    opts.entry += args.entry
    opts.exclude += args.exclude
    opts.include_tests = not args.no_tests
    opts.deep = opts.deep or args.deep
    opts.site_packages += args.site_packages
    opts.python = args.python or opts.python
    opts.install_deps = opts.install_deps or args.install_deps
    opts.strict_dynamic = opts.strict_dynamic or args.strict_dynamic
    opts.heuristics = opts.heuristics and not args.no_heuristics
    for name in ("source", "osv_db", "resolve"):
        if getattr(args, name, None):
            setattr(opts, name, getattr(args, name))
    if getattr(args, "include_dev", False):
        opts.include_dev = True
    opts.ignore += getattr(args, "ignore", [])
    if getattr(args, "no_cache", False):
        opts.cache = False
    if getattr(args, "no_curated_symbols", False):
        opts.curated_symbols = False
    opts.requirement_files += getattr(args, "requirements", [])
    opts.github_token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    opts.osv_url = os.environ.get("VULNREACH_OSV_URL")
    opts.pypi_url = os.environ.get("VULNREACH_PYPI_URL")
    return opts


def _should_fail(result, args) -> bool:
    if args.fail_on == "none":
        return False
    allowed = {"reachable": {Status.REACHABLE}, "uncertain": {Status.REACHABLE, Status.UNCERTAIN},
               "any": set(Status)}[args.fail_on]
    min_rank = SEVERITY_RANK.get(args.fail_min_severity.upper(), -1) if args.fail_min_severity else -99
    for f in result.findings:
        if f.status not in allowed:
            continue
        if args.fail_new_only and f.baseline not in ("new", "newly_reachable"):
            continue
        # UNKNOWN severity is never silently ignored by a severity threshold
        if f.vuln.severity not in (None, "UNKNOWN") and SEVERITY_RANK.get(f.vuln.severity, -1) < min_rank:
            continue
        return True
    return False


def cmd_scan(args) -> int:
    from .report.console import render_console
    from .report.cyclonedx import to_cyclonedx
    from .report.json_report import to_dict
    from .report.markdown import render_markdown
    from .report.sarif import to_sarif
    from .scan import apply_baseline, run_scan

    root = Path(args.path).resolve()
    if not root.is_dir():
        print(f"vulnreach: {root} is not a directory", file=sys.stderr)
        return 2
    opts = _options(args, root)
    result = run_scan(root, opts)
    if args.baseline and args.baseline.is_file():
        apply_baseline(result.findings, json.loads(args.baseline.read_text()))

    renderers = {
        "json": lambda: json.dumps(to_dict(result, str(root)), indent=2),
        "markdown": lambda: render_markdown(result, link_base=args.link_base),
        "sarif": lambda: json.dumps(to_sarif(result, include_unreachable=args.sarif_include_unreachable), indent=2),
        "cyclonedx": lambda: json.dumps(to_cyclonedx(result, project_name=root.name), indent=2),
        "text": lambda: render_console(result, color=False if args.no_color or args.output else None,
                                       verbose=args.verbose),
    }
    text = renderers[args.format]()
    if args.output:
        args.output.write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    for path, fmt in ((args.json_out, "json"), (args.markdown_out, "markdown"), (args.sarif_out, "sarif"),
                      (args.vex_out, "cyclonedx")):
        if path:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(renderers[fmt]() + "\n", encoding="utf-8")
    return 1 if _should_fail(result, args) else 0


def _program_and_entries(args):
    from .analysis.callgraph import Program
    from .analysis.deploy import scan_deployment
    from .analysis.entrypoints import detect_entry_points
    from .analysis.modules import DEFAULT_EXCLUDES, ModuleIndex
    from .deps import collect_dependencies

    root = Path(args.path).resolve()
    opts = _options(args, root)
    _ds, meta = collect_dependencies(root, resolve="never")
    index = ModuleIndex(root, exclude=[*DEFAULT_EXCLUDES, *opts.exclude], include_tests=opts.include_tests,
                        site_packages=opts.site_packages if opts.deep else None)
    program = Program(index, cha=opts.heuristics)
    program.load_repo()
    prod, _tests, _mode = detect_entry_points(program, console_scripts=meta.console_scripts,
                                              deploy=scan_deployment(root), mode=opts.mode)
    return program, prod


def cmd_graph(args) -> int:
    from .analysis.export import to_cypher, to_dot, to_json

    program, prod = _program_and_entries(args)
    suffix = args.output.suffix.lower()
    fn = {".json": to_json, ".dot": to_dot, ".gv": to_dot, ".cypher": to_cypher, ".cql": to_cypher}.get(suffix)
    if fn is None:
        print("vulnreach: --output must end in .json, .dot or .cypher", file=sys.stderr)
        return 2
    args.output.write_text(fn(program, prod), encoding="utf-8")
    print(f"wrote {args.output} ({len(prod)} entry points)")
    return 0


def cmd_paths(args) -> int:
    from .deps.imports import guess_import_names
    from .models import normalize_name
    from .reachability import bfs

    program, prod = _program_and_entries(args)
    names = guess_import_names(args.package) | {args.package}
    res = bfs(program, [e.node for e in prod])
    hits = [(ext, src) for ext, (src, _e) in res.ext_use.items()
            if ext[4:].split(".")[0] in names or normalize_name(ext[4:].split(".")[0]) == normalize_name(args.package)]
    if not hits:
        print(f"no reachable use of {args.package} from {len(prod)} entry points")
        return 0
    for ext, src in sorted(hits):
        chain = []
        cur = src
        while cur is not None:
            chain.append(program.display(cur))
            p = res.parent.get(cur)
            cur = p[0] if p else None
        print(" -> ".join([*reversed(chain), ext[4:] + "()"]))
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or (argv[0] not in ("scan", "graph", "paths", "-h", "--help", "--version")):
        argv.insert(0, "scan")
    args = _build_parser().parse_args(argv)
    handlers = {"scan": cmd_scan, "graph": cmd_graph, "paths": cmd_paths}
    try:
        return handlers[args.command](args)
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
