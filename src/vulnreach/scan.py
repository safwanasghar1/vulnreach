"""End-to-end pipeline: dependencies -> advisories -> call graph -> reachability -> findings."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from .analysis.callgraph import Program
from .analysis.deploy import scan_deployment
from .analysis.entrypoints import EntryPoint, detect_entry_points
from .analysis.modules import DEFAULT_EXCLUDES, STDLIB, ModuleIndex
from .config import Options
from .deps import collect_dependencies
from .deps.imports import ImportNameMap, infer_from_imports
from .models import DependencySet, Finding, Status
from .reachability import AnalysisResult, ReachabilityEngine
from .vulns import collect_vulnerabilities, make_source


def _site_packages_of(python: str) -> list[Path]:
    code = "import site, json, sys; print(json.dumps(site.getsitepackages() + [site.getusersitepackages()]))"
    try:
        out = subprocess.run([python, "-c", code], capture_output=True, text=True, timeout=60, check=True).stdout
        return [Path(p) for p in json.loads(out) if Path(p).is_dir()]
    except Exception:  # noqa: BLE001
        return []


def install_into_target(ds: DependencySet, target: Path, include_dev: bool = False) -> list[str]:
    """pip install the pinned dependency set into *target* (no resolution) so --deep can read sources."""
    pins = [f"{d.display_name or d.name}=={d.version}" for d in ds.deps.values()
            if d.version and (include_dev or not d.dev)]
    if not pins:
        return []
    req = target / "_vulnreach_requirements.txt"
    target.mkdir(parents=True, exist_ok=True)
    req.write_text("\n".join(pins) + "\n")
    proc = subprocess.run([sys.executable, "-m", "pip", "install", "--quiet", "--disable-pip-version-check",
                           "--no-deps", "--no-compile", "--target", str(target), "-r", str(req)],
                          capture_output=True, text=True, timeout=1800)
    if proc.returncode != 0:
        # retry one by one so a single unbuildable sdist does not sink the whole deep analysis
        failed = []
        for pin in pins:
            p = subprocess.run([sys.executable, "-m", "pip", "install", "--quiet", "--disable-pip-version-check",
                                "--no-deps", "--no-compile", "--target", str(target), pin],
                               capture_output=True, text=True, timeout=600)
            if p.returncode != 0:
                failed.append(pin)
        return [f"--install-deps: could not install {', '.join(failed)}"] if failed else []
    return []


def run_scan(root: Path, opts: Options, *, vulns_override: dict | None = None,
             deps_override: DependencySet | None = None) -> AnalysisResult:
    root = root.resolve()
    timings: dict[str, float] = {}
    t0 = time.perf_counter()
    warnings: list[str] = []

    # 1. dependencies
    source_name = "provided"
    if deps_override is not None:
        ds, meta_scripts = deps_override, {}
    else:
        ds, meta = collect_dependencies(root, resolve=opts.resolve, include_dev=opts.include_dev,
                                        requirement_files=opts.requirement_files or None)
        meta_scripts = meta.console_scripts
    warnings.extend(ds.warnings)
    timings["dependencies"] = time.perf_counter() - t0

    # 2. advisories
    t = time.perf_counter()
    if vulns_override is not None:
        vulns = vulns_override
    else:
        source = make_source(opts.source, osv_db=opts.osv_db, cache=opts.cache, osv_url=opts.osv_url,
                             pypi_url=opts.pypi_url)
        vulns, vw = collect_vulnerabilities(ds, source, include_dev=True, config_symbols=opts.symbols,
                                            use_curated_symbols=opts.curated_symbols, ignore_ids=set(opts.ignore),
                                            github_token=opts.github_token)
        warnings.extend(vw)
        source_name = getattr(source, "name", opts.source)
    timings["advisories"] = time.perf_counter() - t

    # 3. import names for every dependency
    tmpdir = None
    site_packages = list(opts.site_packages)
    if opts.deep and opts.install_deps:
        tmpdir = tempfile.TemporaryDirectory(prefix="vulnreach-site-")
        warnings.extend(install_into_target(ds, Path(tmpdir.name), opts.include_dev))
        site_packages.append(Path(tmpdir.name))
    if opts.python:
        site_packages.extend(_site_packages_of(opts.python))
    if opts.deep and not site_packages:
        site_packages.extend(_site_packages_of(sys.executable))
        warnings.append("--deep without --site-packages/--python/--install-deps: using this interpreter's "
                        "site-packages, which may not match the project's environment")
    names = ImportNameMap(site_packages or None, None)
    import_map = {k: v for k, v in names.build_reverse(list(ds.deps)).items() if k.split(".")[0] not in STDLIB}
    watch = {k.split(".")[0] for k in import_map}

    # 4. call graph
    t = time.perf_counter()
    index = ModuleIndex(root, exclude=[*DEFAULT_EXCLUDES, *opts.exclude], include_tests=opts.include_tests,
                        site_packages=site_packages if opts.deep else None,
                        deep_packages=watch if opts.deep else None)
    program = Program(index, watch_names=watch, cha=opts.heuristics)
    program.load_repo()
    # imports that no name rule recognised: match them to dependencies by name tokens
    imported = set()
    repo_tops = index.top_level_names()
    for sc in list(program.scopes.values()):
        if program.infos[sc.module].library:
            continue
        for imp in sc.imports:
            top = imp.module.split(".")[0]
            if top and top not in STDLIB and top not in repo_tops:
                imported.add(imp.module)
    inferred = infer_from_imports(imported, list(ds.deps), import_map)
    import_map.update(inferred)
    program.watch_names |= {k.split(".")[0] for k in inferred}
    timings["parse"] = time.perf_counter() - t

    # 5. entry points
    t = time.perf_counter()
    deploy = scan_deployment(root)
    prod, tests, mode = detect_entry_points(program, console_scripts=meta_scripts, deploy=deploy, mode=opts.mode)
    for spec in opts.entry:
        mod, _, attr = spec.partition(":")
        res = program.module(mod)
        if res is None:
            warnings.append(f"--entry {spec}: module not found")
            continue
        node = f"{res.name}:<module>"
        if attr:
            targets = [t for t in program.module_attr(res.name, attr.split(".")[0]) if t[0] in ("node", "class")]
            for part in attr.split(".")[1:]:
                targets = [x for t in targets for x in program._attr(t, part) if x[0] in ("node", "class")]
            node = targets[0][1] if targets else node
        f, ln = program.location(node)
        prod.append(EntryPoint(node, "configured", spec, f, ln))
    if not prod:
        warnings.append("no entry points detected; every alert will look unreachable. Use --entry or --mode library")

    # 6. reachability
    engine = ReachabilityEngine(program, prod, tests, ds, import_map, deploy=deploy,
                                strict_dynamic=opts.strict_dynamic, deep=opts.deep)
    findings = engine.classify(vulns)
    timings["reachability"] = time.perf_counter() - t
    timings["total"] = time.perf_counter() - t0

    if program.parse_errors:
        warnings.append(f"{len(program.parse_errors)} file(s) could not be parsed (Python 2 or syntax errors): "
                        + ", ".join(sorted(program.parse_errors)[:5]))
    repo_scopes = [s for s in program.scopes.values() if not program.infos[s.module].library]
    stats = {
        "modules": sum(1 for i in program.infos.values() if not i.library),
        "library_modules": sum(1 for i in program.infos.values() if i.library),
        "functions": sum(1 for s in repo_scopes if s.kind == "function"),
        "classes": sum(1 for c in program.classes.values() if not program.infos[c.module].library),
        "nodes_reached": len(engine.full.parent),
        "edges_computed": sum(len(v) for v in program._edges_memo.values()),
        "dependencies": len(ds.deps),
        "vulnerable_dependencies": len(vulns),
        "parse_errors": len(program.parse_errors),
        "timings": {k: round(v, 3) for k, v in timings.items()},
        "source": source_name,
        "deploy_files": deploy.files_scanned,
        "dependency_graph": ds.has_graph,
    }
    if tmpdir is not None:
        tmpdir.cleanup()
    return AnalysisResult(findings=findings, entry_points=prod, test_entry_points=tests, mode=mode, stats=stats,
                          warnings=warnings, dependencies=ds, deploy=deploy)


def apply_baseline(findings: list[Finding], baseline: dict) -> None:
    """Mark findings as new vs. pre-existing using a previous JSON report (e.g. from the base branch)."""
    prev = {}
    for f in baseline.get("findings", []):
        prev[f"{f['package']}::{f['id']}"] = f["status"]
        for alias in f.get("aliases", []):
            prev[f"{f['package']}::{alias}"] = f["status"]
    for f in findings:
        old = prev.get(f.key) or next((prev.get(f"{f.dependency.name}::{a}") for a in f.vuln.aliases
                                       if f"{f.dependency.name}::{a}" in prev), None)
        if old is None:
            f.baseline = "new"
        elif old != f.status.value and f.status == Status.REACHABLE:
            f.baseline = "newly_reachable"
        else:
            f.baseline = "existing"
