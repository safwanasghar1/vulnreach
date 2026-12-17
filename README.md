# vulnreach

**Reachability-aware vulnerability triage for Python.** `vulnreach` finds known vulnerabilities in your direct and transitive dependencies (OSV / PyPI / GitHub Advisory data), builds a static call graph of your repository, and tells you which alerts can actually be reached from your application's entry points. It shows the exact execution path for each reachable alert.

It runs as a CLI and as a Docker GitHub Action that keeps **one sticky comment** on every pull request, split into three sections:

- 🔴 **Actionable (reachable):** there is a static path from an entry point to the vulnerable package or function. The comment shows the call chain and the call-site line.
- 🟡 **Needs review (uncertain):** dynamic features such as `getattr`, `importlib`, string-based plugin registries or optional framework integrations keep static analysis from deciding.
- ⚪ **Noise (unreachable):** the package is installed but never imported, used only in dead code or tests, or used without touching the vulnerable API.

> **Benchmark:** across 9 real open-source Python apps (692 alerts in 1,251 dependencies), `vulnreach` moved **123 alerts (18%) to unreachable**, flagged 20 for review, and attached an execution path to each of the 549 reachable ones. On the apps that depend on more than they use, the reduction reaches **45–62%** (dvga, lemur). [Details ↓](#benchmark)

```text
[REACHABLE  ] pyyaml==5.3.1   GHSA-8q59-q68h-6hv4   CRITICAL
    Reachable from http route `@app.route`: 3 hop(s) to vulnerable symbol `yaml.full_load`.
    app/main.py:upload_config()  (app/main.py:14)
       └─ app/config.py:load_config()  (app/config.py:7)
          └─ app/config.py:_parse()  (app/config.py:11)
             └─ yaml.full_load()
```

See [`examples/demo-pr-comment.md`](examples/demo-pr-comment.md) for a full PR comment generated from the bundled demo service.

---

## Contents

- [Benchmark](#benchmark)
- [Architecture](#architecture)
- [Quick start (CLI)](#quick-start-cli)
- [GitHub Action](#github-action)
- [How it works](#how-it-works)
- [Classification reference](#classification-reference)
- [Configuration](#configuration)
- [Limitations](#limitations)
- [Development](#development)
- [Roadmap](#roadmap)

---

## Benchmark

Each repository was scanned at the pinned commit linked in the table, with advisories as of 2026-12-17, using `python benchmark/run.py`. The source was PyPI JSON, because the OSV API was not reachable from the benchmark machine; both serve the same OSV records. Analysis time counts parsing, call-graph construction and reachability only. Network lookups are excluded.

| Repository | Type | Deps | Alerts | 🔴 Reachable | 🟡 Uncertain | ⚪ Unreachable | Alert noise reduction | Vulnerable pkgs (unreachable) | Entry points | Analysis time |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| [pygoat](https://github.com/adeyosemanputra/pygoat/tree/2aa4cc14f251) | Django (OWASP training app) | 45 | 187 | 169 | 3 | 15 | **8%** | 15 (4) | 286 | 0.14s |
| [netbox](https://github.com/netbox-community/netbox/tree/4e489996e358) | Django app (large) | 131 | 1 | 1 | 0 | 0 | **0%** | 1 (0) | 591 | 7.75s |
| [dvga](https://github.com/dolevf/Damn-Vulnerable-GraphQL-Application/tree/a961308c02d1) | Flask + Graphene | 46 | 56 | 29 | 2 | 25 | **45%** | 13 (8) | 19 | 0.04s |
| [microblog](https://github.com/miguelgrinberg/microblog/tree/a975ef648643) | Flask app | 55 | 59 | 50 | 6 | 3 | **5%** | 17 (2) | 39 | 0.04s |
| [redash](https://github.com/getredash/redash/tree/4b6a2fad4c30) | Flask app (large) | 245 | 82 | 82 | 0 | 0 | **0%** | 20 (0) | 92 | 0.77s |
| [ctfd](https://github.com/CTFd/CTFd/tree/0cead44aa696) | Flask app | 96 | 12 | 10 | 1 | 1 | **8%** | 5 (1) | 243 | 1.01s |
| [lemur](https://github.com/Netflix/lemur/tree/3a3c2c201d42) | Flask app (certificates) | 242 | 99 | 38 | 0 | 61 | **62%** | 15 (7) | 97 | 0.70s |
| [taiga-back](https://github.com/taigaio/taiga-back/tree/ac6755fa83cb) | Django REST app | 108 | 132 | 108 | 8 | 16 | **12%** | 18 (5) | 448 | 2.30s |
| [kitsune](https://github.com/mozilla/kitsune/tree/b17e2457a9e6) | Django app (large) | 283 | 64 | 62 | 0 | 2 | **3%** | 3 (1) | 587 | 4.08s |
| **Total** | | 1251 | **692** | **549** | **20** | **123** | **18%** | 107 (28) | | |

**What the numbers say**

- **The noise is real but uneven.** A larger dependency set with less of it exercised means more noise to filter. Lemur pulls in 242 packages, and 7 of its 15 vulnerable packages are never reached in production: `filelock` and `virtualenv` come only through dev tooling, `python-jose` and `ecdsa` only through tests. Those 7 packages carry 61 alerts that a plain SCA scanner would put in front of a reviewer.
- **Package-level advisories are the ceiling.** Only 7 of the 692 advisories carried function-level data. Three packages account for 58% of all "reachable" alerts: Pillow (181), PyJWT (75) and Django (64). Each is used directly, so every package-level advisory against it is reachable by definition. With function-level data the same engine filters by API: in the demo app, the Jinja2 sandbox escape is ruled out because `SandboxedEnvironment` is never touched. Inside GitHub Actions, `vulnreach` pulls GitHub's `vulnerable_functions` automatically, which is the main lever for raising the reduction.
- **No silent drops.** Every unreachable alert carries a reason a reviewer can verify. Of the 123: 79 are only reached from tests or dev dependencies, and 44 are packages that are never imported. Dynamic loading (`importlib`, settings strings, optional framework integrations) is surfaced as *uncertain* (20 alerts), not hidden.
- **It is fast enough for every PR.** The largest repos (kitsune with 283 dependencies and ~590 entry points, netbox with ~1,300 modules and ~11,800 functions) analyse in 4–8 seconds. End-to-end runs are dominated by dependency resolution and advisory lookups, which are cached.

**`--deep` mode: analysing the dependencies' own code**

<details>
<summary>Same 9 repositories with <code>--deep --install-deps</code> (19,870 library modules parsed on demand)</summary>

| Repository | Type | Deps | Alerts | 🔴 Reachable | 🟡 Uncertain | ⚪ Unreachable | Alert noise reduction | Vulnerable pkgs (unreachable) | Entry points | Analysis time |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| [pygoat](https://github.com/adeyosemanputra/pygoat/tree/2aa4cc14f251) | Django (OWASP training app) | 45 | 187 | 161 | 11 | 15 | **8%** | 15 (4) | 286 | 2.68s |
| [netbox](https://github.com/netbox-community/netbox/tree/4e489996e358) | Django app (large) | 131 | 1 | 1 | 0 | 0 | **0%** | 1 (0) | 591 | 23.42s |
| [dvga](https://github.com/dolevf/Damn-Vulnerable-GraphQL-Application/tree/a961308c02d1) | Flask + Graphene | 46 | 56 | 29 | 0 | 27 | **48%** | 13 (9) | 19 | 3.25s |
| [microblog](https://github.com/miguelgrinberg/microblog/tree/a975ef648643) | Flask app | 55 | 59 | 54 | 0 | 5 | **8%** | 17 (3) | 39 | 7.61s |
| [redash](https://github.com/getredash/redash/tree/4b6a2fad4c30) | Flask app (large) | 245 | 82 | 82 | 0 | 0 | **0%** | 20 (0) | 92 | 38.71s |
| [ctfd](https://github.com/CTFd/CTFd/tree/0cead44aa696) | Flask app | 96 | 12 | 10 | 1 | 1 | **8%** | 5 (1) | 243 | 10.99s |
| [lemur](https://github.com/Netflix/lemur/tree/3a3c2c201d42) | Flask app (certificates) | 242 | 99 | 38 | 0 | 61 | **62%** | 15 (7) | 97 | 11.96s |
| [taiga-back](https://github.com/taigaio/taiga-back/tree/ac6755fa83cb) | Django REST app | 108 | 132 | 115 | 4 | 13 | **10%** | 18 (4) | 448 | 9.42s |
| [kitsune](https://github.com/mozilla/kitsune/tree/b17e2457a9e6) | Django app (large) | 283 | 64 | 62 | 0 | 2 | **3%** | 3 (1) | 588 | 73.60s |
| **Total** | | 1251 | **692** | **552** | **16** | **124** | **18%** | 107 (29) | | |

</details>

Deep mode installs the pinned dependencies into a temporary directory and follows paths into their source. Its value is mostly *evidence*, not volume:

- **144 of the 153** "transitively reachable" alerts from the default mode got a concrete function-level path through library code. Example from lemur: `create_token() → jwt.encode`. Example from microblog: `wtforms Email.__call__ → email_validator → idna`.
- **12 alerts moved from uncertain to reachable.** The package graph cannot express optional imports inside libraries, such as `email_validator` importing `dnspython` lazily (microblog) or Flask loading `python-dotenv` (CTFd). Deep mode found the real paths.
- **4 alerts moved from uncertain to unreachable.** One example is the Jinja2 sandbox escapes in dvga and microblog: neither the app nor Flask ever touches `SandboxedEnvironment`.
- **9 alerts moved from reachable to uncertain.** These are transitive dependencies where the dependent's code showed no static path, such as `setuptools` under gevent in CTFd.
- The cost is time: 3–75 s of analysis per repository, plus installation.

Re-run with `python benchmark/run.py` (add `--deep` for the dependency-code analysis). Per-repository JSON reports are written to `benchmark/reports/`.

---

## Architecture

```mermaid
flowchart LR
    subgraph Inputs
        A1[requirements*.txt<br/>pyproject.toml<br/>poetry.lock / uv.lock<br/>Pipfile.lock / pylock.toml]
        A2[.py sources]
        A3[Procfile / Dockerfile<br/>compose / serverless]
    end

    subgraph Dependencies
        B1[Manifest + lockfile parsers]
        B2[pip resolver<br/>--dry-run --report]
        B3[Dependency graph<br/>+ import-name map]
    end

    subgraph Advisories
        C1[OSV API<br/>querybatch + vulns/id]
        C2[PyPI JSON]
        C3[pip-audit / offline OSV]
        C4[Alias de-dup<br/>CVSS scoring<br/>vulnerable symbols]
    end

    subgraph Analysis["Static analysis (stdlib ast)"]
        D1[Scope analyzer<br/>bindings / refs / imports<br/>dynamic sites / strings]
        D2[Resolver<br/>aliases, re-exports, MRO,<br/>type inference, CHA]
        D3[Entry-point detection<br/>routes, CLI, tasks, Django,<br/>main, console_scripts, deploy]
        D4[(Lazy call graph<br/>in-memory adjacency)]
    end

    subgraph Reachability
        E1[Multi-source BFS<br/>strong edges → all edges → tests]
        E2[Classifier<br/>reachable / uncertain / unreachable<br/>+ shortest path]
    end

    subgraph Outputs
        F1[PR comment<br/>sticky, Markdown]
        F2[SARIF 2.1.0<br/>code scanning + codeFlows]
        F3[CycloneDX 1.5<br/>SBOM + VEX]
        F4[JSON report<br/>baseline for PR diff]
    end

    A1 --> B1 --> B2 --> B3
    B3 --> C1 & C2 & C3 --> C4
    A2 --> D1 --> D2 --> D4
    A3 --> D3
    D2 --> D3 --> E1
    D4 --> E1 --> E2
    C4 --> E2
    B3 --> E2
    E2 --> F1 & F2 & F3 & F4
```

| Package | Responsibility |
|---|---|
| `vulnreach.deps` | Parsers for requirements, PEP 621, PEP 735, Poetry, uv, Pipfile.lock, pylock, setup.py/cfg (read with `ast`, never executed). pip resolver with automatic retry around unresolvable pins. Dependency graph from pip-compile `# via` comments, lockfiles, or PyPI metadata. Mapping from distribution name to import name. |
| `vulnreach.vulns` | Advisory sources: the OSV REST API, PyPI JSON, `pip-audit`, and offline OSV exports. OSV range evaluation, CVSS v3.x base-score calculator, alias de-duplication (PYSEC/GHSA/CVE), GitHub Advisory enrichment, vulnerable-symbol data. |
| `vulnreach.analysis` | Module discovery (src layouts, namespace packages), the single-pass AST scope analyzer, the lazy resolver and call graph, entry-point detectors, deployment-file scanner, and graph export (JSON, DOT, Cypher). |
| `vulnreach.reachability` | BFS from the entry points, the classification rules, and path reconstruction. |
| `vulnreach.report` | Console, JSON, Markdown, SARIF, and CycloneDX VEX renderers. |
| `vulnreach.github` | Docker Action entrypoint and a minimal REST client for the sticky PR comment. |

The only runtime dependency is `packaging`. Everything else, including the HTTP client, the TOML parsing and the AST work, uses the standard library.

---

## Quick start (CLI)

```bash
pip install git+https://github.com/YOUR_GITHUB_USER/vulnreach    # or: pip install -e . in a clone
vulnreach scan path/to/repo                 # text report (unreachable hidden; -v to show)
vulnreach scan . -f markdown -o report.md   # PR-comment style
vulnreach scan . --json-out r.json --sarif-out r.sarif --vex-out r.cdx.json
vulnreach scan . --fail-on reachable --fail-min-severity high   # CI gate
vulnreach scan . --deep --install-deps      # also analyse dependency source code
vulnreach paths . pyyaml                    # every entry-point path into a package
vulnreach graph . -o graph.cypher           # export the reachable call graph (json / dot / cypher)
```

Try it offline on the bundled demo service:

```bash
vulnreach scan tests/fixtures/demo_app --source osv-local --osv-db tests/fixtures/osv --resolve never -v
```

| Flag | Meaning |
|---|---|
| `--source auto\|osv\|pypi\|pip-audit\|osv-local` | Where advisories come from. `auto` tries the OSV API and falls back to PyPI JSON, which serves the same OSV records per release. |
| `--resolve auto\|always\|never` | Use pip's resolver (`pip install --dry-run --report`, nothing is installed) to pin unpinned requirements and recover transitive dependencies and the dependency graph. |
| `--mode auto\|app\|library` | Entry-point strategy. In library mode, every public function and class is an entry point. `auto` falls back to library mode when it finds no application entry point. |
| `--entry pkg.mod:func` | Add an entry point. Repeatable. |
| `--deep` (+ `--install-deps` / `--site-packages` / `--python`) | Analyse the installed source of your dependencies too. Transitive alerts get concrete function-level paths (`requests.Session.post → … → idna.encode`), and optional imports inside libraries are found. |
| `--strict-dynamic` | Any reachable dynamic import (`importlib.import_module(var)`, `eval`, entry-point plugins) turns every non-reachable alert into *uncertain*. |
| `--baseline old.json` | Mark findings as 🆕 new versus pre-existing. The Action does this automatically against the PR base. |
| `--fail-on none\|reachable\|uncertain\|any` | Exit with code 1 when matching findings exist. Combine with `--fail-min-severity` and `--fail-new-only`. Alerts with UNKNOWN severity always count. |

---

## GitHub Action

```yaml
# .github/workflows/vulnreach.yml
name: vulnreach
on: pull_request
permissions:
  contents: read
  pull-requests: write      # sticky comment
  security-events: write    # optional SARIF upload
jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: { fetch-depth: 0 }        # enables the new-vs-existing diff against the PR base
      - id: vulnreach
        uses: YOUR_GITHUB_USER/vulnreach@v0
        with:
          fail-on: reachable
          fail-new-only: "true"
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: ${{ steps.vulnreach.outputs.sarif-file }}
          category: vulnreach
```

On every run the Action does the following:

1. It scans the PR head. With `compare-base`, it also scans the PR base in a temporary `git worktree`, so alerts introduced by the PR get a 🆕 tag.
2. It posts one Markdown comment and updates it on every later push. The comment is found by a hidden `<!-- vulnreach:report -->` marker.
3. It writes the same report to the job summary, adds `::warning` annotations on vulnerable call sites, and saves `vulnreach.json`, `.md`, `.sarif` and `.cdx.json` under `.vulnreach/`.
4. It sets the outputs `reachable`, `uncertain`, `unreachable`, `total`, `noise-reduction`, `new`, `sarif-file`, `json-file`, `markdown-file` and `vex-file`.
5. When `GITHUB_TOKEN` is available, it enriches advisories that have no severity from the GitHub Advisory Database. That includes curated `vulnerable_functions`, which turn package-level alerts into function-level checks.

All inputs are documented in [`action.yml`](action.yml): `path`, `fail-on`, `fail-min-severity`, `fail-new-only`, `comment` (update/new/off), `compare-base`, `source`, `mode`, `entry`, `exclude`, `ignore`, `resolve`, `include-dev`, `deep`, `output-dir` and `args`.

> **Fork PRs.** `pull_request` workflows from forks get a read-only token. The Action then logs a warning and still writes the job summary and SARIF. For comments on fork PRs, use a `workflow_run` follow-up job. Do not use `pull_request_target` with a checkout of untrusted code.

---

## How it works

### 1. Dependencies

Manifests tell us what the project *declares*. Lockfiles tell us *exact versions and edges*. The pip resolver fills the gaps for unpinned requirements. If pip cannot resolve a very old pin on the current Python, that pin is dropped and the resolve is retried. When everything is pinned but no graph exists, the edges come from each release's `requires_dist` on PyPI. Every dependency is tagged direct/transitive and runtime/dev.

### 2. Advisories

The OSV API is queried in batches (`POST /v1/querybatch`, following `next_page_token`), and full records come from `GET /v1/vulns/{id}`. The same issue usually appears as PYSEC, GHSA and CVE records. These are merged with union-find over their aliases, so one issue is one alert. CVSS v3.x vectors are turned into scores by a built-in implementation of the FIRST formula. Fixed versions are taken from the OSV `ECOSYSTEM` ranges.

**Vulnerable symbols.** Most PyPI advisories are package-level. When the vulnerable API is known, the check becomes function-level. Symbols come from your config, from OSV `ecosystem_specific.imports`, from GitHub's `vulnerable_functions`, or from a small curated table keyed by CVE (PyYAML full/unsafe loaders, Jinja2 sandbox escapes). With symbols, an app that only calls `yaml.safe_load` is reported as *unreachable* for the FullLoader RCEs, and the explanation says why.

### 3. Call graph

A single AST pass per module records *scopes*: module body, `__main__` block, functions, methods and class bodies. For each scope it records bindings, dotted reference chains such as `('self', 'session', 'post', '()')`, imports, dynamic-feature sites, and string literals that look like module paths. Names are resolved lazily and on demand, which handles cross-module re-exports and lets `--deep` load library modules only when a path reaches them.

The resolver handles:

- **Aliases and re-exports.** `import yaml as y`, `from yaml import load as l`, relative imports at any level, `__init__.py` re-export chains, star imports that respect `__all__`, `importlib.import_module("const")`, and `getattr(obj, "const")`.
- **Methods.** `self.m()`, inherited methods (approximate MRO), `super().m()`, virtual dispatch to overrides in subclasses, and `cls.m()`.
- **Light type inference.** `x = Foo()`, parameter and return annotations (including `Optional[...]`, `X | None` and string annotations), instance attributes set in any method (`self.s = requests.Session()` resolves `self.s.post()` to `requests.Session.post`), and context managers.
- **Implicit execution.**
  - Importing a module runs its body.
  - Class bodies run.
  - Referencing a class reaches its dunders.
  - A class with an external base class (`django.views.View`, `threading.Thread`, `BaseCommand`) has every method reachable through a *framework* edge, because the framework calls them.
  - Decorators that are not known to be transparent may register the function they decorate.
- **Callbacks.** Edges are created for references as well as calls, so `Thread(target=worker)`, `Depends(get_db)` and `map(parse, xs)` count.
- **Unknown receivers.** When the type of `obj` in `obj.method()` cannot be inferred, the resolver links to every repo method with that name. This is a *heuristic* edge, and paths that rely on one are reported with medium confidence.
- **`TYPE_CHECKING` imports.** They create no edges.

Edges carry a kind (`call`, `ref`, `import`, `def`, `dunder`, `framework`, `decorator`, `string`, `heuristic`, `dynamic_import`). BFS runs first over strong edges only, then over all edges, so every path comes with an honest confidence level.

### 4. Entry points

| Source | Detected |
|---|---|
| Web routes | `@app.get/post/route/websocket/api_route`, `@router.*`, `@bp.*` on FastAPI, Flask, Starlette, Quart, Sanic, aiohttp, Litestar, Falcon, DRF `@api_view`, Django Ninja… (resolved through the actual import, or by receiver-name heuristics) |
| App objects | `FastAPI()`, `Flask(__name__)`, `Celery()`, `get_wsgi_application()`, … at module level |
| Django | `urls`, `settings`, `wsgi/asgi`, `admin`, `apps`, `models`, `signals`, `management/commands/*`, `templatetags/*`, migrations. Dotted strings in settings (`MIDDLEWARE`, `ROOT_URLCONF`, `INSTALLED_APPS`) become edges. |
| CLIs and tasks | Click and Typer commands and groups, Celery, Dramatiq, RQ and Huey tasks, AWS Lambda `handler(event, context)` |
| Scripts | `if __name__ == "__main__":`, `__main__.py`, `[project.scripts]` / Poetry scripts / `setup.cfg` console_scripts |
| Deployment | `Procfile`, Dockerfiles, compose files, shell scripts, `serverless.yml`, SAM `template.yaml`, Zappa (`gunicorn app.main:app`, `celery -A proj`, `python -m pkg`, `uvicorn svc.api:app`, `FLASK_APP=`, Lambda handlers) |
| Tests | `test_*` functions, fixtures and test modules. These are a *separate* BFS, used only to label alerts as test-only. |

The same deployment scan confirms **process launchers** that are never imported (gunicorn, uvicorn, celery, daphne, …), so their advisories are reported as reachable instead of "not imported".

### Design decisions

| Decision | Why |
|---|---|
| Plain `ast` with a hand-written resolver instead of PyCG, Jedi or mypy | No runtime dependencies, works on code that does not import, and every edge can be explained in a PR comment. The scope/binding model is small enough to reason about and test exhaustively. |
| Lazy edges, so the graph is built while BFS walks it | Only code reachable from an entry point is ever resolved. That is what makes `--deep` usable: ~20k library modules across the benchmark were parsed only when a path reached them. |
| Two BFS passes, over strong edges and then all edges | The *shortest* path is not always the most *trustworthy* one. Preferring a path made only of calls means the comment shows the most defensible chain, and heuristic hops lower the stated confidence. |
| Edges for references as well as calls | Callbacks (`Thread(target=f)`, `Depends(get_db)`, route registration) are how Python apps wire control flow. Ignoring them would turn most handlers into false "unreachable". |
| Conservative by default | A wrong *unreachable* hides a real risk, while a wrong *reachable* costs a minute of review. Heuristic and framework edges, optional-integration rules and the *uncertain* bucket all bias toward over-reporting, and each reason is shown so reviewers can push back. |
| Alerts de-duplicated by alias groups | PYSEC, GHSA and CVE records for one issue would otherwise triple-count. Counting issues, not records, keeps the noise-reduction numbers honest. |
| PyPI JSON fallback, pip `--dry-run --report`, offline OSV DB | The tool keeps working in locked-down CI, never installs anything to resolve, and the test suite runs fully offline. |

---

## Classification reference

| Status | Reason | Meaning |
|---|---|---|
| 🔴 reachable | `call_path` | Shortest static path from an entry point into the package (or the vulnerable symbol). |
| 🔴 reachable | `transitive_path` | Your code uses package A, and A depends on the vulnerable package (`flask → werkzeug`). Use `--deep` for a function-level path. |
| 🔴 reachable | `runtime_launcher` | The deployment config runs it (`web: gunicorn app:app`). |
| 🟡 uncertain | `dynamic_dispatch` | A reachable `importlib.import_module(var)`, `eval` or plugin loader, and the package is named in a string; or `getattr(pkg, var)` on a package with function-level advisories. |
| 🟡 uncertain | `string_reference` | A dotted path in a string in reachable code (`"lxml.etree"` in a parser registry). |
| 🟡 uncertain | `optional_integration` | A reachable framework can load it at runtime without a static import (DB drivers for SQLAlchemy/Django, `python-multipart` for Starlette, `email-validator` for WTForms). |
| 🟡 uncertain | `side_effect_import` | Imported by reachable code but never referenced. Its import-time code still runs. |
| 🟡 uncertain | `launcher_unconfirmed` / `no_dependency_graph` | Likely a process runner without deployment evidence, or a transitive dependency without a known graph. |
| ⚪ unreachable | `symbol_not_reached` | The package is used, but none of the vulnerable functions are reachable. |
| ⚪ unreachable | `imported_not_reached` | Only used in code that no entry point reaches (dead code, one-off scripts). |
| ⚪ unreachable | `test_only` | Only reached from tests, or declared as a dev dependency. |
| ⚪ unreachable | `transitive_not_reached` | Transitive dependency, and none of its dependents are used. |
| ⚪ unreachable | `not_imported` | Installed but never imported or referenced. |

The CycloneDX output maps these statuses to VEX states: `exploitable`, `in_triage`, and `not_affected` with justification `code_not_reachable` or `code_not_present`.

---

## Configuration

Settings go in `.vulnreach.toml` or under `[tool.vulnreach]` in `pyproject.toml`. CLI flags override them.

```toml
[tool.vulnreach]
entry_points = ["myapp.jobs.nightly:run", "myapp.worker"]  # extra entry points
exclude = ["scripts/*", "notebooks/*"]
ignore = ["GHSA-xxxx-xxxx-xxxx"]                         # accepted risk
mode = "app"
strict_dynamic = false

[tool.vulnreach.symbols]                                  # teach it a vulnerable API
"CVE-2023-12345" = ["somepkg.parser.parse_untrusted", "somepkg.Loader"]
```

---

## Limitations

Static reachability is an approximation. Know where it bends:

- **"Unreachable" is a prioritisation signal, not proof.** Reflection-heavy code, monkey-patching, `exec`/`eval`, and frameworks that wire code by convention can hide paths. Those cases are marked *uncertain* whenever they are visible in reachable code. `--strict-dynamic` makes that policy blunt.
- **Package-level advisories for frameworks you use stay reachable.** If you use Django, every Django advisory is reachable unless it has symbol data. This is where most of the remaining "reachable" volume in the benchmark comes from. GitHub's `vulnerable_functions` (used automatically in Actions) and the `[symbols]` config shrink it.
- **Without `--deep`, transitive dependencies are judged by the dependency graph**, which is conservative. With `--deep`, the dependency code itself is analysed. That produces concrete paths, and it also finds optional imports that the package graph cannot express.
- **Over-approximation is deliberate.** Unknown receivers link by name, and unknown decorators are assumed to register. A wrong "reachable" costs a minute of review, while a wrong "unreachable" can cost an incident.
- Python 2 files are reported as parse errors and skipped. Newer syntax than the running interpreter (PEP 758 `except A, B:`) is handled by a fallback.

---

## Development

```bash
pip install -e ".[dev]"
pytest                      # unit + end-to-end tests, fully offline (mock OSV/PyPI/GitHub servers)
ruff check src tests benchmark
python benchmark/run.py     # clone the benchmark repos, scan, write benchmark/RESULTS.md
python benchmark/run.py --deep
```

Test layout:

| File | Covers |
|---|---|
| `test_callgraph.py` | Aliases, re-export chains, relative and star imports, cycles, inheritance, `super()`, virtual dispatch, type inference, closures, decorators, dynamic sites, src layouts, syntax fallbacks |
| `test_entrypoints.py` | Flask, FastAPI routers and `Depends`, Click, Celery, Lambda, Django (urls and settings strings), Procfile and Dockerfile targets, library mode |
| `test_reachability.py` | Every classification reason, confidence grading, strict-dynamic, configured entry points |
| `test_deps.py` / `test_vulns.py` | Every manifest and lockfile format, OSV range evaluation, CVSS, alias de-dup, OSV querybatch pagination against a mock server |
| `test_demo_app.py` | Exact expected classification and paths for the demo service (`tests/fixtures/demo_app`) |
| `test_reports.py` / `test_action.py` | Markdown, SARIF, CycloneDX VEX, baseline diffing, CLI exit codes, sticky comment create→update against a mock GitHub API |

The offline OSV fixture DB (`tests/fixtures/osv`) contains trimmed copies of real advisories. Rebuild it with `python tests/fixtures/osv/build_fixture_db.py`.

---

## Roadmap

- **GitHub App mode:** a FastAPI webhook receiver with Redis/Celery workers for org-wide scanning, check runs instead of comments, and cached call graphs per commit.
- **Neo4j backend:** `vulnreach graph -o graph.cypher` already emits the graph. Next is a live import, so Cypher can answer questions like *"shortest path from any route to `ext:yaml.*`"*.
- **Tree-sitter frontend** for JavaScript/TypeScript and Go, sharing the same resolver and reachability model.
- **More symbol data:** mining fix commits to learn the vulnerable functions behind package-level advisories.
# vulnreach
# vulnreach
# vulnreach
# vulnreach
# vulnreach
# vulnreach
# vulnreach
