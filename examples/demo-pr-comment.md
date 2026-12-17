<!-- vulnreach:report -->
### 🛡️ vulnreach: reachability-aware dependency triage

> **12 alerts → 7 actionable.** 3 unreachable from any entry point (**25% noise reduction**); 2 need review.

| 🔴 Reachable | 🟡 Uncertain | ⚪ Unreachable | Vulnerable packages | Entry points |
|---:|---:|---:|---:|---:|
| **7** | 2 | 3 | 11 | 4 |

#### 🔴 Actionable: reachable (7 alerts in 7 packages)

<details open>
<summary><b>pyyaml 5.3.1</b> → upgrade to <b>5.4</b> · 1 advisory · direct · <code>CRITICAL</code></summary>

| Advisory | Severity | Fixed in | Summary |
|---|---|---|---|
| [GHSA-8q59-q68h-6hv4](https://osv.dev/vulnerability/GHSA-8q59-q68h-6hv4) | CRITICAL 9.8 | 5.4 | A vulnerability was discovered in the PyYAML library in versions before 5.4, where it is susceptible to arbitr… |

**Execution path** from `@app.route` · high confidence

```text
upload_config()   app/main.py:14
 └─ load_config()   app/config.py:7
    └─ _parse()   app/config.py:11
       └─ yaml.full_load()   ← vulnerable symbol
```
Vulnerable call site: [app/config.py:11](https://github.com/YOUR_GITHUB_USER/vulnreach/blob/main/tests/fixtures/demo_app/app/config.py#L11)

</details>

<details open>
<summary><b>gunicorn 20.1.0</b> → upgrade to <b>22.0.0</b> · 1 advisory · direct </summary>

| Advisory | Severity | Fixed in | Summary |
|---|---|---|---|
| [GHSA-w3h3-4rj7-4ph4](https://osv.dev/vulnerability/GHSA-w3h3-4rj7-4ph4) | — | 22.0.0 | Gunicorn fails to properly validate Transfer-Encoding headers, leading to HTTP Request Smuggling (HRS) vulnera… |

**Launched by** `Procfile:1` · high confidence

```text
web: gunicorn app.main:app --workers 2   Procfile:1
```

</details>

<details open>
<summary><b>idna 2.10</b> → upgrade to <b>3.7</b> · 1 advisory · transitive </summary>

| Advisory | Severity | Fixed in | Summary |
|---|---|---|---|
| [GHSA-jjg7-2v4v-x38h](https://osv.dev/vulnerability/GHSA-jjg7-2v4v-x38h) | — | 3.7 | A specially crafted argument to the `idna.encode()` function could consume significant resources. This may lea… |

**Dependency path** from `@app.route` · medium confidence

```text
upload_config()   app/main.py:15
 └─ Notifier.send()   app/notify.py:10
    └─ requests.Session.post()
       └─ requests → idna (dependency chain)
```

</details>

<details open>
<summary><b>jinja2 2.10</b> → upgrade to <b>2.11.3</b> · 1 advisory · direct </summary>

| Advisory | Severity | Fixed in | Summary |
|---|---|---|---|
| [GHSA-g3rq-g295-4j3m](https://osv.dev/vulnerability/GHSA-g3rq-g295-4j3m) | — | 2.11.3 | This affects the package jinja2 from 0.0.0 and before 2.11.3. The ReDOS vulnerability of the regex is mainly d… |

**Execution path** from `app/main.py (registers http routes)` · high confidence

```text
app/main.py (module)   app/main.py:5
 └─ app/render.py (module)   app/render.py:3
    └─ jinja2.Environment()   ← vulnerable package
```
Vulnerable call site: [app/render.py:3](https://github.com/YOUR_GITHUB_USER/vulnreach/blob/main/tests/fixtures/demo_app/app/render.py#L3)

</details>

<details open>
<summary><b>requests 2.25.1</b> → upgrade to <b>2.31.0</b> · 1 advisory · direct </summary>

| Advisory | Severity | Fixed in | Summary |
|---|---|---|---|
| [GHSA-j8r2-6x86-q33q](https://osv.dev/vulnerability/GHSA-j8r2-6x86-q33q) | — | 2.31.0 | Since Requests v2.3.0, Requests has been vulnerable to potentially leaking `Proxy-Authorization` headers to de… |

**Execution path** from `@app.route` · high confidence

```text
upload_config()   app/main.py:15
 └─ Notifier.send()   app/notify.py:10
    └─ requests.Session.post()   ← vulnerable package
```
Vulnerable call site: [app/notify.py:10](https://github.com/YOUR_GITHUB_USER/vulnreach/blob/main/tests/fixtures/demo_app/app/notify.py#L10)

</details>

<details open>
<summary><b>urllib3 1.26.4</b> → upgrade to <b>1.26.17</b> · 1 advisory · transitive </summary>

| Advisory | Severity | Fixed in | Summary |
|---|---|---|---|
| [GHSA-v845-jxx5-vc9f](https://osv.dev/vulnerability/GHSA-v845-jxx5-vc9f) | — | 1.26.17, 2.0.6 | urllib3 doesn't treat the `Cookie` HTTP header special or provide any helpers for managing cookies over HTTP, … |

**Dependency path** from `@app.route` · medium confidence

```text
upload_config()   app/main.py:15
 └─ Notifier.send()   app/notify.py:10
    └─ requests.Session.post()
       └─ requests → urllib3 (dependency chain)
```

</details>

<details open>
<summary><b>werkzeug 2.3.7</b> → upgrade to <b>2.3.8</b> · 1 advisory · transitive </summary>

| Advisory | Severity | Fixed in | Summary |
|---|---|---|---|
| [GHSA-hrfv-mqp8-q5rw](https://osv.dev/vulnerability/GHSA-hrfv-mqp8-q5rw) | — | 2.3.8, 3.0.1 | Werkzeug multipart data parser needs to find a boundary that may be between consecutive chunks. That's why par… |

**Dependency path** from `app/main.py (registers http routes)` · medium confidence

```text
app/main.py (module)   app/main.py:8
 └─ flask.Flask()
    └─ flask → werkzeug (dependency chain)
```

</details>

#### 🟡 Needs review: uncertain (2)

| Package | Advisories | Why |
|---|---|---|
| **jinja2** 2.10 | [GHSA-462w-v97r-4m45](https://osv.dev/vulnerability/GHSA-462w-v97r-4m45) | Your code uses `jinja2` without the vulnerable symbols, but reachable `flask` also depends on it (flask → jinja2); use --deep to check its code. |
| **lxml** 4.6.3 | [GHSA-wrxv-2j5q-m38w](https://osv.dev/vulnerability/GHSA-wrxv-2j5q-m38w) | `lxml.etree` is named in a string in reachable code (app/plugins.py (module)); it is likely loaded dynamically (settings / plugin registry). |

#### ⚪ Noise: unreachable

<details>
<summary>3 alerts in 3 packages filtered out: no static path from any entry point</summary>

| Package | Advisories | Reason |
|---|---|---|
| babel 2.9.0 | [GHSA-h4m5-qpfp-3mpv](https://osv.dev/vulnerability/GHSA-h4m5-qpfp-3mpv) | **never imported**: Installed but never imported or referenced by the code (looked for babel). |
| pillow 9.0.0 | [GHSA-3f63-hfp8-52jq](https://osv.dev/vulnerability/GHSA-3f63-hfp8-52jq) | **only in unreachable code**: Referenced in 1 file(s) (e.g. app/legacy.py:2) but no entry point reaches that code. |
| pygments 2.7.3 | [GHSA-pq64-v7f5-gqh8](https://osv.dev/vulnerability/GHSA-pq64-v7f5-gqh8) | **tests / dev only**: Only used by tests / development tooling (dev dependency); not reachable from production entry points. |

</details>

<details>
<summary>How this was analysed · 4 entry points · 8 modules · 0.5s</summary>

**Entry points**

- `app` [app/main.py:1](https://github.com/YOUR_GITHUB_USER/vulnreach/blob/main/tests/fixtures/demo_app/app/main.py#L1) app/main.py (registers http routes)
- `http_route` [app/main.py:13](https://github.com/YOUR_GITHUB_USER/vulnreach/blob/main/tests/fixtures/demo_app/app/main.py#L13) @app.route
- `http_route` [app/main.py:20](https://github.com/YOUR_GITHUB_USER/vulnreach/blob/main/tests/fixtures/demo_app/app/main.py#L20) @app.route
- `main` [app/main.py:25](https://github.com/YOUR_GITHUB_USER/vulnreach/blob/main/tests/fixtures/demo_app/app/main.py#L25) app/main.py: if __name__ == '__main__'

Advisories: `osv-local` · mode: `app` · dependencies: 18 (with dependency graph) · functions: 12 · graph nodes reached: 17

</details>

<sub>vulnreach 0.1.0 · *Unreachable* means no static path was found from a detected entry point; it is a prioritisation signal, not proof of safety. Dynamic features (getattr, importlib, plugins) are flagged as *uncertain*.</sub>
