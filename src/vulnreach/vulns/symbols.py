"""Function-level vulnerability data.

Most PyPI advisories are package-level: they say "PyYAML < 5.4 is vulnerable", not *which API*.
When we know the vulnerable API we can be far more precise (an app calling only `yaml.safe_load`
is not exposed to the FullLoader RCEs). Symbols come from, in priority order:

1. the user's config (`.vulnreach.toml` -> [symbols]),
2. the OSV record itself (`affected[].ecosystem_specific.imports[].symbols`, used by some databases),
3. a small curated table, keyed by CVE so it matches PYSEC and GHSA records alike.
"""

from __future__ import annotations

from ..models import Vulnerability

_YAML_UNSAFE = ["yaml.load", "yaml.load_all", "yaml.full_load", "yaml.full_load_all", "yaml.FullLoader",
                "yaml.unsafe_load", "yaml.unsafe_load_all", "yaml.UnsafeLoader", "yaml.Loader"]
_JINJA_SANDBOX = ["jinja2.sandbox", "jinja2.sandbox.SandboxedEnvironment",
                  "jinja2.sandbox.ImmutableSandboxedEnvironment"]

CURATED: dict[str, tuple[list[str], str]] = {
    # PyYAML: arbitrary code execution through the full/unsafe loaders. safe_load is not affected.
    "CVE-2017-18342": (_YAML_UNSAFE, "yaml.load() without an explicit SafeLoader"),
    "CVE-2019-20477": (_YAML_UNSAFE, "load/load_all class deserialisation (FullLoader)"),
    "CVE-2020-1747": (_YAML_UNSAFE, "full_load / FullLoader python/object/new"),
    "CVE-2020-14343": (_YAML_UNSAFE, "full_load / FullLoader incomplete fix"),
    # Jinja2 sandbox escapes: only matter if you render untrusted templates in a SandboxedEnvironment.
    "CVE-2016-10745": (_JINJA_SANDBOX, "sandbox escape via str.format"),
    "CVE-2019-10906": (_JINJA_SANDBOX, "sandbox escape via str.format_map"),
    "CVE-2024-56326": (_JINJA_SANDBOX, "sandbox escape via indirect str.format"),
    "CVE-2025-27516": (_JINJA_SANDBOX, "sandbox escape via |attr filter"),
}


def symbols_from_osv(record: dict, package: str) -> list[str]:
    from ..models import normalize_name

    out: list[str] = []
    for aff in record.get("affected", []) or []:
        pkg = aff.get("package", {}) or {}
        if normalize_name(pkg.get("name", "")) != package:
            continue
        for key in ("ecosystem_specific", "database_specific"):
            spec = aff.get(key) or {}
            for imp in spec.get("imports", []) or []:
                path = imp.get("path", "")
                syms = imp.get("symbols") or []
                if syms:
                    out.extend(f"{path}.{s}" if path else s for s in syms)
                else:
                    out.append(path)
            for k in ("affected_functions", "vulnerable_functions"):
                out.extend(spec.get(k, []) or [])
    return [s for s in out if s]


def apply_symbols(vuln: Vulnerability, config_symbols: dict[str, list[str]] | None = None,
                  use_curated: bool = True) -> None:
    ids = vuln.all_ids
    if config_symbols:
        for i in ids:
            if i in config_symbols:
                vuln.symbols = list(config_symbols[i])
                vuln.symbols_source = "config"
                return
    if vuln.symbols:
        vuln.symbols_source = vuln.symbols_source or "osv"
        return
    if use_curated:
        for i in ids:
            if i in CURATED:
                vuln.symbols = list(CURATED[i][0])
                vuln.symbols_source = "curated"
                return
