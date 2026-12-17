"""Options, with project-level overrides from `.vulnreach.toml` or `[tool.vulnreach]` in pyproject.toml."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field, fields
from pathlib import Path


@dataclass
class Options:
    source: str = "auto"  # auto | osv | pypi | pip-audit | osv-local
    osv_db: Path | None = None
    cache: bool = True
    resolve: str = "auto"  # auto | always | never
    include_dev: bool = False
    mode: str = "auto"  # auto | app | library
    entry: list[str] = field(default_factory=list)  # extra entry points "pkg.mod" or "pkg.mod:func"
    exclude: list[str] = field(default_factory=list)  # extra exclude globs (added to defaults)
    include_tests: bool = True
    deep: bool = False
    site_packages: list[Path] = field(default_factory=list)
    python: str | None = None
    install_deps: bool = False
    strict_dynamic: bool = False
    heuristics: bool = True  # unknown-receiver (CHA) edges
    curated_symbols: bool = True
    symbols: dict[str, list[str]] = field(default_factory=dict)
    ignore: list[str] = field(default_factory=list)
    requirement_files: list[Path] = field(default_factory=list)
    github_token: str | None = None
    osv_url: str | None = None
    pypi_url: str | None = None

    def merge_file_config(self, data: dict) -> None:
        """Apply values from config; CLI flags that were explicitly set win (callers apply them after)."""
        names = {f.name for f in fields(self)}
        for k, v in data.items():
            key = k.replace("-", "_")
            if key == "entry_points":
                key = "entry"
            if key not in names:
                continue
            cur = getattr(self, key)
            if isinstance(cur, list) and isinstance(v, list):
                setattr(self, key, [*cur, *v])
            elif isinstance(cur, dict) and isinstance(v, dict):
                setattr(self, key, {**cur, **v})
            elif isinstance(cur, Path) or key == "osv_db":
                setattr(self, key, Path(v))
            else:
                setattr(self, key, v)


def load_project_config(root: Path) -> dict:
    for name in (".vulnreach.toml", "vulnreach.toml"):
        p = root / name
        if p.is_file():
            data = tomllib.loads(p.read_text(encoding="utf-8"))
            return data.get("tool", {}).get("vulnreach", data)
    pp = root / "pyproject.toml"
    if pp.is_file():
        try:
            return tomllib.loads(pp.read_text(encoding="utf-8")).get("tool", {}).get("vulnreach", {})
        except tomllib.TOMLDecodeError:
            return {}
    return {}
