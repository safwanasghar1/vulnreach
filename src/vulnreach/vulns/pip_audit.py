"""Wrap pip-audit (https://github.com/pypa/pip-audit) as a vulnerability source.

We hand pip-audit our already-resolved, fully pinned dependency list with --no-deps/--disable-pip so
it does not re-resolve, then parse its JSON output."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from ..models import Dependency, Vulnerability, normalize_name


class PipAuditSource:
    name = "pip-audit"

    def __init__(self, service: str = "osv", executable: str | None = None, timeout: int = 900):
        self.service = service  # "osv" or "pypi"
        self.executable = executable
        self.timeout = timeout

    def _cmd(self) -> list[str]:
        if self.executable:
            return [self.executable]
        exe = shutil.which("pip-audit")
        return [exe] if exe else [sys.executable, "-m", "pip_audit"]

    def fetch(self, deps: list[Dependency]) -> tuple[dict[str, list[Vulnerability]], list[str]]:
        deps = [d for d in deps if d.version]
        if not deps:
            return {}, []
        with tempfile.TemporaryDirectory() as tmp:
            req = Path(tmp, "requirements.txt")
            req.write_text("".join(f"{d.display_name or d.name}=={d.version}\n" for d in deps))
            cmd = [*self._cmd(), "-r", str(req), "--no-deps", "--disable-pip", "--format", "json",
                   "--progress-spinner", "off", "--vulnerability-service", self.service]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout)
        # pip-audit exits 1 when vulnerabilities are found; that's not an error for us
        if proc.returncode not in (0, 1) or not proc.stdout.strip():
            return {}, [f"pip-audit failed: {(proc.stderr or proc.stdout).strip()[-300:]}"]
        return parse_pip_audit_json(proc.stdout, {d.name: d for d in deps}), []


def parse_pip_audit_json(text: str, deps: dict[str, Dependency]) -> dict[str, list[Vulnerability]]:
    data = json.loads(text)
    items = data.get("dependencies", []) if isinstance(data, dict) else data
    out: dict[str, list[Vulnerability]] = {}
    for item in items:
        name = normalize_name(item.get("name", ""))
        for v in item.get("vulns", []) or []:
            out.setdefault(name, []).append(Vulnerability(
                id=v["id"], package=name, version=item.get("version"),
                aliases=sorted(set(v.get("aliases") or [])), details=v.get("description"),
                severity="UNKNOWN", fixed_versions=list(v.get("fix_versions") or []),
                url=f"https://osv.dev/vulnerability/{v['id']}",
            ))
    return out
