"""Tiny stdlib HTTP client with retries and an on-disk JSON cache (no third-party deps)."""

from __future__ import annotations

import hashlib
import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from .. import __version__

USER_AGENT = f"vulnreach/{__version__} (+https://github.com/; reachability-aware vulnerability triage)"


def default_cache_dir() -> Path:
    if os.environ.get("VULNREACH_CACHE"):
        return Path(os.environ["VULNREACH_CACHE"])
    return Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "vulnreach"


class HttpClient:
    def __init__(self, cache_dir: Path | None = None, ttl: int = 24 * 3600, timeout: int = 30, retries: int = 3):
        self.cache_dir = cache_dir
        self.ttl = ttl
        self.timeout = timeout
        self.retries = retries
        if cache_dir:
            cache_dir.mkdir(parents=True, exist_ok=True)

    def _cache_path(self, key: str) -> Path | None:
        if not self.cache_dir:
            return None
        return self.cache_dir / (hashlib.sha256(key.encode()).hexdigest()[:32] + ".json")

    def request_json(self, url: str, *, method: str = "GET", body: Any | None = None,
                     cache: bool = True) -> Any:
        key = f"{method} {url} {json.dumps(body, sort_keys=True) if body is not None else ''}"
        cp = self._cache_path(key) if cache else None
        if cp and cp.exists() and time.time() - cp.stat().st_mtime < self.ttl:
            try:
                return json.loads(cp.read_text())
            except json.JSONDecodeError:
                pass
        data = None if body is None else json.dumps(body).encode()
        headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        last: Exception | None = None
        for attempt in range(self.retries):
            req = urllib.request.Request(url, data=data, method=method, headers=headers)
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    payload = json.loads(resp.read().decode("utf-8"))
                if cp:
                    cp.write_text(json.dumps(payload))
                return payload
            except urllib.error.HTTPError as exc:
                if exc.code == 404:
                    raise
                last = exc
                if exc.code < 500 and exc.code != 429:
                    raise
            except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
                last = exc
                if attempt >= 1:  # network-level failure: one retry is enough to ride out a blip
                    break
            time.sleep(0.5 * 2**attempt)
        assert last is not None
        raise last
