"""Minimal GitHub REST client (stdlib only) for the sticky PR comment."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

from ..report.markdown import MARKER


class GitHubError(RuntimeError):
    def __init__(self, status: int, message: str):
        super().__init__(f"GitHub API {status}: {message}")
        self.status = status


class GitHubClient:
    def __init__(self, token: str, api_url: str | None = None):
        self.token = token
        self.api = (api_url or os.environ.get("GITHUB_API_URL") or "https://api.github.com").rstrip("/")

    def request(self, method: str, path: str, body: dict | None = None):
        url = path if path.startswith("http") else f"{self.api}{path}"
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method, headers={
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "vulnreach",
            **({"Content-Type": "application/json"} if data else {}),
        })
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                raw = resp.read()
                link = resp.headers.get("Link", "")
                return (json.loads(raw) if raw else None), link
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:300]
            raise GitHubError(exc.code, detail) from exc

    def paginate(self, path: str):
        url = path + ("&" if "?" in path else "?") + "per_page=100"
        while url:
            data, link = self.request("GET", url)
            yield from data or []
            url = None
            for part in link.split(","):
                if 'rel="next"' in part:
                    url = part.split(";")[0].strip().strip("<>")

    def find_comment(self, repo: str, number: int, marker: str = MARKER) -> dict | None:
        found = None
        for c in self.paginate(f"/repos/{repo}/issues/{number}/comments"):
            if marker in (c.get("body") or ""):
                found = c  # keep the most recent one
        return found

    def upsert_comment(self, repo: str, number: int, body: str, *, mode: str = "update") -> tuple[str, str]:
        """Returns (action, html_url). mode: update (sticky) | new (always post)."""
        if mode == "update":
            existing = self.find_comment(repo, number)
            if existing:
                data, _ = self.request("PATCH", f"/repos/{repo}/issues/comments/{existing['id']}", {"body": body})
                return "updated", (data or {}).get("html_url", "")
        data, _ = self.request("POST", f"/repos/{repo}/issues/{number}/comments", {"body": body})
        return "created", (data or {}).get("html_url", "")
