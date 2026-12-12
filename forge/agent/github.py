"""Minimal GitHub REST client for `forge agent pr` (spec 012 AC-1, AC-2, D-26, D-27).

The token comes only from FORGE_BOT_TOKEN and is redacted from every error. Identity is
checked before any write: a fine-grained user token must belong to a login listed in the
base `.github/forge-bots.txt`; a GitHub App installation token must reach this repository
only. Classic and OAuth tokens are refused.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Protocol

TOKEN_ENV = "FORGE_BOT_TOKEN"
API = "https://api.github.com"


class GitHubError(Exception):
    """The API failed or was unreachable (exit 3)."""

    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


class Refused(Exception):
    """Identity or configuration refused before any write (exit 2)."""


class Api(Protocol):
    def request(self, method: str, path: str, body: dict | None = None) -> object: ...


def read_token() -> str:
    token = os.environ.get(TOKEN_ENV, "").strip()
    if not token:
        raise Refused(f"{TOKEN_ENV} is not set")
    return token


def token_kind(token: str) -> str:
    """github_pat_ = fine-grained user token; ghs_ = GitHub App installation token."""
    if token.startswith("github_pat_"):
        return "fine-grained"
    if token.startswith("ghs_"):
        return "app"
    raise Refused("only fine-grained or GitHub App installation tokens are accepted (D-26); "
                  "classic, OAuth and user-to-server tokens reach too much")


def redact(text: str, token: str) -> str:
    return text.replace(token, "[redacted]") if token else text


class GitHub:
    def __init__(self, repo: str, token: str, base: str = API):
        self.repo, self._token, self.base = repo, token, base.rstrip("/")

    def request(self, method: str, path: str, body: dict | None = None) -> object:
        url = f"{self.base}/{path.lstrip('/')}"
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method, headers={
            "Authorization": f"Bearer {self._token}", "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "detection-forge",
            **({"Content-Type": "application/json"} if data is not None else {})})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                raw = r.read()
        except urllib.error.HTTPError as e:
            raise GitHubError(redact(f"{method} {path}: HTTP {e.code}", self._token), e.code) from None
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise GitHubError(redact(f"{method} {path}: {e}", self._token)) from None
        return json.loads(raw) if raw else None


def identity(api: Api, repo: str, token: str, bot_logins: set[str]) -> str:
    """AC-1: who are we, and may we write? Returns a label for the trace (never the token)."""
    kind = token_kind(token)
    if kind == "fine-grained":
        user = api.request("GET", "user")
        login = str((user or {}).get("login", "")) if isinstance(user, dict) else ""
        if not login or login.lower() not in {b.lower() for b in bot_logins}:
            raise Refused(f"token belongs to {login or 'an unknown account'}, which is not listed in the base "
                          ".github/forge-bots.txt; the agent must not act as a person")
        return login
    data = api.request("GET", "installation/repositories?per_page=100")
    repos = [str(r.get("full_name", "")).lower() for r in (data or {}).get("repositories") or []
             if isinstance(r, dict)] if isinstance(data, dict) else []
    if repos != [repo.lower()] or data.get("total_count") != 1:
        raise Refused(f"the App installation token must reach {repo} only; it reaches {len(repos)} repositories")
    return "github-app-installation"
