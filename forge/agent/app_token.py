"""Mint a GitHub App installation token in memory (spec 012 AC-13, D-29).

The JWT and the token never leave this process: no printing, no files, no subprocesses.
The minted token is narrowed to this repository and four permissions, and the response is
checked to match exactly before the token is used.
"""

from __future__ import annotations

import base64
import json
import os
import stat
import sys
import time
import warnings
from pathlib import Path

from .github import API, GitHub, GitHubError, Refused, redact

APP_ID_ENV = "FORGE_APP_ID"
APP_KEY_ENV = "FORGE_APP_KEY_FILE"
PERMISSIONS = {"contents": "write", "pull_requests": "write", "issues": "write", "metadata": "read"}


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def check_key_file(path: Path, root: Path) -> None:
    """Refuse a key file in the repository, behind a symlink, or open to other users."""
    if path.is_symlink():
        raise Refused(f"{APP_KEY_ENV} must not be a symlink")
    real, repo = path.resolve(), root.resolve()
    if real.is_relative_to(repo):
        raise Refused(f"{APP_KEY_ENV} must be outside the repository")
    if not real.is_file():
        raise Refused(f"{APP_KEY_ENV} is not a file")
    if sys.platform == "win32":
        warnings.warn("file ownership and mode checks are skipped on Windows", stacklevel=2)
        return
    st, parent = os.stat(real), os.stat(real.parent)
    if st.st_uid != os.getuid():
        raise Refused(f"{APP_KEY_ENV} is not owned by the current user")
    if st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise Refused(f"{APP_KEY_ENV} is readable by group or others (chmod 600)")
    if parent.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise Refused(f"the directory holding {APP_KEY_ENV} is writable by group or others")


def make_jwt(app_id: str, key_pem: bytes, now: float | None = None) -> str:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    key = serialization.load_pem_private_key(key_pem, password=None)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise Refused("the App key must be an RSA private key")
    t = int(now if now is not None else time.time())
    header = _b64(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode())
    claims = _b64(json.dumps({"iat": t - 60, "exp": t + 540, "iss": app_id}, separators=(",", ":")).encode())
    signing_input = f"{header}.{claims}".encode()
    sig = key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    return f"{header}.{claims}.{_b64(sig)}"


def mint(repo: str, root: Path, base: str = API, api_factory=GitHub) -> str:
    """Return an installation token for `repo` only, with exactly PERMISSIONS."""
    app_id = os.environ.get(APP_ID_ENV, "").strip()
    key_file = os.environ.get(APP_KEY_ENV, "").strip()
    if not app_id or not key_file:
        raise Refused(f"set FORGE_BOT_TOKEN, or both {APP_ID_ENV} and {APP_KEY_ENV}")
    path = Path(key_file).expanduser()
    check_key_file(path, root)
    jwt = make_jwt(app_id, path.read_bytes())
    api = api_factory(repo, jwt, base)
    try:
        # A JWT works only on App endpoints, so the repository is named, not looked up by id.
        inst = api.request("GET", f"repos/{repo}/installation")
        res = api.request("POST", f"app/installations/{int(inst['id'])}/access_tokens",
                          {"repositories": [repo.split("/", 1)[1]], "permissions": PERMISSIONS})
    except GitHubError as e:
        raise GitHubError(redact(str(e), jwt), e.status) from None
    except (KeyError, TypeError, ValueError) as e:
        raise GitHubError(f"unexpected response while minting the App token ({type(e).__name__})") from None
    token = str(res.get("token", "")) if isinstance(res, dict) else ""
    perms = res.get("permissions") if isinstance(res, dict) else None
    repos = [r.get("full_name", "").lower() for r in res.get("repositories") or [] if isinstance(r, dict)] \
        if isinstance(res, dict) else []
    if not token or perms != PERMISSIONS or repos != [repo.lower()]:
        raise Refused("the minted token's permissions or repositories differ from what was asked; not using it")
    return token
