"""Sabotage gate (spec 009 AC-7 to AC-9, DESIGN.md §5.5, D-15, ADR-0007).

A flagged PR passes only on one of two paths, both bound to the current head SHA:
  (a) the latest head-SHA review of a non-bot CODEOWNER of /rules/ is APPROVED;
  (b) the head commit is a signed, empty acknowledgement commit whose signing key is
      listed for a non-bot CODEOWNER in the base commit's .github/forge-signers.txt.

Everything this module trusts (CODEOWNERS, forge-bots.txt, forge-signers.txt) is read from
the base commit, never the PR head. The GitHub API is reached through a small `Api` protocol,
so tests replay recorded responses.
"""

from __future__ import annotations

import base64
import binascii
import fnmatch
import hashlib
import json
import os
import struct
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

ACK_PHRASE = "sabotage-check: acknowledged"
WEB_FLOW = "web-flow"
RULES_PATH = "rules/"


class GateError(Exception):
    """Configuration or API error: the gate fails closed (exit 2)."""


class Api(Protocol):
    def get(self, path: str) -> object: ...


class GitHubApi:
    """REST GET with the workflow token (read-only permissions)."""

    def __init__(self, token: str | None = None, base: str = "https://api.github.com"):
        self.token = token if token is not None else os.environ.get("GITHUB_TOKEN", "")
        self.base = base.rstrip("/")

    def get(self, path: str) -> object:
        req = urllib.request.Request(f"{self.base}/{path.lstrip('/')}", headers={
            "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
            **({"Authorization": f"Bearer {self.token}"} if self.token else {})})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:  # fixed https base URL
                return json.loads(r.read().decode("utf-8"))
        except (OSError, ValueError) as e:
            raise GateError(f"GitHub API {path}: {e}") from e


# --- trust files (base commit) ------------------------------------------------------

def _codeowners_matches(pattern: str, path: str) -> bool:
    """The subset of CODEOWNERS patterns this repo uses: '*', directories, globs, anchored or not."""
    anchored = pattern.startswith("/")
    p = pattern.lstrip("/")
    if p in ("*", "**"):
        return True
    if p.endswith("/"):
        return path.startswith(p) if anchored else (path.startswith(p) or f"/{p}" in f"/{path}")
    if p.endswith("/**"):
        return path.startswith(p[:-2])
    if anchored or "/" in p:
        return fnmatch.fnmatchcase(path, p) or path.startswith(p + "/")
    return any(fnmatch.fnmatchcase(part, p) for part in path.split("/"))


def rules_owners(codeowners: str, path: str = RULES_PATH + "x.yml") -> set[str]:
    """Owners of a file under rules/: the last matching line wins (GitHub semantics).

    Team owners (`@org/team`) and email owners are ignored: the gate compares user logins.
    """
    owners: set[str] = set()
    for raw in codeowners.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        pattern, *who = line.split()
        if _codeowners_matches(pattern, path):
            owners = {w[1:].lower() for w in who if w.startswith("@") and "/" not in w}
    return owners


def read_list(text: str) -> list[list[str]]:
    rows = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if line:
            rows.append(line.split())
    return rows


def bots(text: str) -> set[str]:
    return {r[0].lower() for r in read_list(text)}


def signers(text: str) -> dict[str, set[str]]:
    """`forge-signers.txt`: one `<login> <fingerprint>` per line. GPG fingerprints are
    40 hex digits (spaces allowed in the file, removed here); SSH ones are `SHA256:<base64>`."""
    out: dict[str, set[str]] = {}
    for row in read_list(text):
        if len(row) < 2:
            raise GateError(f"forge-signers.txt: expected '<login> <fingerprint>', got {' '.join(row)!r}")
        out.setdefault(row[0].lower(), set()).add(normalize_fingerprint("".join(row[1:])))
    return out


def normalize_fingerprint(fp: str) -> str:
    fp = fp.strip()
    if fp.upper().startswith("SHA256:"):
        return "SHA256:" + fp[7:].rstrip("=")
    return fp.replace(" ", "").upper()


def is_bot(user: dict | None, bot_list: set[str]) -> bool:
    if not user:
        return True
    login = str(user.get("login") or "").lower()
    return user.get("type") == "Bot" or login.endswith("[bot]") or login in bot_list


# --- signature parsing ----------------------------------------------------------------

def _dearmor(sig: str, label: str) -> bytes:
    lines = sig.strip().splitlines()
    if not lines or lines[0].strip() != f"-----BEGIN {label}-----":
        raise ValueError("not " + label)
    body = []
    for line in lines[1:]:
        s = line.strip()
        if s.startswith("-----END"):
            break
        if not s or ":" in s or s.startswith("="):  # armor headers, blank line, CRC line
            continue
        body.append(s)
    return base64.b64decode("".join(body))


def _ssh_string(buf: bytes, i: int) -> tuple[bytes, int]:
    (n,) = struct.unpack(">I", buf[i:i + 4])
    return buf[i + 4:i + 4 + n], i + 4 + n


def ssh_fingerprint(sig: str) -> str:
    """SSHSIG blob: magic, version, publickey, ...; fingerprint as `ssh-keygen -l` prints it."""
    blob = _dearmor(sig, "SSH SIGNATURE")
    if blob[:6] != b"SSHSIG":
        raise ValueError("bad SSHSIG magic")
    pub, _ = _ssh_string(blob, 10)
    return "SHA256:" + base64.b64encode(hashlib.sha256(pub).digest()).decode().rstrip("=")


def _pgp_packets(data: bytes):
    i = 0
    while i < len(data):
        tag = data[i]
        if not tag & 0x80:
            raise ValueError("bad packet tag")
        if tag & 0x40:  # new format
            ptype, i = tag & 0x3F, i + 1
            first = data[i]
            if first < 192:
                n, i = first, i + 1
            elif first < 224:
                n, i = ((first - 192) << 8) + data[i + 1] + 192, i + 2
            elif first == 255:
                (n,), i = struct.unpack(">I", data[i + 1:i + 5]), i + 5
            else:
                raise ValueError("partial body lengths are not supported")
        else:  # old format
            ptype, ltype, i = (tag >> 2) & 0x0F, tag & 0x03, i + 1
            size = {0: 1, 1: 2, 2: 4}.get(ltype)
            if size is None:
                raise ValueError("indeterminate length")
            n = int.from_bytes(data[i:i + size], "big")
            i += size
        yield ptype, data[i:i + n]
        i += n


def _subpackets(buf: bytes):
    i = 0
    while i < len(buf):
        first = buf[i]
        if first < 192:
            n, i = first, i + 1
        elif first < 255:
            n, i = ((first - 192) << 8) + buf[i + 1] + 192, i + 2
        else:
            (n,), i = struct.unpack(">I", buf[i + 1:i + 5]), i + 5
        yield buf[i] & 0x7F, buf[i + 1:i + n]
        i += n


def pgp_issuer(sig: str) -> tuple[str | None, str | None]:
    """(issuer fingerprint, issuer key ID) from a v4 signature packet, upper-case hex."""
    data = _dearmor(sig, "PGP SIGNATURE")
    for ptype, body in _pgp_packets(data):
        if ptype != 2 or body[0] != 4:
            continue
        (hlen,) = struct.unpack(">H", body[4:6])
        hashed = body[6:6 + hlen]
        (ulen,) = struct.unpack(">H", body[6 + hlen:8 + hlen])
        unhashed = body[8 + hlen:8 + hlen + ulen]
        fpr = kid = None
        for area in (hashed, unhashed):
            for stype, sb in _subpackets(area):
                if stype == 33 and sb and sb[0] == 4 and fpr is None:
                    fpr = sb[1:21].hex().upper()
                elif stype == 16 and kid is None:
                    kid = sb[:8].hex().upper()
        return fpr, kid or (fpr[-16:] if fpr else None)
    raise ValueError("no v4 signature packet")


def signing_key(sig: str | None) -> tuple[str, str | None]:
    """('ssh'|'gpg'|'unknown', fingerprint or None)."""
    if not sig:
        return "unknown", None
    try:
        if "BEGIN SSH SIGNATURE" in sig:
            return "ssh", ssh_fingerprint(sig)
        if "BEGIN PGP SIGNATURE" in sig:
            return "gpg", pgp_issuer(sig)[0]
    except (ValueError, IndexError, struct.error, binascii.Error):
        return "unknown", None
    return "unknown", None


# --- evaluation -------------------------------------------------------------------------

@dataclass
class Trust:
    owners: set[str]
    bots: set[str]
    signers: dict[str, set[str]]

    @classmethod
    def from_base(cls, base_dir: Path) -> Trust:
        def read(rel: str) -> str:
            p = base_dir / rel
            return p.read_text(encoding="utf-8") if p.is_file() else ""
        co = read(".github/CODEOWNERS")
        if not co:
            raise GateError("base commit has no .github/CODEOWNERS")
        return cls(rules_owners(co), bots(read(".github/forge-bots.txt")), signers(read(".github/forge-signers.txt")))


@dataclass
class Result:
    passed: bool
    path: str  # "no-flags" | "approval" | "acknowledgement" | "none"
    detail: dict = field(default_factory=dict)
    reasons: list[str] = field(default_factory=list)

    def message(self) -> str:
        if self.path == "no-flags":
            return "sabotage-gate: pass (nothing flagged)"
        if self.path == "approval":
            return f"sabotage-gate: pass by approval from {self.detail['login']} (review {self.detail['review_id']})"
        if self.path == "acknowledgement":
            d = self.detail
            return (f"sabotage-gate: pass by signed acknowledgement from {d['login']} "
                    f"(commit {d['sha']}, key {d['fingerprint']})")
        return "sabotage-gate: FAIL; flagged changes need a CODEOWNER approval on the head commit or a signed " \
               "acknowledgement commit (DESIGN.md D-15).\n" + "\n".join(f"  - {r}" for r in self.reasons)


def reviews(api: Api, repo: str, pr: int) -> list[dict]:
    """Every page of the reviews API (AC-7a)."""
    out, page = [], 1
    while True:
        batch = api.get(f"repos/{repo}/pulls/{pr}/reviews?per_page=100&page={page}")
        if not isinstance(batch, list):
            raise GateError("reviews API returned a non-list")
        out.extend(batch)
        if len(batch) < 100:
            return out
        page += 1


def check_approval(all_reviews: list[dict], head_sha: str, trust: Trust) -> tuple[dict | None, str]:
    latest: dict[str, dict] = {}
    for r in all_reviews:
        if r.get("state") in ("DISMISSED", "PENDING") or r.get("commit_id") != head_sha:
            continue
        login = str((r.get("user") or {}).get("login") or "").lower()
        if login and (login not in latest or r.get("id", 0) > latest[login].get("id", 0)):
            latest[login] = r
    for login, r in sorted(latest.items()):
        if r.get("state") == "APPROVED" and login in trust.owners and not is_bot(r.get("user"), trust.bots):
            return r, ""
    return None, "approval: no current APPROVED review on the head commit from a non-bot CODEOWNER of /rules/"


def check_acknowledgement(api: Api, repo: str, head_sha: str, trust: Trust) -> tuple[dict | None, str]:
    """AC-7(b). Returns (detail, '') on pass, or (None, first unmet condition)."""
    c = api.get(f"repos/{repo}/commits/{head_sha}")
    if not isinstance(c, dict):
        raise GateError("commits API returned a non-object")
    commit = c.get("commit") or {}
    msg = str(commit.get("message") or "")
    if not msg.splitlines() or not msg.splitlines()[0].startswith(ACK_PHRASE):
        return None, f"acknowledgement: the head commit's message does not start with '{ACK_PHRASE}'"
    parents = c.get("parents") or []
    if len(parents) != 1:
        return None, "acknowledgement: the head commit must have exactly one parent"
    parent = api.get(f"repos/{repo}/commits/{parents[0]['sha']}")
    if not isinstance(parent, dict):
        raise GateError("commits API returned a non-object for the parent commit")
    if ((parent.get("commit") or {}).get("tree") or {}).get("sha") != (commit.get("tree") or {}).get("sha"):
        return None, "acknowledgement: the head commit changes files; it must be empty (git commit --allow-empty)"
    v = commit.get("verification") or {}
    if v.get("verified") is not True or v.get("reason") != "valid":
        return None, f"acknowledgement: signature not verified by GitHub (reason: {v.get('reason')})"
    author, committer = c.get("author"), c.get("committer")
    if not author or not committer:
        return None, "acknowledgement: commit email not linked to a GitHub account"
    a_login, c_login = str(author.get("login") or "").lower(), str(committer.get("login") or "").lower()
    if c_login == WEB_FLOW:
        return None, "acknowledgement: created through the GitHub web UI or API (committer web-flow)"
    if a_login != c_login:
        return None, "acknowledgement: author and committer differ"
    if a_login not in trust.owners:
        return None, f"acknowledgement: {a_login} is not a CODEOWNER of /rules/ on the base commit"
    if is_bot(author, trust.bots) or is_bot(committer, trust.bots):
        return None, f"acknowledgement: {a_login} is a bot"
    listed = trust.signers.get(a_login, set())
    kind, fpr = signing_key(v.get("signature"))
    if fpr is not None and normalize_fingerprint(fpr) not in listed:
        return None, (f"acknowledgement: signing key {fpr} is not listed for {a_login} in the base "
                      ".github/forge-signers.txt")
    if kind == "ssh" and fpr is not None:
        # The SSHSIG blob carries the public key the signature verifies against.
        return {"login": a_login, "sha": head_sha, "fingerprint": normalize_fingerprint(fpr), "mode": "signature"}, ""
    # GPG: the issuer fingerprint subpacket is whatever the signer wrote, so a key registered on the
    # account but not listed could claim a listed fingerprint. GitHub's `verified` only proves that
    # some registered key signed, so every registered key must be listed (review of PR 21).
    ok, why = _fallback_all_keys_listed(api, a_login, listed)
    if not ok:
        return None, why
    if fpr is not None:
        return {"login": a_login, "sha": head_sha, "fingerprint": normalize_fingerprint(fpr),
                "mode": "gpg, every registered key listed"}, ""
    return {"login": a_login, "sha": head_sha, "fingerprint": "unreadable; every registered key listed",
            "mode": "fallback"}, ""


def _fallback_all_keys_listed(api: Api, login: str, listed: set[str]) -> tuple[bool, str]:
    """Pass only if every signing key registered on the login is listed (fail closed).

    Used for every GPG signature and whenever the signing key can't be read.

    VERIFY: endpoint names `users/{login}/gpg_keys` and `users/{login}/ssh_signing_keys` (spec 009 T1).
    """
    if not listed:
        return False, f"acknowledgement: no keys listed for {login} in the base .github/forge-signers.txt"
    try:
        gpg = api.get(f"users/{login}/gpg_keys")
        ssh = api.get(f"users/{login}/ssh_signing_keys")
    except GateError as e:
        return False, f"acknowledgement: signing key unreadable and registered keys unavailable ({e})"
    if not isinstance(gpg, list) or not isinstance(ssh, list):
        return False, "acknowledgement: signing key unreadable and registered keys unavailable"
    gpg_listed = {f[-16:] for f in listed if not f.startswith("SHA256:")}
    for k in gpg:
        for kid in [k.get("key_id"), *[s.get("key_id") for s in k.get("subkeys") or []]]:
            if kid and str(kid).upper() not in gpg_listed and k.get("can_sign", True):
                return False, f"acknowledgement: registered GPG key {kid} of {login} is not listed"
    for k in ssh:
        try:
            fpr = "SHA256:" + base64.b64encode(hashlib.sha256(
                base64.b64decode(str(k.get("key", "")).split()[1])).digest()).decode().rstrip("=")
        except (IndexError, binascii.Error):
            return False, f"acknowledgement: cannot read registered SSH key {k.get('id')} of {login}"
        if fpr not in listed:
            return False, f"acknowledgement: registered SSH signing key {fpr} of {login} is not listed"
    if not gpg and not ssh:
        return False, f"acknowledgement: {login} has no registered signing keys"
    return True, ""


def evaluate(flagged: bool, api: Api, repo: str, pr: int, head_sha: str, trust: Trust) -> Result:
    if not flagged:
        return Result(True, "no-flags")
    approval, why_a = check_approval(reviews(api, repo, pr), head_sha, trust)
    if approval is not None:
        return Result(True, "approval", {"login": approval["user"]["login"], "review_id": approval["id"]})
    ack, why_b = check_acknowledgement(api, repo, head_sha, trust)
    if ack is not None:
        return Result(True, "acknowledgement", ack)
    return Result(False, "none", reasons=[why_a, why_b])
