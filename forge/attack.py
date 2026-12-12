"""Pinned MITRE ATT&CK data: verify the bundle hash and list active technique IDs."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

DEFAULT_LOCK = Path(__file__).parent / "data" / "attack.lock"


class AttackDataError(Exception):
    """The ATT&CK bundle is missing or does not match the lock file."""


@dataclass(frozen=True)
class AttackLock:
    version: str
    url: str
    sha256: str
    path: str

    @classmethod
    def load(cls, lock_path: Path = DEFAULT_LOCK) -> "AttackLock":
        data = json.loads(Path(lock_path).read_text(encoding="utf-8"))
        return cls(**{k: data[k] for k in ("version", "url", "sha256", "path")})


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def bundle_path(lock: AttackLock, root: Path) -> Path:
    p = Path(lock.path)
    return p if p.is_absolute() else root / p


def load_techniques(lock: AttackLock, root: Path) -> frozenset[str]:
    """Return active (not revoked, not deprecated) technique IDs such as 'T1003.001'."""
    path = bundle_path(lock, root)
    if not path.is_file():
        raise AttackDataError(
            f"ATT&CK bundle not found at {path}. Run: python scripts/fetch_attack.py"
        )
    actual = sha256_file(path)
    if actual != lock.sha256:
        raise AttackDataError(
            f"ATT&CK bundle hash mismatch for {path}: expected {lock.sha256}, got {actual}"
        )
    bundle = json.loads(path.read_text(encoding="utf-8"))
    ids: set[str] = set()
    for obj in bundle.get("objects", []):
        if obj.get("type") != "attack-pattern":
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                ids.add(ref["external_id"].upper())
    return frozenset(ids)


def load_technique_tactics(lock: AttackLock, root: Path) -> dict[str, list[str]]:
    """Return {technique ID: [tactic shortnames]} for active techniques, in kill-chain order.

    Kill-chain order is the enterprise matrix's `tactic_refs` order; tactics the matrix doesn't
    list keep the bundle's own order after the listed ones.
    """
    active = load_techniques(lock, root)
    bundle = json.loads(bundle_path(lock, root).read_text(encoding="utf-8"))
    objs = bundle.get("objects", [])
    by_id = {o.get("id"): o for o in objs}
    order: list[str] = []
    for o in objs:
        if o.get("type") == "x-mitre-matrix" and not o.get("revoked"):
            order += [str(by_id.get(ref, {}).get("x_mitre_shortname", "")) for ref in o.get("tactic_refs", [])]
    rank = {s: i for i, s in enumerate(order) if s}
    out: dict[str, list[str]] = {}
    for obj in objs:
        if obj.get("type") != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        phases = [p["phase_name"] for p in obj.get("kill_chain_phases", [])
                  if p.get("kill_chain_name") == "mitre-attack" and p.get("phase_name")]
        for ref in obj.get("external_references", []):
            tid = str(ref.get("external_id", "")).upper()
            if ref.get("source_name") == "mitre-attack" and tid in active:
                out[tid] = sorted(dict.fromkeys(phases), key=lambda p: (rank.get(p, len(rank)), phases.index(p)))
    return out


def load_technique_names(lock: AttackLock, root: Path) -> dict[str, str]:
    """Return {technique ID: name} for active techniques, from the hash-checked bundle."""
    active = load_techniques(lock, root)  # verifies presence and hash
    bundle = json.loads(bundle_path(lock, root).read_text(encoding="utf-8"))
    names: dict[str, str] = {}
    for obj in bundle.get("objects", []):
        if obj.get("type") != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        for ref in obj.get("external_references", []):
            tid = str(ref.get("external_id", "")).upper()
            if ref.get("source_name") == "mitre-attack" and tid in active:
                names[tid] = str(obj.get("name", ""))
    return names
