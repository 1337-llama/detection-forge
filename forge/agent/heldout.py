"""Held-out TP fixtures for the eval (spec 013 AC-4, AC-5, D-32).

Pointers live in agent/eval/heldout/. The data is fetched, hash-checked and imported into a
cache outside the repository, so nothing the agent can read ever contains it.
"""

from __future__ import annotations

import hashlib
import json
import os
import urllib.request
from dataclasses import dataclass
from pathlib import Path

import yaml

POINTER_DIR = Path("agent/eval/heldout")
MAX_BYTES = 50_000_000


class HeldoutError(Exception):
    """Configuration or integrity problem (exit 2)."""


@dataclass(frozen=True)
class Pointer:
    name: str
    technique: str
    origin: str
    url: str
    sha256: str
    size: int


def cache_dir(root: Path) -> Path:
    base = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache")
    d = (base / "detection-forge" / "heldout").resolve()
    if d.is_relative_to(root.resolve()):
        raise HeldoutError(f"held-out cache {d} is inside the repository; set XDG_CACHE_HOME elsewhere")
    return d


def load_pointers(root: Path) -> list[Pointer]:
    import jsonschema

    path = Path(__file__).resolve().parents[2] / "agent" / "schemas" / "heldout.schema.json"
    schema = json.loads(path.read_text())
    v = jsonschema.Draft202012Validator(schema)
    out = []
    for p in sorted((root / POINTER_DIR).glob("*.yml")):
        d = yaml.safe_load(p.read_text(encoding="utf-8"))
        errs = [e.message for e in v.iter_errors(d)]
        if errs:
            raise HeldoutError(f"{p.name}: {'; '.join(errs)}")
        out.append(Pointer(p.stem, d["technique"], d["origin"], d["url"], d["sha256"], d["size"]))
    return out


def _download(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=120) as r:  # pointer schema pins the host
        data = r.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise HeldoutError(f"{url}: larger than {MAX_BYTES} bytes")
    return data


def fetch(root: Path, download=_download) -> list[str]:
    """AC-5: download, verify, import. Returns error strings (one per failed pointer)."""
    import tempfile

    from ..fixtures import FixtureError, iter_attack_data_xml, to_jsonl

    dest = cache_dir(root)
    dest.mkdir(parents=True, exist_ok=True)
    errors = []
    for p in load_pointers(root):
        out = dest / f"{p.name}.jsonl"
        stamp = dest / f"{p.name}.sha256"
        if out.is_file() and stamp.is_file() and stamp.read_text().strip() == p.sha256:
            continue
        try:
            data = download(p.url)
        except Exception as e:  # noqa: BLE001 (reported per pointer)
            errors.append(f"{p.name}: download failed: {e}")
            continue
        if hashlib.sha256(data).hexdigest() != p.sha256:
            errors.append(f"{p.name}: hash mismatch")
            continue
        with tempfile.NamedTemporaryFile(suffix=".log") as tmp:
            tmp.write(data)
            tmp.flush()
            try:
                events = list(iter_attack_data_xml(Path(tmp.name)))
            except FixtureError as e:
                errors.append(f"{p.name}: {e}")
                continue
        out.write_bytes(to_jsonl(events))
        stamp.write_text(p.sha256 + "\n")
    return errors


def check_ready(root: Path) -> int:
    """Fail fast before any agent step: every pointer has a cached file with a matching stamp.
    Reads only the stamp files, so no held-out event is loaded. Returns the pointer count."""
    dest = cache_dir(root)
    pointers = load_pointers(root)
    for p in pointers:
        stamp = dest / f"{p.name}.sha256"
        if not (dest / f"{p.name}.jsonl").is_file() or not stamp.is_file() or stamp.read_text().strip() != p.sha256:
            raise HeldoutError(f"held-out fixture {p.name} is not in the cache; run `forge agent eval fetch-heldout`")
    return len(pointers)


def events_by_technique(root: Path) -> dict[str, list[tuple[str, list[dict]]]]:
    """technique -> [(pointer name, events)] from the cache; missing cache is an error."""
    from ..fixtures import load_jsonl

    dest = cache_dir(root)
    out: dict[str, list[tuple[str, list[dict]]]] = {}
    for p in load_pointers(root):
        f = dest / f"{p.name}.jsonl"
        stamp = dest / f"{p.name}.sha256"
        if not f.is_file() or not stamp.is_file() or stamp.read_text().strip() != p.sha256:
            raise HeldoutError(f"held-out fixture {p.name} is not in the cache; run `forge agent eval fetch-heldout`")
        out.setdefault(p.technique, []).append((p.name, load_jsonl(f)))
    return out
