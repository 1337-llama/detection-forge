"""Fixture format, attack_data importer and pointer fetch (spec 004, ADR-0001/0005)."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

import yaml

MAX_FIXTURE_BYTES = 1_000_000
MAX_INPUT_LINE = 1_000_000
POINTER_DIR = Path("fixtures/pointers")
FETCH_CACHE = Path(".cache/fixtures")
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


class FixtureError(Exception):
    pass


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def flatten_xml_event(xml_text: str) -> dict:
    """One XML-rendered Windows event -> flat dict with native field names (AC-2).

    Only System and EventData/Data are read; UserData elements are skipped.

    ElementTree does not resolve external entities, and DOCTYPEs are rejected.
    """
    if "<!DOCTYPE" in xml_text or "<!ENTITY" in xml_text:
        raise FixtureError("DOCTYPE/ENTITY not allowed in event XML")
    root = ET.fromstring(xml_text)
    sys_ = root.find(f"{NS}System")
    if sys_ is None:
        raise FixtureError("event has no System element")

    def text(tag):
        el = sys_.find(f"{NS}{tag}")
        return el.text if el is not None else None

    prov = sys_.find(f"{NS}Provider")
    tc = sys_.find(f"{NS}TimeCreated")
    try:
        event_id = int(text("EventID"))
    except (TypeError, ValueError) as e:
        raise FixtureError(f"missing or non-integer EventID: {text('EventID')!r}") from e
    ev: dict = {
        "EventID": event_id,
        "Channel": text("Channel") or "",
        "Provider_Name": prov.get("Name", "") if prov is not None else "",
        "Computer": text("Computer") or "",
        "TimeCreated": tc.get("SystemTime", "") if tc is not None else "",
    }
    data = root.find(f"{NS}EventData")
    if data is not None:
        for d in data.findall(f"{NS}Data"):
            name = d.get("Name")
            if name and name not in ev:
                ev[name] = d.text or ""
    return ev


@dataclass(frozen=True)
class Where:
    field: str
    value: str
    contains: bool

    @classmethod
    def parse(cls, s: str) -> "Where":
        for sep, contains in (("~", True), ("=", False)):
            if sep in s:
                f, v = s.split(sep, 1)
                if f:
                    return cls(f, v, contains)
        raise FixtureError(f"bad --where '{s}': use Field=value or Field~substring")

    def matches(self, ev: dict) -> bool:
        if self.field not in ev:
            return False
        actual, want = str(ev[self.field]).lower(), self.value.lower()
        return want in actual if self.contains else actual == want

    def __str__(self) -> str:
        return f"{self.field}{'~' if self.contains else '='}{self.value}"


def iter_attack_data_xml(path: Path):
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for n, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            if len(line) > MAX_INPUT_LINE:
                raise FixtureError(f"{path}:{n}: line longer than {MAX_INPUT_LINE} bytes")
            yield flatten_xml_event(line)


def to_jsonl(events: list[dict]) -> bytes:
    return "".join(json.dumps(e, sort_keys=True, ensure_ascii=False) + "\n" for e in events).encode()


def sidecar_path(jsonl: Path) -> Path:
    return jsonl.with_name(jsonl.name[: -len(".jsonl")] + ".provenance.yml")


def import_attack_data(src: Path, out: Path, where: list[Where], limit: int | None,
                       origin: str, url: str | None, license_id: str, source: str = "public-dataset",
                       benign_reason: str | None = None, today: str | None = None) -> int:
    events = []
    for ev in iter_attack_data_xml(src):
        if all(w.matches(ev) for w in where):
            events.append(ev)
            if limit and len(events) >= limit:
                break
    data = to_jsonl(events)
    if len(data) > MAX_FIXTURE_BYTES:
        raise FixtureError(f"fixture would be {len(data)} bytes (max {MAX_FIXTURE_BYTES}); "
                           "narrow --where or lower --limit")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(data)
    side = {
        "source": source, "origin": origin, "license": license_id,
        "retrieved_at": today or dt.date.today().isoformat(),
        "sha256": sha256_bytes(data), "trimmed_from": sha256_file(src),
        "filters": [str(w) for w in where] + ([f"limit={limit}"] if limit else []),
    }
    if url:
        side["url"] = url
    if benign_reason:
        side["benign_reason"] = benign_reason
    sidecar_path(out).write_text(yaml.safe_dump(side, sort_keys=False), encoding="utf-8")
    return len(events)


def load_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def pointer_cache_path(root: Path, pointer: Path) -> Path:
    return root / FETCH_CACHE / (pointer.stem + ".jsonl")


def fetch_pointers(root: Path) -> list[str]:
    """Download every pointer into the cache and verify hashes. Returns error strings."""
    import jsonschema

    schema = json.loads((Path(__file__).parent / "schemas" / "pointer.schema.json").read_text())
    validator = jsonschema.Draft202012Validator(schema)
    errors = []
    for p in sorted((root / POINTER_DIR).glob("*.yml")):
        try:
            spec = yaml.safe_load(p.read_text(encoding="utf-8"))
        except yaml.YAMLError as e:
            errors.append(f"{p.name}: invalid YAML: {e}")
            continue
        bad = [e.message for e in validator.iter_errors(spec)]
        if bad:
            errors.append(f"{p.name}: invalid pointer: {'; '.join(bad)}")
            continue
        dest = pointer_cache_path(root, p)
        if dest.is_file() and sha256_file(dest) == spec["sha256"]:
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        try:
            with urllib.request.urlopen(spec["url"], timeout=120) as r:
                data = r.read(50_000_001)
        except Exception as e:
            errors.append(f"{p.name}: download failed: {e}")
            continue
        if len(data) > 50_000_000:
            errors.append(f"{p.name}: larger than 50 MB")
            continue
        if sha256_bytes(data) != spec["sha256"]:
            errors.append(f"{p.name}: hash mismatch: expected {spec['sha256']}, got {sha256_bytes(data)}")
            continue
        dest.write_bytes(data)
    return errors
