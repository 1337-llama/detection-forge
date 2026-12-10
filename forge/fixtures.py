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
# Windows event XML namespaces seen in public captures (the 2006 one appears in
# some forwarded exports). Anything else is rejected rather than guessed.
EVENT_NAMESPACES = ("http://schemas.microsoft.com/win/2004/08/events/event",
                    "http://schemas.microsoft.com/win/2006/08/events/event")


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
    ns_uri = root.tag[1:].split("}", 1)[0] if root.tag.startswith("{") else ""
    if ns_uri not in EVENT_NAMESPACES:
        raise FixtureError(f"unexpected event namespace: {ns_uri or '(none)'}")
    NS = "{" + ns_uri + "}"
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


def iter_attack_data_xml(path: Path, skipped: list[int] | None = None):
    """Yield one flattened event per <Event>...</Event> record.

    Most records are one line, but a field such as CommandLine can contain
    newlines, so a record continues until a line ends with </Event>. Some
    attack_data files mix in non-XML lines (JSON events, separators); a line
    outside a record that does not start with <Event is skipped and, if
    `skipped` is given, counted in skipped[0].
    """
    buf: list[str] = []
    size = start = 0
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for n, line in enumerate(f, 1):
            line = line.rstrip("\r\n")
            if not buf:
                if not line.strip():
                    continue
                if not line.lstrip().startswith("<Event"):
                    if skipped is not None:
                        skipped[0] += 1
                    continue
                start = n
            buf.append(line)
            size += len(line) + 1
            if size > MAX_INPUT_LINE:
                raise FixtureError(f"{path}:{start}: event longer than {MAX_INPUT_LINE} bytes")
            if line.rstrip().endswith("</Event>"):
                try:
                    ev = flatten_xml_event("\n".join(buf).strip())
                except ET.ParseError as e:
                    raise FixtureError(f"{path}:{start}: malformed event XML: {e}") from None
                yield ev
                buf, size = [], 0
    if buf:
        raise FixtureError(f"{path}:{start}: unterminated event at end of file")


def to_jsonl(events: list[dict]) -> bytes:
    return "".join(json.dumps(e, sort_keys=True, ensure_ascii=False) + "\n" for e in events).encode()


def sidecar_path(jsonl: Path) -> Path:
    return jsonl.with_name(jsonl.name[: -len(".jsonl")] + ".provenance.yml")


def import_attack_data(src: Path, out: Path, where: list[Where], limit: int | None,
                       origin: str, url: str | None, license_id: str, source: str = "public-dataset",
                       benign_reason: str | None = None, today: str | None = None,
                       exclude: list[Where] | None = None, every: int = 1) -> int:
    """Keep events matching all `where` and no `exclude`; then every `every`-th of those."""
    if every < 1:
        raise FixtureError("--every must be >= 1")
    exclude = exclude or []
    events, kept, skipped = [], 0, [0]
    for ev in iter_attack_data_xml(src, skipped):
        if all(w.matches(ev) for w in where) and not any(x.matches(ev) for x in exclude):
            kept += 1
            if (kept - 1) % every:
                continue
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
        "filters": ([f"xml-only (skipped {skipped[0]} non-XML lines)"] if skipped[0] else [])
                   + [str(w) for w in where] + [f"not {x}" for x in exclude]
                   + ([f"every={every}"] if every > 1 else []) + ([f"limit={limit}"] if limit else []),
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
