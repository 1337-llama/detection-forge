"""Test case loading and checks (spec 004)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

import jsonschema
import yaml

from .fixtures import POINTER_DIR, sha256_file, sidecar_path

SCHEMAS = Path(__file__).parent / "schemas"
CASES_DIR = Path("tests/cases")
BENIGN_DIR = "tests/benign/"
LICENSE_ALLOWLIST = {"Apache-2.0", "MIT", "CC0-1.0"}


@dataclass(frozen=True)
class Case:
    rule_id: str
    name: str
    kind: str
    fixture: str
    min_hits: int | None
    max_hits: int | None
    file: str


def _schema(name: str) -> jsonschema.Draft202012Validator:
    return jsonschema.Draft202012Validator(json.loads((SCHEMAS / name).read_text(encoding="utf-8")))


def load_cases(root: Path) -> tuple[list[Case], list[str]]:
    v = _schema("test_case.schema.json")
    cases, errors = [], []
    seen: dict[tuple[str, str], str] = {}
    for f in sorted((root / CASES_DIR).glob("*.yml")):
        rel = f.relative_to(root).as_posix()
        try:
            data = yaml.safe_load(f.read_text(encoding="utf-8"))
        except yaml.YAMLError as e:
            errors.append(f"{rel}: invalid YAML: {e}")
            continue
        errs = sorted(v.iter_errors(data), key=lambda e: list(e.absolute_path))
        if errs:
            errors += [f"{rel}: {'/'.join(map(str, e.absolute_path)) or '(root)'}: {e.message}" for e in errs]
            continue
        for c in data["cases"]:
            key = (str(data["rule"]), c["name"])
            if key in seen:
                errors.append(f"{rel}: duplicate case name '{c['name']}' for rule {key[0]} "
                              f"(first in {seen[key]})")
                continue
            seen[key] = rel
            cases.append(Case(str(data["rule"]), c["name"], c["type"], c["fixture"],
                              c["expect"].get("min_hits"), c["expect"].get("max_hits"), rel))
    return cases, errors


def rule_ids(root: Path) -> dict[str, str]:
    out = {}
    for f in sorted((root / "rules").rglob("*.yml")):
        try:
            d = yaml.safe_load(f.read_text(encoding="utf-8"))
        except yaml.YAMLError:
            continue
        if isinstance(d, dict) and d.get("id"):
            out[str(d["id"])] = f.relative_to(root).as_posix()
    return out


def is_pointer(fixture: str) -> bool:
    return fixture.startswith(POINTER_DIR.as_posix() + "/") and fixture.endswith(".yml")


def check_integrity(root: Path, cases: list[Case]) -> list[str]:
    errors = []
    prov_v, ptr_v = _schema("provenance.schema.json"), _schema("pointer.schema.json")
    ids = rule_ids(root)
    for c in cases:
        if c.rule_id not in ids:
            errors.append(f"{c.file}: rule {c.rule_id} not found in rules/")
    for fx in sorted({c.fixture for c in cases}):
        p = root / fx
        if not p.is_file():
            errors.append(f"{fx}: fixture not found")
            continue
        if is_pointer(fx):
            spec = yaml.safe_load(p.read_text(encoding="utf-8"))
            errors += [f"{fx}: {e.message}" for e in ptr_v.iter_errors(spec)]
    # every committed JSONL under fixtures/ and tests/benign/ needs a valid sidecar
    for p in sorted([*(root / "fixtures").rglob("*.jsonl"), *(root / "tests/benign").rglob("*.jsonl")]):
        rel = p.relative_to(root).as_posix()
        side = sidecar_path(p)
        if not side.is_file():
            errors.append(f"{rel}: missing provenance sidecar {side.name}")
            continue
        meta = yaml.safe_load(side.read_text(encoding="utf-8"))
        errs = list(prov_v.iter_errors(meta))
        if errs:
            errors += [f"{side.relative_to(root).as_posix()}: {e.message}" for e in errs]
            continue
        if meta["license"] not in LICENSE_ALLOWLIST:
            errors.append(f"{rel}: license '{meta['license']}' not allowed for committed fixtures "
                          f"(allowed: {', '.join(sorted(LICENSE_ALLOWLIST))}); use a pointer")
        if sha256_file(p) != meta["sha256"]:
            errors.append(f"{rel}: SHA-256 does not match its sidecar")
        if rel.startswith(BENIGN_DIR) and meta["source"] == "synthetic":
            errors.append(f"{rel}: benign baseline fixtures can't be synthetic")
        if rel.startswith(BENIGN_DIR) and not meta.get("benign_reason"):
            errors.append(f"{rel}: benign baseline sidecar needs benign_reason")
    return errors


UNTESTED_STATUSES = frozenset({"unsupported", "deprecated"})


def rule_status(root: Path, rfile: str) -> str | None:
    try:
        d = yaml.safe_load((root / rfile).read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        return None
    return str(d.get("status")) if isinstance(d, dict) else None


def coverage_gaps(root: Path, cases: list[Case]) -> list[str]:
    """FR-005 gaps. Rules with Sigma status unsupported or deprecated are exempt:
    they stay in the repo (and count as tagged, not tested) but can't be proven."""
    gaps = []
    for rid, rfile in sorted(rule_ids(root).items(), key=lambda kv: kv[1]):
        if rule_status(root, rfile) in UNTESTED_STATUSES:
            continue
        mine = [c for c in cases if c.rule_id == rid]
        if not any(c.kind == "true_positive" for c in mine):
            gaps.append(f"{rfile}: no true_positive case")
        if not any(c.kind == "true_negative" for c in mine):
            gaps.append(f"{rfile}: no true_negative case")
        elif not any(c.kind == "true_negative" and c.fixture.startswith(BENIGN_DIR) for c in mine):
            gaps.append(f"{rfile}: no true_negative case on the benign baseline ({BENIGN_DIR})")
    return gaps
