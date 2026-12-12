"""ATT&CK coverage levels, Navigator layer, summary and diff (spec 008, FR-006).

Level rules (DESIGN.md D-12):
- tagged (1): an active rule (status not unsupported/deprecated) carries the tag.
- tested (2): such a rule has a passing TP case and none of its cases failed or errored
  (a case with no result counts as not passing).
- validated (3): tested, and a passing TP case reads only fixtures whose committed
  sidecar says `lab` or `public-dataset`. Pointers stop at tested (no `source` field).
A TP case whose fixtures are all agent-written (under fixtures/synthetic/agent/ or with
`origin: agent`) does not count: such a rule stays at tagged (D-24, spec 011 AC-11).
Sub-techniques are scored at their own ID; parents are never rolled up.
Only fast-tier (`sqlite`) results count (D-13).
"""

from __future__ import annotations

import json
import re
import subprocess
import tarfile
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .cases import UNTESTED_STATUSES, Case, is_pointer

LEVELS = ("none", "tagged", "tested", "validated")
VALIDATING_SOURCES = frozenset({"lab", "public-dataset"})
AGENT_FIXTURE_DIR = "fixtures/synthetic/agent/"
TAG_RE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)
DIFF_PATHS = ("rules", "tests/cases", "tests/benign", "fixtures", "pipelines")
NAVIGATOR_VERSION = "5.3.2"  # attack-navigator nav-app/package.json; layer 4.5 per globals.ts (spec 008 T7)
ATTACK_MAJOR = "20"
COLORS = {"none": "#ffffff", "tagged": "#fde68a", "tested": "#93c5fd", "validated": "#16a34a"}


class CoverageError(Exception):
    """Configuration problem: unknown tag, bad results file, bad ref (exit 2)."""


@dataclass(frozen=True)
class Rule:
    rule_id: str
    file: str
    title: str
    status: str
    techniques: tuple[str, ...]


@dataclass
class Technique:
    level: int = 0
    rules: list[tuple[str, str, int]] = field(default_factory=list)  # (rule id, status, rule level)


def load_rules(root: Path) -> list[Rule]:
    out = []
    for f in sorted((root / "rules").rglob("*.yml")):
        try:
            d = yaml.safe_load(f.read_text(encoding="utf-8"))
        except yaml.YAMLError:
            continue
        if not isinstance(d, dict) or not d.get("id"):
            continue
        techs = sorted({m.group(1).upper() for t in d.get("tags") or [] if (m := TAG_RE.match(str(t)))})
        out.append(Rule(str(d["id"]), f.relative_to(root).as_posix(), str(d.get("title", "")),
                        str(d.get("status", "")), tuple(techs)))
    return out


def check_tags(rules: list[Rule], active: frozenset[str] | set[str]) -> None:
    bad = [f"{r.file}: attack.{t.lower()} is not an active ATT&CK technique"
           for r in rules for t in r.techniques if t not in active]
    if bad:
        raise CoverageError("; ".join(bad))


def fixture_validates(root: Path, fixture: str) -> bool:
    """True only for a committed fixture whose sidecar source is lab or public-dataset."""
    if is_pointer(fixture) or not fixture.endswith(".jsonl"):
        return False
    side = root / (fixture[: -len(".jsonl")] + ".provenance.yml")
    try:
        meta = yaml.safe_load(side.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        return False
    return isinstance(meta, dict) and meta.get("source") in VALIDATING_SOURCES


def fixture_agent_written(root: Path, fixture: str) -> bool:
    """D-24: by path OR by the sidecar's origin, so neither a move nor a sidecar edit lifts the cap."""
    if fixture.startswith(AGENT_FIXTURE_DIR):
        return True
    if is_pointer(fixture) or not fixture.endswith(".jsonl"):
        return False
    side = root / (fixture[: -len(".jsonl")] + ".provenance.yml")
    try:
        meta = yaml.safe_load(side.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        return False
    return isinstance(meta, dict) and str(meta.get("origin", "")).strip().lower() == "agent"


def agent_only(root: Path, rule: Rule, cases: list[Case]) -> bool:
    """True when the rule has TP cases and every one reads only agent-written fixtures."""
    tps = [c for c in cases if c.rule_id == rule.rule_id and c.kind == "true_positive"]
    return bool(tps) and all(all(fixture_agent_written(root, fx) for fx in case_fixtures(c)) for c in tps)


def case_fixtures(c: Case) -> list[str]:
    """Every fixture a case reads. One today (test_case.schema.json); a list keeps the
    'all fixtures must validate' rule correct if multi-fixture cases are added."""
    return [c.fixture]


def rule_level(root: Path, rule: Rule, cases: list[Case], status: dict[tuple[str, str], str]) -> int:
    if not rule.techniques:
        return 0
    mine = [c for c in cases if c.rule_id == rule.rule_id]
    if any(status.get((c.rule_id, c.name)) != "pass" for c in mine):
        return 1
    tps = [c for c in mine if c.kind == "true_positive"
           and not all(fixture_agent_written(root, fx) for fx in case_fixtures(c))]
    if not tps:
        return 1
    if any(all(fixture_validates(root, fx) for fx in case_fixtures(c)) for c in tps):
        return 3
    return 2


def compute(root: Path, rules: list[Rule], cases: list[Case], results: list[dict]) -> dict[str, Technique]:
    status = {(r["rule_id"], r["case"]): r["status"] for r in results if r.get("tier", "sqlite") == "sqlite"}
    techs: dict[str, Technique] = {}
    for rule in rules:
        if rule.status in UNTESTED_STATUSES:
            continue
        lvl = rule_level(root, rule, cases, status)
        for t in rule.techniques:
            tech = techs.setdefault(t, Technique())
            tech.level = max(tech.level, lvl)
            tech.rules.append((rule.rule_id, rule.status, lvl))
    for tech in techs.values():
        tech.rules.sort()
    return dict(sorted(techs.items()))


def load_results(path: Path) -> list[dict]:
    import jsonschema

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise CoverageError(f"cannot read results file {path}: {e}") from e
    schema = json.loads((Path(__file__).parent / "schemas" / "test_results.schema.json").read_text())
    errs = list(jsonschema.Draft202012Validator(schema).iter_errors(data))
    if errs:
        raise CoverageError(f"results file {path} fails its schema: {errs[0].message}")
    return data["results"]


def layer(techs: dict[str, Technique], titles: dict[str, str]) -> dict:
    entries: dict[str, dict] = {}
    for tid, t in techs.items():
        entries[tid] = {
            "techniqueID": tid,
            "score": t.level,
            "comment": "Rules: " + ", ".join(titles.get(r, r) for r, _, _ in t.rules),
            "metadata": [{"name": "rule", "value": f"{r} ({s}, {LEVELS[lvl]})"} for r, s, lvl in t.rules],
        }
    for tid in list(entries):
        if "." in tid:
            parent = tid.split(".")[0]
            entries.setdefault(parent, {"techniqueID": parent})["showSubtechniques"] = True
    return {
        "name": "Detection Forge coverage",
        "description": "Levels: 1 tagged, 2 tested (passing TP, no failing case), "
                       "3 validated (passing TP on lab or public-dataset telemetry). See DESIGN.md D-12.",
        "domain": "enterprise-attack",
        "versions": {"attack": ATTACK_MAJOR, "navigator": NAVIGATOR_VERSION, "layer": "4.5"},
        "sorting": 3,
        "layout": {"layout": "side", "showID": True, "showName": True},
        "hideDisabled": False,
        "techniques": [entries[k] for k in sorted(entries)],
        "gradient": {"colors": [COLORS[l] for l in LEVELS], "minValue": 0, "maxValue": 3},
        "legendItems": [{"label": f"{i}: {LEVELS[i]}", "color": COLORS[LEVELS[i]]} for i in (1, 2, 3)],
    }


def diff(old: dict[str, Technique], new: dict[str, Technique], names: dict[str, str], base: str) -> dict:
    changes = []
    for tid in sorted(set(old) | set(new)):
        a = old[tid].level if tid in old else 0
        b = new[tid].level if tid in new else 0
        if a != b:
            changes.append({"technique": tid, "name": names.get(tid, ""), "old": LEVELS[a], "new": LEVELS[b]})
    rank = {n: i for i, n in enumerate(LEVELS)}
    return {
        "base": base,
        "gained": sum(rank[c["new"]] > rank[c["old"]] for c in changes),
        "lost": sum(rank[c["new"]] < rank[c["old"]] for c in changes),
        "changes": changes,
    }


def _md(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def summary_md(techs: dict[str, Technique], names: dict[str, str], rules: list[Rule],
               change: dict | None, agent_only_ids: frozenset[str] | set[str] = frozenset()) -> str:
    counts = {lvl: sum(t.level == i for t in techs.values()) for i, lvl in enumerate(LEVELS) if i}
    lines = ["# ATT&CK coverage", "",
             ("Levels follow DESIGN.md D-12: **tagged** (an active rule carries the tag), "
              "**tested** (a passing TP case and no failing case), **validated** "
              "(a passing TP case on `lab` or `public-dataset` telemetry)."), "",
             "| Level | Techniques |", "|---|---|"]
    lines += [f"| {lvl} | {n} |" for lvl, n in counts.items()]
    if change is not None:
        lines += ["", f"## Changes since `{_md(change['base'])}`", ""]
        if change["changes"]:
            lines += ["| Technique | Name | Before | After |", "|---|---|---|---|"]
            lines += [f"| {c['technique']} | {_md(c['name'])} | {c['old']} | {c['new']} |" for c in change["changes"]]
        else:
            lines.append("No technique changed level.")
    stems = {r.rule_id: Path(r.file).stem for r in rules}
    lines += ["", "## Techniques", "", "| Technique | Name | Level | Rules |", "|---|---|---|---|"]
    for tid, t in techs.items():
        rl = ", ".join(f"`{stems.get(r, r)}` ({LEVELS[lvl]}{'; agent, synthetic only' if r in agent_only_ids else ''})"
                       for r, _, lvl in t.rules)
        lines.append(f"| {tid} | {_md(names.get(tid, ''))} | {LEVELS[t.level]} | {rl} |")
    excluded = [r for r in rules if r.status in UNTESTED_STATUSES]
    lines += ["", "## Rules excluded by status", ""]
    lines += [f"- `{r.file}` ({r.status})" for r in excluded] or ["None."]
    return "\n".join(lines) + "\n"


def dump_json(data: dict) -> str:
    return json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


# --- base tree for --diff -------------------------------------------------

def _git(root: Path, *args: str, binary: bool = False):
    return subprocess.run(["git", "-C", str(root), *args], capture_output=True, check=False,
                          text=not binary)


def extract_base(root: Path, ref: str, dest: Path) -> str:
    """Extract DIFF_PATHS at `ref` into dest with git archive. Returns the commit SHA."""
    rev = _git(root, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}")
    if rev.returncode != 0:
        raise CoverageError(f"base ref '{ref}' does not resolve to a commit")
    sha = rev.stdout.strip()
    present = [p for p in DIFF_PATHS if _git(root, "cat-file", "-e", f"{sha}:{p}").returncode == 0]
    if not present:
        return sha
    arc = _git(root, "archive", "--format=tar", sha, "--", *present, binary=True)
    if arc.returncode != 0:
        raise CoverageError(f"git archive failed for {ref}: {arc.stderr.decode(errors='replace').strip()}")
    with tempfile.TemporaryFile() as tmp:
        tmp.write(arc.stdout)
        tmp.seek(0)
        with tarfile.open(fileobj=tmp) as tar:
            tar.extractall(dest, filter="data")
    return sha


def seed_pointer_cache(root: Path, base: Path) -> None:
    """Copy fetched pointer data into the base tree only when the hash matches the
    base pointer; otherwise that base case errors (spec 008 AC-6)."""
    from .fixtures import FETCH_CACHE, POINTER_DIR, pointer_cache_path, sha256_file

    for ptr in sorted((base / POINTER_DIR).glob("*.yml")):
        try:
            want = str((yaml.safe_load(ptr.read_text(encoding="utf-8")) or {}).get("sha256", ""))
        except yaml.YAMLError:
            continue
        src = root / FETCH_CACHE / (ptr.stem + ".jsonl")
        if src.is_file() and sha256_file(src) == want:
            dst = pointer_cache_path(base, ptr)
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(src.read_bytes())
