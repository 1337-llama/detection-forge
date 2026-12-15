"""Release preconditions (spec 017 AC-2, AC-4).

Usage: python scripts/check_release.py <tag> [root]
Run from a full clone (fetch-depth 0) checked out at the tagged commit.

AC-2: <tag> must be "v" + the version in pyproject.toml and forge/__init__.py,
and HEAD must be an ancestor of origin/main.
AC-4 (amended by D-35): the eval report is optional. With no report JSON in
agent/eval/reports/, nothing is printed and the release ships without one. If
report JSONs exist, the newest one that is evidence of a real run is printed;
if none of them is, exit 1, so a replayed or partial run is never shipped.
Without a report, the version's CHANGELOG.md section must contain the marker
phrase "agent quality is not measured".
"""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path

import jsonschema

REPORTS = Path("agent/eval/reports")
SCHEMA = Path("agent/schemas/eval_report.schema.json")
SET_DIR = Path("agent/eval/benchmarks/v1")
MIN_SCORED = 15
MAIN = "origin/main"
UNMEASURED = "agent quality is not measured"  # D-35 marker for a release without an eval report
SAFE_PATH = re.compile(r"[A-Za-z0-9._/-]+")


class ReleaseError(Exception):
    pass


def _git(root: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, check=False)


def is_ancestor(root: Path, a: str, b: str) -> bool:
    return _git(root, "merge-base", "--is-ancestor", a, b).returncode == 0


def versions(root: Path) -> tuple[str, str]:
    py = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
    m = re.search(r'^__version__ = "([^"]+)"$', (root / "forge/__init__.py").read_text(encoding="utf-8"), re.M)
    return py, m.group(1) if m else ""


def changelog_section(root: Path, version: str) -> str:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from release_notes import section

    path = root / "CHANGELOG.md"
    return (section(path.read_text(encoding="utf-8"), version) or "") if path.is_file() else ""


def check_tag(tag: str, root: Path, main: str = MAIN) -> str:
    py, init = versions(root)
    if tag != f"v{py}" or py != init:
        raise ReleaseError(f"tag {tag} must equal v<version>; pyproject.toml has {py}, forge/__init__.py has {init}")
    if not is_ancestor(root, "HEAD", main):
        raise ReleaseError(f"the tagged commit is not on {main}; release only reviewed, merged code")
    return py


def reject_reason(doc: dict, path: Path, root: Path, schema: dict) -> str | None:
    """None if the report is evidence of a real, complete run on the v1 set (AC-4)."""
    try:
        jsonschema.validate(doc, schema)
    except jsonschema.ValidationError as e:
        return f"schema: {e.message}"
    if doc.get("incomplete") is not False:
        return "incomplete run"
    if doc.get("cassettes") is not False:
        return "replayed cassettes"
    s = doc["set"]
    if not str(s.get("path", "")).rstrip("/").endswith(SET_DIR.as_posix()):
        return f"set is {s.get('path')}, not {SET_DIR}"
    set_file = root / SET_DIR / "set.yml"
    if not set_file.is_file() or s.get("sha256") != hashlib.sha256(set_file.read_bytes()).hexdigest():
        return "set.sha256 does not match the set at this commit"
    if not doc["model"].get("served"):
        return "no served model"
    scored = (s.get("by_status") or {}).get("scored", 0)
    if scored < MIN_SCORED:
        return f"{scored} scored entries, need {MIN_SCORED}"
    if not re.fullmatch(r"[0-9a-f]{40,64}", str(doc.get("commit", ""))) or not is_ancestor(root, doc["commit"], "HEAD"):
        return "report commit is not an ancestor of the tagged commit"
    if not path.with_suffix(".md").is_file():
        return "no Markdown twin"
    return None


def eval_report(root: Path) -> Path | None:
    schema = json.loads((root / SCHEMA).read_text(encoding="utf-8"))
    best: tuple[str, Path] | None = None
    reasons = []
    for p in sorted((root / REPORTS).glob("*.json")) if (root / REPORTS).is_dir() else []:
        try:
            doc = json.loads(p.read_text(encoding="utf-8"))
        except ValueError:
            reasons.append(f"{p.name}: not JSON")
            continue
        why = reject_reason(doc, p, root, schema) if isinstance(doc, dict) else "not an object"
        if why:
            reasons.append(f"{p.name}: {why}")
            continue
        stamp = str(doc.get("generated_at", ""))
        if best is None or stamp > best[0]:
            best = (stamp, p)
    if best is None:
        if not reasons:
            return None  # no report at all: allowed (D-35)
        detail = "; ".join(reasons)
        raise ReleaseError(f"no eval report in {REPORTS}/ is release evidence ({detail}); see spec 013 T7")
    return best[1]


def main(argv: list[str]) -> int:
    if len(argv) not in (2, 3):
        print(__doc__.strip(), file=sys.stderr)
        return 2
    root = Path(argv[2]) if len(argv) == 3 else Path(".")
    try:
        version = check_tag(argv[1], root)
        report = eval_report(root)
        if report is None and UNMEASURED not in changelog_section(root, version):
            raise ReleaseError(f"no eval report, so the CHANGELOG.md section for {version} must say "
                               f"{UNMEASURED!r} (D-35)")
        if report is not None:
            rel = report.relative_to(root).as_posix()
            if not SAFE_PATH.fullmatch(rel):  # it goes into GITHUB_OUTPUT and a shell command
                raise ReleaseError(f"report path {rel!r} has characters outside [A-Za-z0-9._/-]")
            print(rel)
    except ReleaseError as e:
        print(f"check_release: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
