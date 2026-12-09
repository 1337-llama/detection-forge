"""`forge lint`: run checks over rule files and report sorted findings."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

PROJECT_AUTHOR = "detection-forge"
REQUIRED_FIELDS = (
    "id", "title", "status", "description", "references", "author", "date",
    "tags", "logsource", "detection", "falsepositives", "level",
)
# Directory (relative to the repo) -> tactic tag every rule under it must carry.
TACTIC_DIRS = {"rules/windows/credential_access": "attack.credential-access"}
MAX_REGEX_LENGTH = 512


@dataclass(frozen=True, order=True)
class Finding:
    file: str
    code: str
    path: str
    message: str


@dataclass
class RuleFile:
    path: Path        # as given on disk
    rel: str          # path relative to the repo root, forward slashes
    text: str
    data: Any = None  # parsed YAML, or None if parsing failed


@dataclass
class LintContext:
    root: Path
    schema: dict
    techniques: frozenset[str]
    author: str = PROJECT_AUTHOR
    required_fields: tuple[str, ...] = REQUIRED_FIELDS
    tactic_dirs: dict[str, str] = field(default_factory=lambda: dict(TACTIC_DIRS))
    max_regex_length: int = MAX_REGEX_LENGTH


Check = Callable[[RuleFile, LintContext], list[Finding]]


def collect_rule_files(paths: list[Path], root: Path) -> list[RuleFile]:
    files: list[Path] = []
    for p in paths:
        if p.is_dir():
            files.extend(sorted(q for q in p.rglob("*") if q.suffix in (".yml", ".yaml")))
        else:
            files.append(p)
    out = []
    for f in sorted(set(files)):
        try:
            rel = f.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            rel = f.as_posix()
        out.append(RuleFile(path=f, rel=rel, text=f.read_text(encoding="utf-8")))
    return out


def run_lint(rule_files: list[RuleFile], ctx: LintContext) -> list[Finding]:
    from .checks import CROSS_FILE_CHECKS, PER_FILE_CHECKS

    findings: list[Finding] = []
    for rf in rule_files:
        for check in PER_FILE_CHECKS:
            result = check(rf, ctx)
            findings.extend(result)
            if result and check.__name__ in ("yaml_parse",):
                break  # nothing else can run on an unparsable file
    for cross in CROSS_FILE_CHECKS:
        findings.extend(cross(rule_files, ctx))
    return sorted(set(findings))


def format_findings(findings: list[Finding], fmt: str) -> str:
    findings = sorted(findings)
    if fmt == "json":
        return json.dumps([asdict(f) for f in findings], indent=2, sort_keys=True) + "\n"
    return "".join(
        f"{f.file}: {f.code}{' at ' + f.path if f.path else ''}: {f.message}\n" for f in findings
    )
