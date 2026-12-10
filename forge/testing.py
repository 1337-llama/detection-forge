"""Fast-tier test runner on in-memory SQLite (spec 005, ADR-0002)."""

from __future__ import annotations

import re
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path

from .cases import Case, is_pointer, load_cases
from .fixtures import load_jsonl, pointer_cache_path

_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_SQL_WORDS = {
    "select", "from", "where", "and", "or", "not", "like", "escape", "in", "is", "null", "glob",
    "regexp", "between", "case", "when", "then", "else", "end", "as", "exists", "logs", "cidr",
    "lower", "upper", "instr", "json", "true", "false", "coalesce", "ifnull", "collate", "nocase",
}


@dataclass(frozen=True, order=True)
class CaseResult:
    rule_id: str
    case: str
    kind: str
    status: str  # pass | fail | error
    hits: int | None
    message: str
    known_fp: bool = False
    seconds: float = 0.0


def _strip_strings(sql: str) -> str:
    return re.sub(r"'(?:[^']|'')*'", "''", sql)


def referenced_columns(sql: str) -> set[str]:
    """Identifiers in a converted query that may be columns (quoted strings removed)."""
    cols = set()
    for m in re.finditer(r'"((?:[^"]|"")+)"|`((?:[^`]|``)+)`|' + _IDENT.pattern, _strip_strings(sql)):
        name = m.group(1) or m.group(2) or m.group(0)
        if m.group(0)[0] in "\"`" or name.lower() not in _SQL_WORDS:
            cols.add(name.replace('""', '"').replace("``", "`"))
    return cols


def _quote(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def run_query(sql: str, events: list[dict]) -> int:
    from sigma.backends.sqlite.runtime import register_cidr, register_sqlite_functions

    con = sqlite3.connect(":memory:")
    try:
        # Signatures pinned by pySigma-backend-sqlite in uv.lock: (connection).
        # Never swallow errors here: an unregistered REGEXP or CIDR would make
        # every |re or |cidr condition fail to run.
        register_sqlite_functions(con)
        register_cidr(con)
        cols = sorted({k for e in events for k in e} | referenced_columns(sql))
        con.execute("CREATE TABLE logs (" + ", ".join(f"{_quote(c)} TEXT COLLATE NOCASE" for c in cols) + ")")
        if events:
            con.executemany(
                f"INSERT INTO logs VALUES ({', '.join('?' * len(cols))})",
                [[None if e.get(c) is None else str(e[c]) for c in cols] for e in events],
            )
        return len(con.execute(sql).fetchall())
    finally:
        con.close()


def _fixture_events(root: Path, c: Case) -> list[dict]:
    if is_pointer(c.fixture):
        cached = pointer_cache_path(root, root / c.fixture)
        if not cached.is_file():
            raise FileNotFoundError(f"pointer not fetched; run `forge fixtures fetch` ({c.fixture})")
        return load_jsonl(cached)
    return load_jsonl(root / c.fixture)


def judge(c: Case, hits: int) -> tuple[str, str]:
    if c.min_hits is not None and hits < c.min_hits:
        return "fail", f"{hits} hit(s), expected at least {c.min_hits}"
    if c.max_hits is not None and hits > c.max_hits:
        return "fail", f"{hits} hit(s), expected at most {c.max_hits}"
    return "pass", f"{hits} hit(s)"


def run_cases(root: Path, queries: dict[str, str], cases: list[Case]) -> list[CaseResult]:
    results = []
    for c in sorted(cases, key=lambda c: (c.rule_id, c.name)):
        known_fp = c.kind == "true_negative" and (c.max_hits or 0) > 0
        t0 = time.perf_counter()
        if c.rule_id not in queries:
            results.append(CaseResult(c.rule_id, c.name, c.kind, "error", None,
                                      "no SQLite query for rule (conversion failed or rule missing)", known_fp))
            continue
        try:
            hits = run_query(queries[c.rule_id], _fixture_events(root, c))
            status, msg = judge(c, hits)
        except Exception as e:
            hits, status, msg = None, "error", f"{type(e).__name__}: {e}"
        results.append(CaseResult(c.rule_id, c.name, c.kind, status, hits, msg, known_fp,
                                  round(time.perf_counter() - t0, 4)))
    return results


def sqlite_queries(root: Path, rule_id: str | None = None) -> dict[str, str]:
    from .convert import CONFIG_PATH, convert_all, load_config

    targets = load_config(root / CONFIG_PATH)
    conv = convert_all([root / "rules"], targets, root, only_target="sqlite", only_rule=rule_id)
    return {c.rule_id: c.query.strip() for c in conv if c.query}


def load(root: Path, rule_id: str | None):
    cases, errors = load_cases(root)
    if rule_id:
        cases = [c for c in cases if c.rule_id == rule_id]
    return cases, errors
