# Plan 005: Fast-tier test runner

## Approach
`forge/testing.py` reads cases (spec 004), gets SQLite queries from the spec 002 converter (cached), and runs each case in its own in-memory database. `COLLATE NOCASE` on every column makes `=` case-insensitive, and SQLite's `LIKE` is already case-insensitive for ASCII. Results are collected as dataclasses, then written to JUnit XML with sorted cases and timing in separate attributes.

## Modules and files
| Path | New/Changed | Responsibility |
|---|---|---|
| `forge/testing.py` | New | Load fixture, run query, compare, results |
| `forge/junit.py` | New | Deterministic JUnit XML |
| `forge/cli.py` | Changed | `test` subcommand |
| `forge/report.py`, `forge/schemas/summary.schema.json` | Changed | `tests` section; row-boundary truncation |
| `.github/workflows/ci.yml`, `comment.yml` | Changed | Run `forge test --require-coverage --junit`; paginate comment lookup |
| `tests/unit/test_testing.py` | New | Pass/fail/error, case-insensitivity, filters |

## Interfaces and data structures
```python
@dataclass(frozen=True, order=True)
class CaseResult: rule_id: str; case: str; kind: str; hits: int | None; status: str  # pass|fail|error
                  message: str; seconds: float
```

## Test approach
| Acceptance criterion | Test type | Test location |
|---|---|---|
| AC-1, AC-3, AC-4, AC-6 | unit | `test_testing.py` |
| AC-2 | unit, mixed-case fixture | `test_testing.py` |
| AC-5 | unit with a rule missing a benign TN | `test_testing.py` |
| AC-7 | unit (report, summary schema, truncation) + workflow test | `test_report.py`, `test_workflows.py` |
| AC-8 | CI timing; double-run compare | CI, `test_testing.py` |

## Risks and mitigations
| Risk | Mitigation |
|---|---|
| `COLLATE NOCASE` only folds ASCII | Windows fields in scope are ASCII; documented; differential tests in spec 007 catch drift |
| Regex case semantics | Sigma `re` is case-sensitive unless `|i`; REGEXP is left as the backend implements it |
