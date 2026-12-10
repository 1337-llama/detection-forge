# Plan 008: Coverage generator and diff

## Approach
1. `forge/coverage.py`: pure functions. `rule_tags(root)` → active rules with status and technique tags; `levels(rules, cases, results, provenance)` → `{technique: (level, [rule ids])}`; `layer(levels, names)`, `summary_md(...)`, `diff(old, new)`. No I/O inside the level logic, so table tests cover it.
2. `forge/attack.py`: add `load_technique_names()` next to `load_techniques()` (same hash-checked bundle).
3. `forge coverage --out DIR [--results FILE] [--diff REF]` in `forge/cli.py`. Without `--results`, call the existing fast-tier runner. `--diff` runs `git archive REF rules tests/cases tests/benign fixtures pipelines | tar -x` into a temporary directory and computes levels there with the fast tier.
4. `forge summarize --coverage coverage/` adds a `coverage` section; schema and `report.render` gain the row and a list of up to 20 changed techniques.
5. `ci.yml`: `fetch-depth: 0` on checkout so the base SHA is present, coverage step, byte-compare of two runs, artifact upload. New `publish-coverage.yml`.

## Modules and files
| Path | New/Changed | Responsibility |
|---|---|---|
| `forge/coverage.py` | New | Levels, layer, summary, diff |
| `forge/attack.py` | Changed | Technique names from the pinned bundle |
| `forge/cli.py` | Changed | `coverage` command; `summarize --coverage` |
| `forge/report.py`, `forge/schemas/summary.schema.json` | Changed | Coverage section and comment row |
| `.github/workflows/ci.yml` | Changed | Coverage step, determinism check, artifact |
| `.github/workflows/publish-coverage.yml` | New | Layer artifact on `main` |
| `tests/unit/test_coverage.py` | New | Level table tests, layer shape, determinism, diff |
| `tests/golden/coverage/` | New | Golden `layer.json` and `summary.md` for a small fixture tree |

## Test approach
| Acceptance criterion | Test type | Location |
|---|---|---|
| AC-1 | Table tests: tag only; TP pass; TP pass + TN fail; synthetic-only TP; public-dataset TP; pointer-only TP (stays tested); a case whose fixtures mix synthetic and public-dataset (not validated); unsupported rule; parent vs sub-technique | `test_coverage.py` |
| AC-2 | Unit: results file used; elastic/differential rows ignored; fast tier run when absent | `test_coverage.py` |
| AC-3, AC-4 | Golden files plus a JSON check of required layer fields | `tests/golden/coverage/` |
| AC-5 | Unit: unknown tag → exit 2; bad results file → exit 2 | `test_coverage.py` |
| AC-6 | Unit with a temporary git repo: commit, change a rule, diff shows the change; base TN cases pass (benign baseline and pipeline extracted); base pointer uses the cache only on a hash match; bad ref → exit 2 | `test_coverage.py` |
| AC-7 | Two runs compared byte for byte (unit and CI) | `test_coverage.py`, `ci.yml` |
| AC-8 | Summary schema and render tests; workflow test | `test_report.py`, `test_workflows.py` |
| AC-9 | Workflow test: trigger, permissions, pins, no secrets | `test_workflows.py` |
| AC-10 | CI step timing on the build PR | CI |

## Risks and mitigations
| Risk | Mitigation |
|---|---|
| A rule whose TN fails still counts as tested | AC-1 requires no failing case on the rule |
| A synthetic fixture inflates "validated" | Level 3 requires `lab` or `public-dataset` provenance; anti-circularity rules in §5.6 still apply |
| `--diff` runs current code on old data and a format change breaks it | Exit 2 with the parse error; the PR that changes a format updates the diff handling in the same PR |
| Navigator rejects the layer | Field set taken from the v4.5 format document; a manual load in Navigator is recorded as evidence in the build PR |
