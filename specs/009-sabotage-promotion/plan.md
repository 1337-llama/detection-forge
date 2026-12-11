# Plan 009: Sabotage check and promotion check

## Approach
1. **T1 spike (docs only):** confirm the `COMMENT` review path for PR authors (VERIFY in the spec) and the pySigma 2.4.0 condition classes (`ConditionAND`, `ConditionOR`, `ConditionNOT`, `ConditionIdentifier`, `ConditionSelector` in `sigma.conditions`, checked in the build environment) used for polarity.
2. `forge/sabotage.py`, pure functions:
   - `polarity(rule) -> {selection: {"+", "-"}}`: walk each parsed condition; a selection under any `ConditionNOT` is negative; selectors expand to the selections they match.
   - `classify(old, new) -> list[Flag]`: the AC-1 allow-list on the raw YAML `detection` (field keys split into name and modifiers), with polarity from the old and new parse; everything else maps to an SB code.
   - `evidence_flags(base_root, head_root)`: case and fixture comparisons (AC-3).
3. Base tree: reuse `forge.coverage.extract_base` (spec 008) for `rules/`, `tests/cases/` and `fixtures/`.
4. `forge sabotage-check --base REF [--root DIR] [--out FILE]` and `forge sabotage-gate --report FILE --repo OWNER/NAME --pr N --head-sha SHA [--author LOGIN]` (reviews API through `urllib`, token from `GITHUB_TOKEN`).
5. Promotion: lint stage `DF050` behind `--promotion-report`, reusing `forge.coverage.rule_level`.
6. Workflows: `ci.yml` gets the `sabotage-gate` job (two checkouts: base tooling, PR head data) and lint after the fast tier; summary schema and comment row.

## Modules and files
| Path | New/Changed | Responsibility |
|---|---|---|
| `forge/sabotage.py` | New | Polarity, rule classification, evidence flags, report |
| `forge/gate.py` | New | CODEOWNERS parse, bot check, review evaluation |
| `forge/lint/` | Changed | `DF050` promotion stage |
| `forge/cli.py` | Changed | `sabotage-check`, `sabotage-gate`, `lint --promotion-report` |
| `forge/schemas/sabotage.schema.json`, `summary.schema.json`, `forge/report.py` | New/Changed | Report format, summary section, comment row |
| `.github/workflows/ci.yml` | Changed | `sabotage-gate` job; lint after tests |
| `.github/forge-bots.txt` | New | Bot logins that never count as reviewers |
| `.github/forge-signers.txt` | New | `login fingerprint` pairs for keys that may sign an acknowledgement commit; the maintainer fills it in |
| `tests/unit/test_sabotage.py`, `test_gate.py`, `test_promotion.py` | New | Table tests (AC-5, AC-9, AC-12) |
| `CLAUDE.md` | Changed | AI sessions never create an acknowledgement commit, approve a flagged PR, or edit the signer list |

## Test approach
| Acceptance criterion | Test type | Location |
|---|---|---|
| AC-1, AC-2, AC-5 | Table tests of rule pairs, each with a fast-tier check of a TP event lost or a stated reason; includes a new selection matched by both `1 of sel_*` and `not 1 of sel_*` | `test_sabotage.py` |
| AC-3 | Temporary git repo: delete a TP case, delete a TN case, swap a TN fixture, raise `max_hits`, edit a fixture, edit `tests/benign/TRIAGE.md`, add a `public-dataset` sidecar, edit `pipelines/forge.yml` and `uv.lock` (SB030) | `test_sabotage.py` |
| AC-4 | Schema validation, exit codes, byte-identical reruns | `test_sabotage.py` |
| AC-6 | Workflow test: triggers, permissions, two checkouts, base tooling path | `test_workflows.py` |
| AC-7, AC-9 | Recorded reviews and commits API responses: two pages, dismissed and superseded reviews, unsigned, `web-flow`-signed, other-user, non-empty and non-head acknowledgement commits | `test_gate.py` |
| AC-8 | Summary and render tests | `test_report.py` |
| AC-10–AC-12 | Table tests on a temporary tree | `test_promotion.py` |

## Risks and mitigations
| Risk | Mitigation |
|---|---|
| The allow-list misses an additive pattern and flags too much | A false flag costs one review; widen the allow-list only with a table test |
| A narrowing hides inside a rename or a condition rewrite | Renames and any condition change outside AC-1(d) are flagged, never resolved |
| The PR edits the checker | The gate runs the base commit's `forge` (D-16) |
| The PR edits `ci.yml` to drop the gate | CODEOWNERS on `.github/` and the required-check ruleset (maintainer action, spec 001 AC-14) |
| An AI session acknowledges on the maintainer's behalf | CLAUDE.md rule; acknowledgement documented as the maintainer's action only |
