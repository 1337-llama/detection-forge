# Plan 011: Agent planning and authoring loop

## Approach
1. `forge/agent/plan.py`: load the extraction and coverage levels (reuse `forge/coverage.py` on a fast-tier run of the current tree), apply AC-1/AC-2, return the ranked plan with skip reasons.
2. `forge/agent/author.py`: prompt assembly (`agent/prompts/author_v1.md`), the iteration loop with the shared budget (reuse spec 010 `worst_case_cost`, `response_cost` and the fallback handling), conversation replay with error feedback.
3. `forge/agent/workspace.py`: scratch `git worktree` on a new branch, path allowlist writer, field overwrites (AC-8), case and sidecar generation (AC-9), add-only diff guard (AC-12).
4. Validation calls `forge.lint`, `forge.convert` and `forge.testing` as functions on the worktree, plus `forge.sabotage.check` against the starting commit.
5. `forge/coverage.py`: D-24 cap and the "agent, synthetic only" marker; summary and comment row update.
6. `forge agent author` in `forge/cli.py`; schemas in `agent/schemas/`.

## Modules and files
| Path | New/Changed | Responsibility |
|---|---|---|
| `forge/agent/plan.py` | New | Code-only planner |
| `forge/agent/author.py` | New | Authoring calls and loop |
| `forge/agent/workspace.py` | New | Worktree, allowlisted writes, overwrites, add-only guard |
| `forge/coverage.py`, `forge/report.py` | Changed | D-24 cap and marker |
| `agent/prompts/author_v1.md`, `agent/schemas/authoring_model.schema.json`, `agent/schemas/authoring.schema.json` | New | Prompt and schemas |
| `forge/cli.py` | Changed | `forge agent author` |
| `tests/unit/test_agent_plan.py`, `test_agent_author.py`, `test_agent_workspace.py` | New | AC-1–AC-16 |

## Test approach
| Acceptance criterion | Test type | Location |
|---|---|---|
| AC-1–AC-3 | Table tests on fictional extractions against the seed rules | `test_agent_plan.py` |
| AC-4–AC-6, AC-13–AC-15 | Stub `ModelClient`; request shape, loop, budget | `test_agent_author.py` |
| AC-7–AC-9, AC-12 | Temporary repo; hostile model answers | `test_agent_workspace.py` |
| AC-10, AC-11 | Real lint/convert/test on a fictional rule; coverage level | `test_agent_author.py`, `test_coverage.py` |

## Risks and mitigations
| Risk | Mitigation |
|---|---|
| The model writes a rule that matches only its own fixture | D-24 cap; held-out eval (spec 013); reviewer sees the fixture |
| Injection in the evidence quote steers the rule (for example toward an exclusion) | No tools; filters under `not` rejected (AC-8); sabotage check on the worktree (AC-12); human review |
| Costs run past the budget across steps | Shared budget with a pre-check before every call (AC-13) |
| Field names drift from the pipelines | Field names in the prompt come from the pipeline file, and conversion errors feed the next iteration |
