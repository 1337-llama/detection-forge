# Spec 011: Agent planning and authoring loop

| Field | Value |
|---|---|
| Status | In progress |
| Traces to | FR-009, FR-010, FR-012, NFR-003, NFR-004, NFR-005 (trace records for these steps), T-01, T-10, R1, ADR-0004, DESIGN.md §4.4, §5.6, §5.7, §8, D-12, D-22, D-23, D-24, D-25 |
| Milestone | M4 |
| Depends on | Specs 004–006 (cases, fast tier, benign baseline), 008 (coverage), 009 (sabotage check), 010 (extraction, `ModelClient`, budget, cassettes) |

## Summary
`forge agent author --extraction build/extraction.json` turns a checked extraction (spec 010) into new candidate rules. **Planning is code** (D-22): it keeps behaviors whose technique is below `tested` and whose log source the pipelines support. **Authoring** (D-23) is one structured-output call per planned behavior, with no tools. The call returns a rule and a synthetic TP fixture. Code then writes them into a scratch worktree, runs lint, convert and the fast tier, and sends the errors back. The loop stops on a pass, after 5 iterations, or at the budget. The result is a branch-ready worktree and `build/authoring.json`. Opening the PR or issue is spec 012.

```mermaid
flowchart LR
  X[extraction.json] --> P[plan: code only]
  P -->|gaps| A[author call: no tools]
  A --> W[code writes files: path allowlist]
  W --> V[lint, convert, fast test]
  V -->|errors, iteration < 5, budget left| A
  V -->|pass| R[authoring.json + worktree]
  P -->|no gaps| R
```

## User stories
- As a threat intel analyst, I want the agent to draft rules only for techniques we don't already test and can actually see, so that its output is worth a review (UC-03, FR-009).
- As the maintainer, I want every agent rule to start `experimental` with clearly synthetic evidence that never counts as tested coverage, so that the agent can't grade its own work (R1, FR-012).

## Acceptance criteria (EARS)

### Planning (FR-009, D-22)
- AC-1: THE planner SHALL be code only (no model call). It SHALL read the extraction, the pinned ATT&CK bundle and the current coverage levels (spec 008, from a fast-tier report of the same tree), and mark each kept behavior `planned` only if all of these hold: `detectable_with_current_sources` is true; at least one of its ATT&CK IDs is below `tested`; and no planned behavior already targets the same (technique, log source) pair. Each other behavior SHALL get one skip reason: `not_detectable`, `already_tested` (with the existing rule IDs), or `duplicate`.
- AC-2: Planned behaviors SHALL be ranked by confidence (descending), then by technique ID, and capped by `--max-rules` (default 3); the rest get the skip reason `over_cap`. The plan SHALL be deterministic for the same inputs.
- AC-3: WHEN nothing is planned, THE command SHALL write `authoring.json` with the plan and its skip reasons and exit 1 without any model call (the §8.5 issue path in spec 012).

### Authoring call (D-23, D-25)
- AC-4: FOR each planned behavior, THE first iteration SHALL be one Messages API call through `ModelClient` with **no tools**, the default model `claude-sonnet-5-5`, an explicit `max_tokens` of 16000 and `output_config.effort` `high` (both overridable; the budget pre-check uses `max_tokens`), `fallbacks: "default"` with the spec 010 beta, and `output_config.format` set to `agent/schemas/authoring_model.schema.json`, which asks for `rule_yaml` (string), `tp_events` (1 to 20 events, each a JSON object serialized as a string, because structured outputs need a closed schema for objects; code parses each and requires a flat object), and `rationale` and `false_positives` (strings). IF the final `stop_reason` is `refusal`, THEN the behavior ends with status `refused`; IF it is `max_tokens`, THEN the iteration counts as failed with that error and partial JSON is not parsed (as spec 010 AC-6, AC-7). Before parsing, code SHALL reject `rule_yaml` over 16 KB (`safe_load` still expands aliases) and any `tp_events` object over 8 KB serialized, as validation errors.
- AC-5: THE prompt SHALL contain: the behavior (summary, ATT&CK IDs, log sources, evidence quote, which is still untrusted report text and SHALL keep the spec 010 delimiter neutralization); the project rule conventions (§5.1); the field names of the target log source (from `agent/log_fields.json`, since the pipelines map log sources but don't list fields); and up to 3 existing rules with the same log source as examples (§8.2), chosen by technique match first, then by file path. It SHALL NOT contain any file from `agent/eval/` or `tests/benign/` (NFR-003, D-11).
- AC-6: WHEN an iteration fails validation, THE next iteration SHALL resend the conversation with the previous answer and a user turn listing the errors (lint findings, conversion errors, and failed cases as case ID, fixture file and expected versus actual hit count), capped at 4 KB. The feedback SHALL NOT include event content from any fixture, so that no benign-baseline data reaches the model (AC-5, NFR-003). Iterations SHALL stop at `--max-iterations` (default 5, FR-010).

### Writing files (FR-012, NFR-003)
- AC-7: Code, not the model, SHALL write every file, and only under these paths in a scratch git worktree: `rules/<tactic dir>/agent_<slug>.yml` (the tactic directory that lint requires, §5.1; for a technique with several tactics, the first supported tactic in the bundle's kill-chain order; IF none is supported, THEN the behavior is skipped as `not_detectable`), `tests/cases/agent_<slug>.yml` and `fixtures/synthetic/agent/<slug>.jsonl` plus its `.provenance.yml`. `<slug>` SHALL be derived by code from the technique ID and a counter, keeping only `[a-z0-9_]`, never from model text alone. (T2: lint has no slug-from-title check, so the prefix needs no special case.) Any other path is a bug and SHALL abort the run (exit 2).
- AC-8: Before writing, code SHALL parse `rule_yaml` with a safe YAML loader and then overwrite: `id` (a new UUIDv4), `status: experimental`, `author: detection-forge` (the project handle that lint DF011 requires; agent origin is recorded in the fixture sidecar, the file prefix and the PR), `date` (UTC today), and the `attack.*` tags (from the behavior's validated IDs). It SHALL reject (as a validation error for the next iteration) a rule whose condition contains **any** `not`, whatever the selection is named; more than 3 selections; a `logsource` outside the behavior's log sources; or the `|re` modifier (the fast tier registers no REGEXP function, and model-written patterns would need a ReDoS-safe evaluator first). The fixture sidecar SHALL be `source: synthetic`, `origin: agent`, `license: CC0-1.0`, with the JSONL's SHA-256.
- AC-9: THE test case SHALL have one TP case on the synthetic fixture (`min_hits: 1`) and TN cases on **every** file of the benign baseline (`max_hits: 0`), which code chooses, not the model.

### Validation and evidence (FR-010, D-24, R1)
- AC-10: Validation SHALL run the project's own `forge lint`, `forge convert` and fast-tier `forge test` code on the worktree in-process, with no network access needed and no model-written code executed (D-25). An iteration passes only if lint has no errors, every backend converts, and every case of the new rule passes.
- AC-11: A TP case whose fixtures are all agent-written SHALL NOT raise its rule above `tagged` in `forge coverage` (D-24, amending D-12). A fixture counts as agent-written if its path is under `fixtures/synthetic/agent/` **or** its sidecar says `origin: agent`, so neither a moved file nor an edited sidecar alone lifts the cap. `forge coverage` and the CI comment SHALL show such rules as "agent, synthetic only".
- AC-12: Agent changes SHALL only add files. IF the worktree diff modifies or deletes any existing file, THEN the run SHALL abort (exit 2). The sabotage check (spec 009) SHALL report no flags on the worktree; IF it does, the behavior fails with the flags as errors. For a new rule the check has no base version to compare, so it mainly backs up the add-only guard (for example SB030 paths); the `not` rejection in AC-8 is the real control on the rule's content.

### Budget, output and trace (NFR-004, NFR-005)
- AC-13: Budget SHALL be shared by the whole run: `--budget` (default USD 1.00) minus the extraction cost recorded in its trace (`--run-id` joins the two). IF that trace or its cost is missing, THEN the command SHALL exit 2 rather than assume nothing was spent. Before **each** call, code SHALL count tokens and check the spec 010 worst case (input plus `max_tokens` on the priciest fallback candidate) against what remains, and stop authoring when it doesn't fit (`budget` stop reason).
- AC-14: `build/authoring.json` (schema `agent/schemas/authoring.schema.json`) SHALL list the plan with skip reasons, and for each planned behavior: status (`passed`, `failed`, `budget`, `refused`), iterations, the files written (passed only), the last errors, the rationale and false-positive notes (for the PR text in spec 012), and cost. THE command SHALL exit 0 if at least one rule passed, 1 if none did, 2 on configuration errors, 3 on API errors.
- AC-15: THE command SHALL append one trace record per call (`step: "author"`, behavior index, iteration) and one for the plan (`step: "plan"`, no tokens) to `agent/traces/<run_id>.jsonl`, in the spec 010 format.

### Tests without a model
- AC-16: Tests SHALL use a stub `ModelClient` and cassettes (spec 010 AC-13) to cover: plan skip reasons and ranking; a first-try pass; a fail-then-fix loop (lint error, then a TP miss); a run stopped at 5 iterations; a budget stop between iterations; a refusal; a model answer that tries to set `status: stable`, another `id`, or a `../` path in a field (all overwritten or ignored); a rule with `not` on a filter selection and another with `not` on a selection named like a positive one (both rejected); a rule using `|re` (rejected); oversized `rule_yaml` and `tp_events`; error feedback for a failed TN case that contains no event content from the benign file; a missing extraction trace (exit 2); a worktree that touches an existing file (abort); the coverage level of an agent-synthetic-only rule (`tagged`), including a fixture under `fixtures/synthetic/agent/` whose sidecar claims another origin, and an `origin: agent` fixture stored elsewhere.

## Known limitations
- **Synthetic TP evidence is circular.** The model writes both the rule and the event that proves it fires. That's why D-24 caps such rules at `tagged`, DF050 blocks promotion, and the held-out fixtures in the eval (spec 013) are the real measure. The PR text (spec 012) says so.
- **TN on the benign baseline shows little.** A rule can be narrow enough to miss both. Held-out TP fixtures (spec 013) and mutation tests (spec 016) address overfitting; this spec does not.

## Out of scope
- Opening the PR or issue, the PR template and trace attachment (spec 012); the eval harness (spec 013).
- Editing existing rules ("improvements" in FR-009): v0.1 only adds rules. An improvement is proposed as a new rule, and a human merges the two.
- Running validation in a container (D-25): revisit when any step executes model-written code or needs network.

## Open questions
None. Choices are recorded as D-22 to D-25 with recommendations; the maintainer can override any of them on the spec PR.
