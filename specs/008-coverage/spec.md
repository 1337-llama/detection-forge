# Spec 008: Coverage generator and diff

| Field | Value |
|---|---|
| Status | In progress |
| Traces to | FR-006, FR-007 (coverage row), NFR-001, NFR-002, DESIGN.md §5.4, D-12, D-13, D-14 |
| Milestone | M3 |
| Depends on | Specs 001, 003, 005, 006 |

## Summary
`forge coverage` turns rule tags and fast-tier test results into an honest ATT&CK picture. Each technique gets one of three levels: **tagged** (an active rule carries the tag), **tested** (a rule with the tag has a passing TP case and no failing case), and **validated** (the passing TP runs on a `lab` or `public-dataset` fixture, not a `synthetic` one). The command writes an ATT&CK Navigator layer (format v4.5), a Markdown summary, and, with `--diff <ref>`, the techniques that gained or lost a level against a base ref. CI adds a coverage row to the PR comment, and a workflow on `main` builds the layer as an artifact.

## User stories
- As a SOC manager, I want tagged, tested and validated shown apart, so that a tag alone never reads as coverage (UC-04).
- As a reviewer, I want the PR comment to list techniques that lost a level, so that a change that quietly drops coverage is visible before merge.
- As a detection engineer, I want to open the layer in ATT&CK Navigator, so that I can show coverage without hand-editing JSON.

## Acceptance criteria (EARS)
- AC-1: THE command SHALL compute levels per technique ID from `attack.tNNNN[.NNN]` tags of rules whose status is not `unsupported` or `deprecated`, using these rules (D-12):
  - `tagged`: at least one such rule carries the tag.
  - `tested`: at least one such rule with the tag has a TP case with status `pass`, and none of that rule's cases has status `fail` or `error`.
  - `validated`: `tested`, and at least one passing TP case of a qualifying rule has **every** fixture it reads backed by a committed sidecar whose `source` is `lab` or `public-dataset`. Today a case reads exactly one fixture (`forge/schemas/test_case.schema.json`); if multi-fixture cases are added later, one synthetic fixture disqualifies the case, so a synthetic fixture can never be the one that fires. Pointer fixtures count up to `tested` only, because the pointer schema records no `source`.
  The highest level reached is the technique's level. Sub-techniques are scored at their own ID; a parent ID is scored only if a rule tags the parent directly (no roll-up).
- AC-2: WHEN `--results <tests.json>` is given, THE command SHALL read case results from that file (the `forge test --json-out` format). WHEN it is not given, THE command SHALL run the fast tier itself. Results from any tier other than `sqlite` SHALL be ignored, so that a backend-only run cannot raise a level (D-13).
- AC-3: THE command SHALL write `<out>/layer.json`, a Navigator layer with `versions.layer` `"4.5"`, `versions.attack` `"20"`, `versions.navigator` `"5.3.2"` (VERIFY: Navigator release 5.3.2 loads a layer with these `versions`; checked by the manual load in T7), `domain` `"enterprise-attack"`, scores 1 (tagged), 2 (tested) and 3 (validated), a gradient with `minValue` 0 and `maxValue` 3, three `legendItems`, and per technique a `comment` naming the rules and `metadata` entries for each rule ID, status and level. A parent technique with a scored sub-technique SHALL carry `showSubtechniques: true`.
- AC-4: THE command SHALL write `<out>/summary.md` with counts per level, a table of techniques (ID, name from the pinned ATT&CK bundle, level, rules), and a list of rules excluded by status. Technique names SHALL come from the bundle pinned in `forge/data/attack.lock`.
- AC-5: IF a rule tag is not an active technique in the pinned ATT&CK bundle, THEN THE command SHALL exit 2 naming the rule and tag. IF `--results` is missing, unreadable or fails its schema, THEN THE command SHALL exit 2.
- AC-6: WHEN `--diff <ref>` is given, THE command SHALL extract `rules/`, `tests/cases/`, `tests/benign/`, `fixtures/` and `pipelines/` at `<ref>` with `git archive` into a temporary directory, compute that tree's levels with the current `forge` code and the fast tier, and write `<out>/diff.json` and a "Changes" section in `summary.md` listing each technique whose level changed, with its old and new level (`none`, `tagged`, `tested`, `validated`). Pointer fixtures in the base run read the working tree's `.cache/fixtures/` only when the cached file's SHA-256 matches the base pointer; otherwise that base case is an `error`. IF `<ref>` does not resolve, THEN THE command SHALL exit 2.
- AC-7: Output SHALL be deterministic (NFR-002): techniques and rules sorted, JSON written with sorted keys, two-space indent and a trailing newline, and no timestamps, hostnames or absolute paths in any output. Two runs on the same commit SHALL produce byte-identical `layer.json`, `summary.md` and `diff.json`.
- AC-8: `ci.yml` SHALL run `forge coverage --results build/tests.json --diff <base sha>` after the fast tier, run it a second time into another directory and fail on any byte difference, and upload `coverage/` as an artifact. `forge summarize` SHALL add a `coverage` section (counts per level, and techniques gained or lost) to `summary.json`, validated by the summary schema, and `comment.yml` SHALL render it as one row plus a capped list of changed techniques. A loss is reported, not blocking; blocking belongs to the sabotage check (spec 009).
- AC-9: `.github/workflows/publish-coverage.yml` SHALL run on push to `main` with `permissions: contents: read`, actions pinned by SHA, and no secrets, and upload `layer.json` and `summary.md` as an artifact. Publishing to GitHub Pages is deferred (D-14).
- AC-10: THE coverage steps (both determinism runs, each including the `--diff` base computation) SHALL add under 30 seconds in total to the fast-tier CI job for the seed set (NFR-001 budget is 3 minutes for 50 rules), recorded in the build PR.

## Out of scope
- Publishing to GitHub Pages (D-14; revisit when the repository goes public at graduation).
- Blocking merges on coverage loss (spec 009 owns blocking).
- Detecting vacuous TN cases (a TN fixture with no events of the rule's log source). It needs the log-source part of each query evaluated apart from the detection, so it gets its own follow-up after spec 009. `tests/benign/TRIAGE.md` records the known ones until then.
- Data-source or log-source coverage views; per-tactic scoring.

## Known limitations
- **Multi-tag over-credit.** A rule tagged with several techniques credits all of them from the same passing TP, even if the fixture shows only one technique. Per-case technique attribution is a later refinement; the summary lists each technique's rules so a reader can see shared evidence.
- **Self-declared provenance.** Level 3 trusts the sidecar `source`. Spec 009 must flag any change, by any author, that adds a non-synthetic sidecar or changes a sidecar's `source`, for CODEOWNER review (DESIGN.md §16), so an agent cannot raise a technique to `validated` by relabeling a fixture.

## Open questions
None. Choices are recorded as D-12 to D-14 in DESIGN.md §14 with recommendations; the maintainer can override any of them on the spec PR.
