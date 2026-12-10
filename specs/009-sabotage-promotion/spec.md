# Spec 009: Sabotage check and promotion check

| Field | Value |
|---|---|
| Status | In progress |
| Traces to | FR-017, FR-018, FR-007 (sabotage row), T-02, T-11, NFR-003, DESIGN.md §5.5, §5.6, §16, D-09, D-15, D-16, D-17 |
| Milestone | M3 |
| Depends on | Specs 001, 003, 004, 005, 008 |

## Summary
`forge sabotage-check --base <ref>` compares every changed rule, test case and fixture with the base and flags any change that could make a detection fire less, or make the evidence for it weaker. A flagged PR fails the `sabotage-gate` job until the maintainer approves or acknowledges the current head commit. The check runs trusted code from the base branch against the PR tree, so a PR cannot weaken the checker that judges it. `forge lint --promotion-report` rejects any rule at status `test` or `stable` that is not at coverage level `validated` (spec 008).

## User stories
- As a reviewer, I want a PR that narrows a rule to be blocked with the reason and the TP cases to recheck, so that a quiet exclusion cannot merge unseen (UC-05, T-02).
- As the maintainer, I want an injected agent run unable to unblock its own PR, so that the gate holds even if the agent is compromised (T-11).
- As the maintainer, I want promotion to `test` refused without real telemetry, so that a status reflects evidence (UC-06, FR-018).

## Acceptance criteria (EARS)

### Sabotage check (FR-017)
- AC-1: THE check SHALL load the old and new version of every rule changed between `<base>` and the working tree, matched by `id` (so a file move is not a delete plus an add), parse both with pySigma, and classify the `detection` and `logsource` change as `additive` or `flagged`. Only these changes are `additive`:
  - (a) no change to `detection` or `logsource`;
  - (b) values appended to a field of a selection that is referenced only positively (no `not` above it in the parsed condition), with that field's modifiers unchanged and no `|all` modifier on it;
  - (c) a new map appended to a positive selection that is a list of maps (an extra OR branch);
  - (d) a new selection that appears only as a new `or` branch at the top of the condition (`C` becomes `C or new` or `(C) or new`), or that is picked up by an existing positive `1 of <pattern>` selector. In both forms, no negative selector (`not 1 of <pattern>`, `not all of <pattern>`) in the new condition may match the new selection's name; if one does, the addition is a filter and is flagged `SB002`.
- AC-2: Everything else in `detection` or `logsource` SHALL be flagged with a reason code, including at least: a new `not` branch or filter (`SB001`); values added to, or a map added to, a selection under `not` (`SB002`); values removed from a selection (`SB003`); a field added to a selection, an extra AND (`SB004`); a changed modifier on an existing field, including `contains` to `startswith`, `endswith` or exact, and adding `|all` (`SB005`); `1 of` to `all of`, or any other change to the condition not covered by AC-1(d) (`SB006`); a renamed selection (`SB007`; flagged rather than resolved, because renaming plus editing in one change is how a narrowing hides); any `logsource` change (`SB008`); a status move to `deprecated` or `unsupported` (`SB009`); a rule deleted (`SB010`); a rule that fails to parse in either version (`SB011`).
- AC-3: THE check SHALL also flag evidence changes: a TP case deleted, or its `fixture` or `expect` changed, for a rule that exists in the base (`SB020`); a TN case's `max_hits` raised, or a TN case deleted or its `fixture` changed (`SB021`); a committed fixture or sidecar that exists in the base changed or deleted, including every file under `tests/benign/` (baseline files, sidecars, `README.md` and `TRIAGE.md`) (`SB022`); a sidecar added or changed whose `source` is `lab` or `public-dataset` (`SB023`; spec 008 gives these level 3, and the `source` field is self-declared, per DESIGN.md §16); and any change to the code or data that decides what a rule matches: `pipelines/`, `forge/convert.py`, `forge/esql.py`, `forge/testing.py`, `forge/fixtures.py`, `forge/cases.py`, `forge/coverage.py`, `forge/lint/`, `uv.lock`, or the golden queries under `tests/golden/convert/` (`SB030`, one PR-level flag listing the changed paths, since a pipeline or evaluator change can narrow every rule at once, and the `DF050` promotion check runs the PR's own lint and coverage code).
- AC-4: THE command SHALL write a JSON report (schema in `forge/schemas/sabotage.schema.json`) listing, for each flagged rule, the rule ID and file, each reason code with a one-line explanation, and the rule's TP cases in the base. It SHALL exit 0 when nothing is flagged, 1 when anything is, and 2 on a configuration error such as an unresolvable ref. Output SHALL be deterministic (sorted, no timestamps).
- AC-5: A table test SHALL cover every reason code with at least one rule pair, plus each additive case in AC-1, plus a pure metadata change (title, references, tags) and a file move with no content change. Each flag SHALL be checked against a fast-tier run in the test: for each SB001–SB007 sample, a TP event that matched the old rule and not the new one exists in the test, or the test states why the change is flagged without one (renames and condition rewrites can be equivalent).

### Gate (FR-017, D-09, D-15, D-16)
- AC-6: `ci.yml` SHALL have a `sabotage-gate` job triggered by `pull_request` and `pull_request_review`, with `permissions: contents: read, pull-requests: read`. It SHALL check out the base commit's tooling into one directory and the PR head into another, and run the **base** `forge sabotage-check` against the PR tree (D-16). A PR that changes `forge/` is checked by the code it replaces.
- AC-7: WHEN the report has flags, THE gate SHALL read every page of the reviews API (`per_page=100&page=N` until a short page), ignore reviews whose state is `DISMISSED` or `PENDING`, and keep only each reviewer's **latest** review whose `commit_id` is the current head SHA (a later `CHANGES_REQUESTED` or `COMMENTED` on the head replaces an earlier approval). It SHALL pass only if those reviews show either (a) a review with state `APPROVED` from a CODEOWNER of `/rules/` (read from the base commit's `.github/CODEOWNERS`) who is not a bot, or (b) **[Pending D-15 (on hold); the maintainer may replace this path]** a review with state `COMMENTED` by the PR author, who must be a non-bot CODEOWNER of `/rules/`, whose body starts with `sabotage-check: acknowledged` (the solo-maintainer path, D-15). A user is a bot if their `type` is `Bot`, their login ends in `[bot]`, or it is listed in `.github/forge-bots.txt` on the base commit. Labels, comments outside reviews, and reviews on older commits SHALL NOT count.
- AC-8: THE gate SHALL print which path passed it (no flags, approval, or acknowledgement), with the reviewer login and review ID, and `forge summarize` SHALL add a `sabotage` section that `comment.yml` renders as one row plus the flagged rules, reasons and TP cases (capped like the coverage list).
- AC-9: A unit test with recorded reviews API responses SHALL show the gate failing for: no review; an approval on an older SHA; an approval from a non-CODEOWNER; an approval from a bot; an acknowledgement from someone other than the PR author; an acknowledgement whose body does not start with the phrase; an acknowledgement when the PR author is a bot; an approval later superseded by the same reviewer's `CHANGES_REQUESTED` on the head SHA; a `DISMISSED` approval; an approval that appears only on the second page of results is still found. It SHALL pass for a CODEOWNER approval on the head SHA and for the author's acknowledgement on the head SHA.

### Promotion check (FR-018, D-17)
- AC-10: WHEN `forge lint --promotion-report <tests.json>` runs, THE lint SHALL report `DF050` for every rule whose status is `test` or `stable` and whose spec 008 rule level, computed from that report's `sqlite` results, is below `validated`. The message SHALL name the missing evidence (no passing TP, a failing case, or only synthetic or pointer fixtures).
- AC-11: `ci.yml` SHALL run lint after the fast tier with `--promotion-report build/tests.json`, so the report comes from the same commit and job. WHEN the report is missing or invalid, THEN every `test` or `stable` rule SHALL get `DF050` (fail closed).
- AC-12: A table test SHALL cover: an `experimental` rule with no TP (no finding); a `test` rule at level 3 (no finding); a `test` rule with only a synthetic TP (UC-06); a `stable` rule with a failing TN; a `test` rule with only a pointer TP; a missing report.

## Out of scope
- Semantic equivalence proving (SAT-style "old implies new"); the allow-list in AC-1 is deliberately conservative, and a false flag costs one review.
- Correlation rules and Sigma filters (`filter` documents), which the project does not use yet; IF either appears in a changed file, THEN the check SHALL flag it (`SB011`).
- Vacuous-TN detection (follow-up from spec 008).
- Applying the branch ruleset that makes `sabotage-gate` a required check: that is the maintainer's spec 001 AC-14 action, and without it the gate is advisory.

## Known limitations
- **Whoever holds the maintainer's token can acknowledge.** Path (b) proves the maintainer's account acted, not that a person did. AI sessions that act through the maintainer's account (such as Claude Code sessions in this project) SHALL NOT post the acknowledgement or approve a flagged PR; CLAUDE.md states this. The gate's guarantee is against the agent's bot account (T-11).
- **Workflow edits.** A PR can edit `ci.yml` itself. CODEOWNERS on `.github/` and the required-check ruleset cover this; until the ruleset is applied, the gate is advisory (DESIGN.md T-03).

## Open questions
- **D-15 is on hold for the maintainer.** Review of this spec showed that Claude Code sessions in this project open PRs and can post reviews as the maintainer's account, so path (b) can be met by the actors it most needs to exclude, with only a CLAUDE.md rule in the way. The alternative on the table is a signed empty acknowledgement commit at the head, signed with the maintainer's own key, rejecting signatures that GitHub adds to API-created commits (VERIFY: that API- and web-created commits carry a `web-flow` signature that the gate can detect). T5 is built to whichever path the maintainer picks; the rest of the spec does not depend on it.
- VERIFY for T1: GitHub lets a PR author submit a `COMMENT` review on their own PR (documented limits cover approving and requesting changes only); check with the REST "Create a review for a pull request" docs and one test PR, and fall back to an issue comment from the author tied to the head SHA in its text if not.
