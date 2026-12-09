# Spec 001: Repo skeleton, rule conventions and `forge lint`

| Field | Value |
|---|---|
| Status | In review (becomes Ready when the maintainer approves the design PR and this PR) |
| Traces to | FR-001, NFR-002, NFR-003 (CODEOWNERS part), threats T-03 (CODEOWNERS part), T-04 |
| Milestone | M1 |
| Depends on | DESIGN.md v1.1 approved |

## Summary
Create the Python package and repository layout from DESIGN.md §4.3, and ship `forge lint`, which validates Sigma rules against the Sigma v2.1.0 schema, the project conventions in §5.1, the pinned ATT&CK bundle, and a regex safety check. Five seed rules for Windows credential access prove it works. This is the base every later spec builds on.

## User stories
- As a detection engineer, I want `forge lint` to tell me exactly what is wrong with a rule, so that I can fix it before CI does.
- As a reviewer, I want every rule to carry valid ATT&CK tags and required metadata, so that coverage numbers built on those tags are trustworthy.
- As the maintainer, I want protected paths owned in CODEOWNERS from day one, so that later automation can't change tooling unreviewed.

## Acceptance criteria (EARS)
- AC-1: THE repository SHALL contain the layout of DESIGN.md §4.3 (`rules/`, `tests/cases/`, `tests/benign/`, `fixtures/`, `pipelines/`, `forge/`, `agent/`, `coverage/`, `docs/adr/`), with a placeholder `README.md` in each empty directory.
- AC-2: THE `forge` package SHALL install with `uv sync` on Python ≥ 3.11 and expose a `forge` console command with a `lint` subcommand.
- AC-3: WHEN `forge lint` runs on a rule that is valid YAML, valid against the vendored Sigma v2.1.0 detection rule JSON schema, parsable by pySigma, and meets every §5.1 convention, THE command SHALL exit 0 and print nothing to stderr.
- AC-4: IF a rule file is not valid YAML or fails the Sigma JSON schema, THEN `forge lint` SHALL report the file, the failing path within the document, and the reason, and exit 1.
- AC-5: IF a rule is missing any required field from §5.1, has an `author` other than `detection-forge`, or has an `id` that is not a UUID, THEN `forge lint` SHALL report each violation with a stable code (`DF001`…) and exit 1.
- AC-6: IF a rule has no `attack.tNNNN[.NNN]` tag, or has a technique tag that does not exist (or is revoked or deprecated) in the pinned ATT&CK bundle, THEN `forge lint` SHALL report the tag and exit 1.
- AC-7: IF a rule under `rules/windows/credential_access/` lacks the `attack.credential-access` tag, THEN `forge lint` SHALL report it and exit 1.
- AC-8: IF a rule contains a `|re` value with a nested quantifier (for example `(a+)+`), a quantified group with overlapping alternatives (for example `(a|a)+` or `(a|ab)*`), or a pattern longer than 512 characters, THEN `forge lint` SHALL report it as unsafe and exit 1. Known limit: the check is pattern-based and does not prove a regex is safe; per-query timeouts (DESIGN.md T-04) remain the backstop.
- AC-9: IF two rules share an `id`, THEN `forge lint` SHALL report both files and exit 1.
- AC-10: WHEN the pinned ATT&CK bundle's SHA-256 does not match `forge/data/attack.lock`, THE command SHALL exit 2 with a message naming the expected and actual hashes.
- AC-11: THE command SHALL sort findings by file, code and path in both text and JSON output, and WHEN `forge lint --format json` is used, print them as a JSON array, so repeated runs on the same commit give byte-identical output (NFR-002).
- AC-12: THE repository SHALL contain five seed rules in `rules/windows/credential_access/` covering T1003.001, T1003.002, T1003.006, T1558.003 and T1552.002, each with `status: experimental`, and `forge lint rules/` SHALL pass on them.
- AC-13: THE repository SHALL contain a `.github/CODEOWNERS` file that assigns `.github/` (including `CODEOWNERS` itself), `forge/`, `pipelines/`, `tests/benign/` and `rules/` to the maintainer.
- AC-14: THE default branch SHALL have a ruleset requiring a pull request and code owner review before merge, with the maintainer (repository admin role) as the only bypass actor in "pull requests only" mode and no bypass for the bot account, and the repository SHALL document these exact settings in `docs/repo-settings.md`. Reason for the bypass: GitHub does not let a PR author approve their own PR, so without it a solo maintainer, and PRs opened under the maintainer's account, could never merge. Bypasses are recorded in the ruleset insights log, and the bypass is removed if a second maintainer joins.
- AC-15: IF the pinned ATT&CK bundle is not in the cache, THEN the integration test job SHALL fetch it with `scripts/fetch_attack.py` and fail, not skip, when the fetch or hash check fails.

## Out of scope
- Conversion (spec 002), CI workflow and PR comment (spec 003), test cases and fixtures (specs 004–006).
- The promotion check of FR-018 (spec 009), because it needs test results.

## Open questions
None.
