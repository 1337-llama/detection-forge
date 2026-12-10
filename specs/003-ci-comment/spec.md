# Spec 003: CI workflow (lint, convert) and PR comment

| Field | Value |
|---|---|
| Status | In progress |
| Traces to | FR-007, NFR-001, NFR-003, threats T-03, T-13 |
| Milestone | M1 |
| Depends on | Specs 001, 002 |

## Summary
Run lint and convert on every pull request with read-only permissions, then post or update one summary comment from a separate `workflow_run` job that treats the CI artifact as untrusted (DESIGN.md §11). Later specs add test, coverage and sabotage sections to the same summary.

## User stories
- As a detection engineer, I want one PR comment that shows lint and conversion results, so that I don't dig through CI logs.
- As the maintainer, I want fork PRs to get comments without `pull_request_target`, so that untrusted code never runs with write access.

## Acceptance criteria (EARS)
- AC-1: WHEN a pull request is opened or updated, THE `ci.yml` workflow SHALL run `forge lint --format json` and `forge convert`, with `permissions: contents: read` and no secrets, and fail if either step fails.
- AC-2: THE `ci.yml` workflow SHALL upload `summary.json` (schema in `forge/schemas/summary.schema.json`) as an artifact, even when lint or convert fail.
- AC-3: WHEN `ci.yml` completes for a pull request, THE `comment.yml` workflow (`workflow_run` trigger, `pull-requests: write`, `actions: read`) SHALL post one comment, or update its earlier one found by a hidden marker, with lint findings and conversion results.
- AC-4: THE `comment.yml` workflow SHALL never check out or run pull request code, and SHALL pass the artifact only to `forge report` from the default branch's code. It SHALL find the PR from the event, not the artifact: the open PR whose head repository, head branch and head SHA match `workflow_run.head_repository`, `head_branch` and `head_sha` (because `workflow_run.pull_requests` is empty for fork PRs). IF no open PR matches, THEN it SHALL post nothing.
- AC-4a: IF `summary.commit` differs from `workflow_run.head_sha`, THEN THE job SHALL post nothing.
- AC-4b: WHEN updating, THE job SHALL only edit a comment that carries the marker **and** was authored by `github-actions[bot]`.
- AC-5: IF the artifact is larger than 1 MB, is not valid JSON, or fails the summary schema, THEN `forge report` SHALL produce a short "results unavailable" comment and exit 0, never interpolating artifact content into shell commands or file paths.
- AC-6: THE `forge report` command SHALL escape Markdown and HTML in all artifact strings, neutralize `@` mentions (insert a zero-width joiner after `@`), and cap the comment at 60,000 characters.
- AC-7: THE fast CI job SHALL finish in under 3 minutes on the seed rule set, measured from the job timing (NFR-001).
- AC-8: All third-party actions in both workflows SHALL be pinned to commit SHAs.

## Out of scope
- Test, coverage and sabotage sections (specs 005, 008, 009). Backend workflow (spec 007).

## Open questions
None.
