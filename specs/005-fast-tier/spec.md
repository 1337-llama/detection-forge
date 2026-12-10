# Spec 005: Fast-tier test runner (pySigma SQLite)

| Field | Value |
|---|---|
| Status | In progress |
| Traces to | FR-003, FR-005 (gate), NFR-001, NFR-002, ADR-0002, DESIGN.md §5.3 (case sensitivity) |
| Milestone | M2 |
| Depends on | Specs 002, 004 |

## Summary
`forge test` runs every case in the fast tier: it loads the fixture into an in-memory SQLite table, runs the rule's SQLite query from spec 002, and compares the hit count with the case's `expect`. Matching is case-insensitive, as Sigma requires. Results go to JUnit XML and to the CI summary comment.

## User stories
- As a detection engineer, I want each rule's TP and TN cases run on every PR in seconds, so that a broken rule never merges.
- As a reviewer, I want test results in the PR comment, so that I can see what was proven without opening CI logs.

## Acceptance criteria (EARS)
- AC-1: WHEN `forge test` runs, THE command SHALL, for each case, create an in-memory SQLite database, load the fixture into a table `logs` with one `TEXT COLLATE NOCASE` column per field: the union of the fixture's keys and every field the query references, so a field missing from the fixture is a NULL column and evaluates as no match, as Sigma requires, never as a "no such column" error. All columns have TEXT affinity, so a numeric literal such as `EventID=10` is compared as text (`'10'`), which matches the stored value, register the backend's REGEXP and CIDR functions from `sigma.backends.sqlite.runtime`, run the rule's SQLite query, and compare the row count with `expect.min_hits` / `expect.max_hits`.
- AC-2: THE fast tier SHALL match string values case-insensitively for equality, wildcard and contains comparisons. A test with a mixed-case fixture (for example `C:\WINDOWS\system32\LSASS.EXE`) SHALL prove it.
- AC-2a: WHEN a query references a field that no event in the fixture has, THE case SHALL run and count that condition as not matching, and a unit test SHALL prove it for both a positive selection and a `not` filter.
- AC-3: WHEN `--rule <id>` is given, THE command SHALL run only that rule's cases.
- AC-4: THE command SHALL write JUnit XML (`--junit <path>`, one testcase per case, named `<rule-id>::<case name>`) and exit 1 if any case fails or errors.
- AC-5: WHEN `--require-coverage` is given, THE command SHALL also fail on the FR-005 coverage gaps reported by spec 004's check.
- AC-6: IF a fixture is a pointer that has not been fetched, THEN the case SHALL be reported as an error naming `forge fixtures fetch`, not silently skipped.
- AC-7: THE CI summary (spec 003) SHALL gain a `tests` section (counts plus failing cases), and the comment SHALL show it. The comment job SHALL page through all issue comments when looking for its marker, and truncation SHALL cut on a table-row boundary (carried from the PR #7 review).
- AC-8: THE fast CI job SHALL stay under 3 minutes with the full seed set (NFR-001), and two runs on the same commit SHALL produce identical JUnit XML apart from timing attributes (NFR-002).

## Out of scope
- The Elasticsearch tier and differential testing (spec 007). The promotion check (spec 009).

## Open questions
None.
