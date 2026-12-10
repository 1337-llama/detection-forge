# Spec 007: Backend tier (Elasticsearch) and differential tests

| Field | Value |
|---|---|
| Status | In progress |
| Traces to | FR-004, FR-019, NFR-002, NFR-006, NFR-007, ADR-0003, ADR-0006, DESIGN.md §5.3, D-08 |
| Milestone | M3 |
| Depends on | Specs 002, 005, 006 |

## Summary
`forge test --backend elastic` runs every case against a real Elasticsearch node: one index per fixture, built from the project index template, queried with the rule's ES|QL. `forge test --differential` runs each case in both tiers and fails on any disagreement. The backend tier runs in `backend.yml` (nightly, on the `backend-test` label, and on PRs that touch `pipelines/`), and locally with one `docker compose up`.

## User stories
- As a detection engineer, I want my rules run on the engine I deploy to, so that a passing test means the deployed query works.
- As a reviewer of a pipeline change, I want the differential test on the PR, so that a field-mapping or case-handling mistake shows up as named failing cases.

## Acceptance criteria (EARS)
- AC-1: WHEN `forge test --backend elastic --es-url <url>` runs, THE command SHALL, for each case, create an index from `pipelines/es_index_template.json`, bulk-load the fixture, refresh, run the rule's ES|QL query through the `_query` API, compare the row count with `expect`, and delete the index. Results use the spec 005 result and JUnit formats with `tier="elastic"`.
- AC-2: THE backend tier SHALL match strings case-insensitively for equality, wildcard, contains, startswith and endswith, and case-sensitively for `re` and `cased`, as decided in ADR-0006. A mixed-case fixture test SHALL prove each operator, plus a numeric `EventID` comparison (mapped `long`), a command line longer than 256 characters, and a non-ASCII value whose tier difference is asserted in a dedicated unit test outside the differential corpus (there is no per-case "tiers may differ" flag, since such a flag would be a quiet sabotage path).
- AC-2a: WHEN a rule uses `re|i`, THE ES|QL conversion SHALL fail with an error naming ADR-0006, and WHEN the Elasticsearch cluster holds any non-hidden index, data stream or alias other than the runner's own, THE command SHALL exit 2 ("cluster is not dedicated") before loading data, because the generated query reads `from *`.
- AC-3: WHEN `--differential` is given, THE command SHALL run every case in both tiers and fail if the hit counts differ, naming the rule, case and both counts. A disagreement is a failure even if both tiers meet `expect`.
- AC-4: IF Elasticsearch is unreachable, unhealthy after the wait timeout, or returns a server error, THEN the command SHALL exit 3 with an infrastructure message, distinct from test failure (exit 1) and configuration error (exit 2) (DESIGN.md §16, SRE concern).
- AC-5: THE command SHALL wait for cluster health `yellow` or better, with a configurable timeout (default 120 s), before loading data.
- AC-6: `docker compose -f docker-compose.backend.yml up` SHALL start a single-node Elasticsearch with a pinned image version, security off, bound to localhost only, with a heap that fits an 8 GB machine (NFR-006). The README quickstart SHALL show the full local run.
- AC-7: `.github/workflows/backend.yml` SHALL run the differential test on schedule (nightly), on the `backend-test` label, and on PRs that change `pipelines/**`, with `contents: read`, no secrets, an Elasticsearch service container pinned by version, and actions pinned by SHA. It SHALL upload the JUnit file and record the run time against NFR-007 (under 15 minutes for 50 rules).
- AC-8: Two backend runs on the same commit SHALL produce identical JUnit XML apart from timing attributes (NFR-002).
- AC-9: THE 121 seed cases SHALL pass in both tiers with no differential disagreement. Any disagreement found while building is fixed at its cause (pipeline, template or backend subclass), never by editing a rule or a case, and recorded in the PR.

## Out of scope
- OpenSearch (v0.2). Running Splunk SPL (conversion only, ADR-0003). Correlation rules.

## Open questions
None. The spike (T1) resolved the ADR-0006 VERIFY items; see the ADR's spike results.
