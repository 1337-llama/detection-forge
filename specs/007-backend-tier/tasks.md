# Tasks 007: Backend tier and differential tests

- [x] T1: Spike in GitHub Actions: resolve the ADR-0006 VERIFY items and the `from *` hidden-index check; set ADR-0006 to Accepted (or switch to option B); set this spec to Ready
- [x] T2: `ForgeESQLBackend` and the index template; `re|i` error; regenerate `esql` goldens; unit tests per operator, numeric EventID, >256-char value, non-ASCII differential case (AC-2, AC-2a)
- [x] T3: Elasticsearch client with health wait, dedicated-cluster check covering indices, data streams and aliases (exit 2) and exit 3; tests against a fake server (AC-1, AC-2a, AC-4, AC-5)
- [x] T4: Pluggable tiers, `--backend elastic`, `--differential`; tests (AC-1, AC-3)
- [x] T5: `docker-compose.backend.yml`, README quickstart (AC-6)
- [x] T6: `backend.yml` with pins, triggers and timing; double-run compare (AC-7, AC-8)
- [x] T7: Full seed set green in both tiers with no disagreement (AC-9). Evidence: backend run 48665224766 on PR #13. It has 363/363 results (121 sqlite + 121 elastic + 121 differential), two runs with identical JUnit apart from timing, and 15 s for the differential run (NFR-007 budget 900 s). The first real run found two engine differences, fixed at their cause in `forge/` (no rule or case edits): ES|QL rejects unmapped columns, so the runner now maps referenced fields; and `not null` drops rows, so negation is written as `not coalesce(X, false)`.
