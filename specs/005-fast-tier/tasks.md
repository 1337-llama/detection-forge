# Tasks 005: Fast-tier test runner

- [x] T1: Fixture loading into `logs` with NOCASE TEXT columns, including NULL columns for fields only the query references; tests (AC-1, AC-2, AC-2a)
- [x] T2: Query execution and expect comparison, errors for missing pointers; tests (AC-1, AC-6)
- [x] T3: `forge test` with `--rule`, `--junit`, `--require-coverage`; tests (AC-3, AC-4, AC-5)
- [x] T4: Deterministic JUnit; double-run test (AC-8)
- [x] T5: Summary `tests` section, comment pagination, row-boundary truncation; tests (AC-7)
- [x] T6: CI wiring and timing evidence (AC-7, AC-8). `--require-coverage` was switched on in the spec 006 PR. Timing: the `ci` job on PR 10 head 35a5d0b took 19 s (NFR-001: under 3 min).
