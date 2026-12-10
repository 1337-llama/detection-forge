# Spec 004: Test cases, fixture format, provenance and importers

| Field | Value |
|---|---|
| Status | Ready |
| Traces to | FR-005 (structure), NFR-008, ADR-0001, ADR-0005, threats T-06, T-09 |
| Milestone | M2 |
| Depends on | Spec 001 |

## Summary
Define the files every later test depends on: test case files (DESIGN.md §6.2), JSONL fixtures in native Windows field names (ADR-0001), provenance sidecars, and fetch-on-demand pointers (ADR-0005). Ship an importer for Splunk attack_data's XML-rendered Windows events, and `forge cases check` to validate all of it.

## User stories
- As a detection engineer, I want to turn a public attack capture into a small, labeled fixture with one command, so that adding a TP case is quick and its origin is recorded.
- As a reviewer, I want every fixture's license and hash checked, so that nothing unlicensed or tampered with is used as evidence.

## Acceptance criteria (EARS)
- AC-1: THE repository SHALL contain JSON schemas for test case files (`forge/schemas/test_case.schema.json`), provenance sidecars (`provenance.schema.json`) and pointers (`pointer.schema.json`).
- AC-2: THE fixture format SHALL be JSONL with one event per line: `EventID` (integer), `Channel`, `Provider_Name`, `Computer`, `TimeCreated`, and every `EventData/Data` element as a top-level string field named by its `Name` attribute.
- AC-3: WHEN `forge fixtures import --source attack-data-xml <file> --out <jsonl>` runs with optional `--where Field=value` / `--where Field~substring` filters (repeatable, ANDed, case-insensitive) and `--limit N`, THE command SHALL write the matching events in the AC-2 format and a sidecar with `source: public-dataset`, `origin`, `license`, `retrieved_at`, `sha256` of the JSONL, and `trimmed_from` (SHA-256 of the input file).
- AC-4: IF an imported JSONL file would exceed 1 MB, THEN the importer SHALL refuse and exit 1.
- AC-5: WHEN `forge fixtures fetch` runs, THE command SHALL download every pointer in `fixtures/pointers/` into `.cache/fixtures/`, verify its SHA-256, and exit 1 on any mismatch or download error.
- AC-6: WHEN `forge cases check` runs, THE command SHALL validate every case file and sidecar against its schema, check that every referenced fixture exists (or is a pointer), that each committed JSONL file's SHA-256 matches its sidecar, that every case's `rule` id exists in `rules/`, and that each sidecar's `license` is in the allowlist (`Apache-2.0`, `MIT`, `CC0-1.0`) unless the fixture is a pointer. Any failure exits 1 with the file and reason.
- AC-7: THE `forge cases check` command SHALL report every rule that lacks ≥1 `true_positive` case, lacks ≥1 `true_negative` case, or has no `true_negative` case whose fixture is under `tests/benign/` (FR-005), exiting 1 when `--require-coverage` is given.
- AC-8: THE repository SHALL contain a `NOTICE` file listing every public dataset that fixtures are excerpted from, with its license and URL.
- AC-9: THE design SHALL record that no project field-mapping pipeline is needed: fixtures keep native field names, and `sysmon` + `windows-logsources` already produce the `Channel` and `EventID` conditions that fixtures carry. DESIGN.md §5.2 SHALL be updated, and `pipelines/forge_windows.yml` SHALL NOT be created.

## Out of scope
- Running cases (spec 005). Choosing which fixtures to import for the 15 rules (spec 006). EVTX parsing and the OTRF JSON importer (added when a rule needs them).

## Open questions
None.
