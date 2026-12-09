# Spec 002: `forge convert` with ES|QL, Splunk SPL and SQLite

| Field | Value |
|---|---|
| Status | In progress |
| Traces to | FR-002, NFR-002, ADR-0001, ADR-0002, ADR-0003 |
| Milestone | M1 |
| Depends on | Spec 001 |

## Summary
Convert every rule with every configured backend and pipeline, and fail on any conversion error. Output is cached by rule and pipeline hash and written deterministically, so later specs (fast tier, backend tier, CI comment) consume the same queries.

## User stories
- As a detection engineer, I want to see each rule as ES|QL, SPL and SQLite, so that I know it works on every backend before merge.
- As the maintainer, I want conversion configuration in one file, so that adding a backend later is a config change.

## Acceptance criteria (EARS)
- AC-1: THE repository SHALL define backends and pipelines in `pipelines/forge.yml`, with targets `esql` (`ESQLBackend`), `splunk` (`SplunkBackend`) and `sqlite` (`sqliteBackend`), each listing the pySigma pipelines it applies by plugin identifier. For the MVP every target applies `sysmon` then `windows-logsources` (identifiers checked in pySigma's plugin registry: backends `esql`, `splunk`, `sqlite`; pipelines `sysmon`, `windows-logsources`).
- AC-2: WHEN `forge convert` runs, THE command SHALL convert every rule under `rules/` with every target and write one file per rule and target to `build/queries/<target>/<rule-id>.txt`.
- AC-3: IF any rule fails to convert for any target, THEN `forge convert` SHALL report the rule file, target and error, continue with the remaining conversions, and exit 1.
- AC-4: WHEN `--backend <target>` or `--rule <id>` is given, THE command SHALL convert only that target or rule.
- AC-5: THE converted queries for Sysmon and Security-log rules SHALL each contain the log source condition (`Channel` and `EventID`) exactly once per query.
- AC-6: WHEN a rule and its pipeline configuration are unchanged since the last run, THE command SHALL reuse the cached output, keyed by SHA-256 of the rule file, the target's config entry and the versions of every installed `pysigma*` distribution (core, backends and pipelines).
- AC-7: THE command SHALL write `build/queries/manifest.json` listing rule id, file, target and query hash, sorted, so identical inputs give byte-identical output (NFR-002).
- AC-8: THE repository SHALL contain golden files for the five seed rules in `tests/golden/convert/` and a test that fails when output drifts from them.

## Out of scope
- The project field-mapping pipeline `pipelines/forge_windows.yml` (DESIGN.md §5.2). Its content depends on the fixture field names, so spec 004 owns it.
- Running queries (specs 005 and 007). CI wiring and PR comment (spec 003). An Elasticsearch index pattern option (spec 007).

## Open questions
None.
