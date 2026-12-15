# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/), and the project
uses [Semantic Versioning](https://semver.org/). The release workflow publishes
the section whose heading matches the tag (spec 017 AC-7), so rename
`[Unreleased]` to the version in the version-bump PR.

## [Unreleased]

## [0.1.0] - 2026-12-15

The first release, v0.1: Windows credential access (TA0006), milestones M1–M4.

### Added
- Rule conventions and `forge lint` with stable `DF` codes, ATT&CK ID validation against a pinned ATT&CK 20.1 bundle, and CODEOWNERS on protected paths (spec 001).
- `forge convert` to ES|QL, Splunk SPL and SQLite through pySigma 2.x with a project pipeline (spec 002, ADR-0006).
- CI that lints, converts and tests every pull request with read-only permissions, plus a PR comment job that never runs PR code (spec 003).
- Test case and fixture formats with provenance sidecars and importers for `splunk/attack_data` (spec 004, ADR-0001, ADR-0005).
- A fast tier that runs every true-positive and true-negative case in in-memory SQLite (spec 005, ADR-0002).
- 15 tested seed rules for Windows credential access covering 12 of 13 seed techniques, each with a true-positive case on public telemetry and true-negative cases on a benign baseline, plus one `unsupported` rule kept without a test (spec 006).
- A backend tier on Elasticsearch with differential tests against the fast tier (spec 007, ADR-0003).
- ATT&CK coverage layers and diffs where coverage levels come from test results, not tags (spec 008).
- A sabotage gate that blocks narrowing changes to rules and test tooling until the maintainer acknowledges them with a signed commit, plus promotion checks (spec 009, ADR-0007).
- An AI agent that extracts techniques from a threat report (spec 010), drafts rules with tests through a tool-less structured call (spec 011), and opens pull requests through a GitHub App limited to this repository (spec 012). Agent output is always `experimental` and is never merged automatically.
- `forge agent eval`, which scores the agent on a benchmark set generated from ATT&CK citations, with held-out fixtures and Wilson intervals (spec 013).
- A release workflow that builds a draft release with the wheel, coverage layer, eval report (when one exists), CycloneDX SBOM, checksums and (once public) provenance attestations (spec 017).
- `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, issue forms and a PR template.

### Known limitations
- **Agent quality is not measured in this release.** The agent ships with its eval harness but without a live eval report, because no model API budget was spent for v0.1 (DESIGN.md D-35): agent quality is not measured, and no claim about extraction or authoring quality is made.
- Real-API cassettes for specs 010 and 011 haven't been recorded; the tests use only hand-written refusal and fallback shapes and stub clients. The agent's GitHub App identity (spec 012) isn't set up yet.
- The sabotage gate's signed-acknowledgement path hasn't had its end-to-end evidence run yet (spec 009 T8).
- Windows credential access only (TA0006); Linux and lab automation are v0.2.
