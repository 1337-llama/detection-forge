# Spec 017: Release packaging and repository hygiene (v0.1)

| Field | Value |
|---|---|
| Status | In progress |
| Traces to | DESIGN.md §11 (Release v0.1), §12 M4, T-03, T-07, T-08, NFR-003, D-34 |
| Milestone | M4 (v0.1 release) |
| Depends on | Specs 001–013 (everything the release ships); spec 013 T7 (the first eval report) is optional since D-35 |

## Summary
DESIGN.md §11 promises a tagged v0.1 GitHub release with the package wheel, the ATT&CK coverage layer and the eval report, and T-08 promises an SBOM with each release. This spec adds the workflow that builds those assets from a tag, the release notes source, and the community files that `docs/WORKFLOW.md` Stage 4 lists for a project that is ready to graduate. The workflow creates a **draft** release: a person publishes it after reading it (D-34). Bumping the version and pushing the tag stay with the maintainer, because `uv.lock` (which records the version) is a sabotage-gate matcher path. Since D-35 a release may ship without an eval report, but then its changelog section must contain the marker phrase `agent quality is not measured` (AC-4).

## User stories
- As the maintainer, I want to push a signed tag and get a draft release with every promised asset, checksums and provenance, so cutting a release is one reviewed step instead of a manual checklist.
- As a user of the package, I want to check that the wheel I downloaded was built by this repository's workflow from the tagged commit.
- As a would-be contributor, I want to know how to report a vulnerability, how to propose a rule and what CI will check before I open a PR.

## Acceptance criteria (EARS)

### Release workflow (D-34)
- AC-1: `.github/workflows/release.yml` SHALL trigger only on `push` of tags matching `v*.*.*`, with workflow-level `permissions: {}` and three jobs, so no step that runs dependency code holds a write permission or the OIDC token:
  - `build` with only `contents: read`: preconditions, tests, coverage, build, SBOM and `SHA256SUMS`; uploads `dist/` and the release notes as a workflow artifact.
  - `attest` (needs `build`) with only `id-token: write`, `attestations: write` and `artifact-metadata: write`: downloads the artifact and runs `actions/attest`, with no checkout and no `uv`.
  - `release` (needs `build` and `attest`) with only `contents: write`: downloads the artifact and runs `gh release create`, with no checkout and no `uv`.

  Every action SHALL be pinned to a commit SHA, checkout SHALL use `persist-credentials: false`, and the workflow SHALL use no secret other than `GITHUB_TOKEN`.
- AC-2: IF the tag is not `v` followed by the version in both `pyproject.toml` and `forge/__init__.py`, or the tagged commit is not an ancestor of `origin/main` (checkout with `fetch-depth: 0`), THEN the `build` job SHALL fail before building anything. The ancestry check means a release can only ship code that went through review and the sabotage gate.
- AC-3: The `build` job SHALL run `uv sync --locked`, the fast tier with `--require-coverage`, and `forge coverage`, and SHALL fail if any of them fails.
- AC-4 (amended by D-35): The eval report is optional. IF `agent/eval/reports/` has no report JSON, THEN the release ships without one, and the `build` job SHALL fail unless the version's changelog section contains the exact phrase `agent quality is not measured`. IF it has report JSONs, THEN the `build` job SHALL fail unless at least one is evidence of a real run: it SHALL validate against `agent/schemas/eval_report.schema.json`, have `incomplete: false` and `cassettes: false`, name `set.path` ending in `agent/eval/benchmarks/v1` with `set.sha256` equal to the hash of that set at the tag, list at least one `model.served` model, have at least 15 entries with status `scored`, have a `commit` that is an ancestor of the tagged commit, and have a Markdown twin. The newest such report (by `generated_at`) and its twin are release assets. A replayed or partial run is never shipped as evidence. Spec 017 adds the `cassettes` field to the report: `eval run` sets it to `true` when it replays cassettes.
- AC-5: The `build` job SHALL build the sdist and wheel with `uv build`, export a CycloneDX SBOM from `uv.lock` with `uv export --format cyclonedx1.5 --preview-features sbom-export --frozen --no-dev` (T-08), and write `SHA256SUMS` covering **every** release asset (sdist, wheel, SBOM, coverage layer and summary, eval report JSON and Markdown). The `uv` version SHALL be pinned in the workflow, because SBOM export is a preview feature. VERIFY at each `uv` upgrade that the flag and format still exist (checked on uv 0.11.32).
- AC-6: WHERE the repository is public, the `attest` job SHALL create a build provenance attestation (`actions/attest`) for the sdist, wheel and SBOM. WHERE it is private, the job SHALL be skipped with a notice, because GitHub offers artifact attestations in private repositories only on GitHub Enterprise Cloud (checked against the `actions/attest` README, v4.2.2).
- AC-7: Release notes SHALL come from the `CHANGELOG.md` section headed `## [<version>]` (without the `v`), extracted by `scripts/release_notes.py`. The maintainer renames `## [Unreleased]` to the version in the bump PR (`docs/RELEASE.md`). IF that section is missing or empty, THEN the `build` job SHALL fail.
- AC-8: The `release` job SHALL create the release as a **draft** with `gh release create --draft --verify-tag`, attaching every asset and `SHA256SUMS`. It SHALL never publish the release itself.

### Repository hygiene (WORKFLOW.md Stage 4)
- AC-9: The repository SHALL have `CHANGELOG.md` (Keep a Changelog 1.1.0 layout, an `Unreleased` section listing what v0.1 contains), `SECURITY.md` (private vulnerability reporting through GitHub, scope, supported versions, no personal contact details), `CONTRIBUTING.md` (setup, the rule checklist, what CI checks, the spec workflow, the sabotage gate), `CODE_OF_CONDUCT.md` (Contributor Covenant 2.1 adopted by reference, not pasted), issue forms for bugs and detection requests, and a PR template.
- AC-10: `docs/RELEASE.md` SHALL list the maintainer's release steps in order, and `docs/repo-settings.md` SHALL add a tag ruleset that limits creating, updating and deleting `v*` tags to the maintainer, and private vulnerability reporting.

### Tests
- AC-11: Unit tests SHALL check AC-1 (trigger, per-job permissions, no checkout or `uv` in the privileged jobs, pinning), AC-5 and AC-8 statically against the workflow file; the AC-2 and AC-4 checks against temporary repositories and reports (each rejection reason separately); and `scripts/release_notes.py` against a sample changelog (present, missing and empty sections).

## Out of scope
- Publishing to PyPI (v0.2; needs a trusted publisher set up by the maintainer).
- Signing tags or commits from CI. The maintainer signs the tag.
- The reusable GitHub Action and the lab (v0.2, DESIGN.md §11).
- Bumping the version and tagging. These are maintainer steps in `docs/RELEASE.md`.

## Threats
| Threat | Mitigation |
|---|---|
| Someone who can push a tag runs a release job with write permissions (T-03) | Tag ruleset limits `v*` tags to the maintainer (AC-10); the tagged commit must be on `main` (AC-2); write permissions and the OIDC token live in jobs that run no repository or dependency code (AC-1); the job publishes only a draft (AC-8) |
| A tag on an unreviewed commit ships code that skipped review and the sabotage gate | Ancestry check against `origin/main` (AC-2) |
| A cassette or partial eval run is shipped as evidence | AC-4 fails the build when report files exist but none is a live, complete run on the pinned v1 set at or before the tagged commit |
| A release implies the agent was measured when it wasn't | With no report, the changelog section says so (AC-4, D-35) |
| A compromised action tampers with assets (T-08) | Actions pinned by SHA (AC-1); checksums and provenance attestation (AC-5, AC-6) |
| Released assets can't be traced to a reviewed commit (T-07) | Ancestry check (AC-2); the provenance attestation names the workflow and commit |

## Open questions
- None. AC-5 keeps a VERIFY for each future `uv` upgrade.
