# Spec 017: Release packaging and repository hygiene (v0.1)

| Field | Value |
|---|---|
| Status | Ready |
| Traces to | DESIGN.md §11 (Release v0.1), §12 M4, T-03, T-07, T-08, NFR-003, D-34 |
| Milestone | M4 (v0.1 release) |
| Depends on | Specs 001–013 (everything the release ships), spec 013 T7 (the first eval report) |

## Summary
DESIGN.md §11 promises a tagged v0.1 GitHub release with the package wheel, the ATT&CK coverage layer and the eval report, and T-08 promises an SBOM with each release. This spec adds the workflow that builds those assets from a tag, the release notes source, and the community files that `docs/WORKFLOW.md` Stage 4 lists for a project that is ready to graduate. The workflow creates a **draft** release: a person publishes it after reading it (D-34). Bumping the version to `0.1.0` and pushing the tag stay with the maintainer, because the version should not claim `0.1.0` before the eval report exists and because `uv.lock` (which records the version) is a sabotage-gate matcher path.

## User stories
- As the maintainer, I want to push a signed tag and get a draft release with every promised asset, checksums and provenance, so cutting a release is one reviewed step instead of a manual checklist.
- As a user of the package, I want to check that the wheel I downloaded was built by this repository's workflow from the tagged commit.
- As a would-be contributor, I want to know how to report a vulnerability, how to propose a rule and what CI will check before I open a PR.

## Acceptance criteria (EARS)

### Release workflow (D-34)
- AC-1: `.github/workflows/release.yml` SHALL trigger only on `push` of tags matching `v*.*.*`. Workflow-level `permissions` SHALL be `{}`. Its one job SHALL have exactly `contents: write`, `id-token: write`, `attestations: write` and `artifact-metadata: write`. Every action SHALL be pinned to a commit SHA, checkout SHALL use `persist-credentials: false`, and the workflow SHALL use no secret other than `GITHUB_TOKEN`.
- AC-2: IF the tag is not `v` followed by the version in both `pyproject.toml` and `forge/__init__.py`, THEN the job SHALL fail before building anything.
- AC-3: The job SHALL run `uv sync --locked`, the fast tier with `--require-coverage`, and `forge coverage`, and SHALL fail if any of them fails.
- AC-4: WHEN the version is `0.1.0` or later, IF `agent/eval/reports/` has no report JSON that validates against `agent/schemas/eval_report.schema.json` with `incomplete: false`, THEN the job SHALL fail (M4 exit criterion: "Eval report published"). The newest such report (by `generated_at`) and its Markdown twin are release assets.
- AC-5: The job SHALL build the sdist and wheel with `uv build`, export a CycloneDX SBOM from `uv.lock` with `uv export --format cyclonedx1.5 --frozen --no-dev` (T-08), and write `SHA256SUMS` over every asset. The `uv` version SHALL be pinned in the workflow, since SBOM export is a preview feature (VERIFY at each `uv` upgrade that the flag and format still exist).
- AC-6: WHERE the repository is public, the job SHALL create a build provenance attestation (`actions/attest`) for the sdist, wheel and SBOM. WHERE it is private, the step SHALL be skipped with a notice, because GitHub offers artifact attestations in private repositories only on Enterprise Cloud (VERIFY against GitHub's plan documentation before graduation).
- AC-7: Release notes SHALL come from the `CHANGELOG.md` section for the version, extracted by `scripts/release_notes.py`. IF that section is missing or empty, THEN the job SHALL fail.
- AC-8: The job SHALL create the release as a **draft** with `gh release create --draft --verify-tag`, attaching the sdist, wheel, coverage layer (`layer.json`), coverage summary, eval report, SBOM and `SHA256SUMS`. It SHALL never publish the release itself.

### Repository hygiene (WORKFLOW.md Stage 4)
- AC-9: The repository SHALL have `CHANGELOG.md` (Keep a Changelog 1.1.0 layout, an `Unreleased` section listing what v0.1 contains), `SECURITY.md` (private vulnerability reporting through GitHub, scope, supported versions, no personal contact details), `CONTRIBUTING.md` (setup, the rule checklist, what CI checks, the spec workflow, the sabotage gate), `CODE_OF_CONDUCT.md` (Contributor Covenant 2.1 adopted by reference, not pasted), issue forms for bugs and detection requests, and a PR template.
- AC-10: `docs/RELEASE.md` SHALL list the maintainer's release steps in order, and `docs/repo-settings.md` SHALL add a tag ruleset that limits creating, updating and deleting `v*` tags to the maintainer, and private vulnerability reporting.

### Tests
- AC-11: Unit tests SHALL check AC-1 (trigger, permissions, pinning), AC-2, AC-4, AC-5 and AC-8 statically against the workflow file, and `scripts/release_notes.py` against a sample changelog (present, missing and empty sections).

## Out of scope
- Publishing to PyPI (v0.2; needs a trusted publisher set up by the maintainer).
- Signing tags or commits from CI. The maintainer signs the tag.
- The reusable GitHub Action and the lab (v0.2, DESIGN.md §11).
- Bumping the version and tagging. These are maintainer steps in `docs/RELEASE.md`.

## Threats
| Threat | Mitigation |
|---|---|
| Someone who can push a tag runs a release job with write permissions (T-03) | Tag ruleset limits `v*` tags to the maintainer (AC-10); the job publishes only a draft (AC-8) |
| A compromised action tampers with assets (T-08) | Actions pinned by SHA (AC-1); checksums and provenance attestation (AC-5, AC-6) |
| Released assets can't be traced to a commit (T-07) | Provenance attestation names the workflow and commit; `--verify-tag` refuses a tag that doesn't exist on the remote |
| A release ships without the promised eval evidence | AC-4 fails the job without a complete eval report |

## Open questions
- None. VERIFY items are in AC-5 and AC-6.
