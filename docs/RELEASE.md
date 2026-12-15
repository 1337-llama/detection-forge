# Releasing

The release workflow (`.github/workflows/release.yml`, spec 017) builds a **draft** release from a tag. People do the steps that need judgment or credentials: the eval run, the version bump, the tag, and publishing. CI never does them (DESIGN.md D-34).

## Before the first release (once)

1. Apply the tag ruleset and enable private vulnerability reporting ([repo-settings.md](repo-settings.md)).
2. Optional (D-35): run the agent eval (spec 013 T7: `forge agent eval pin`, `fetch-heldout`, then `run` **without** `--cassettes`, which needs a model API key) and commit the report JSON and Markdown under `agent/eval/reports/` through a normal PR. Without a report the release ships anyway, but its changelog section must contain the exact phrase `agent quality is not measured`, or the build fails. A report that exists but isn't a live, complete run fails the release.

## Each release

1. **Bump PR.** On a branch, set the version in `pyproject.toml` and `forge/__init__.py`, run `uv lock`, and rename `## [Unreleased]` in `CHANGELOG.md` to `## [X.Y.Z] - YYYY-MM-DD` with a new empty `## [Unreleased]` above it. `uv.lock` is a sabotage-gate matcher path, so the gate flags this PR. Review it and acknowledge it as usual (ADR-0007), then merge.
2. **Tag** the merge commit on `main` with a signed, annotated tag and push it:
   ```bash
   git switch main && git pull
   git tag -s vX.Y.Z -m "Detection Forge vX.Y.Z"
   git push origin vX.Y.Z
   ```
3. **Wait for `release`.** The `build` job fails, and nothing is drafted, if the tag doesn't match both version strings, if the tagged commit isn't on `main`, if there's no changelog section, if a test fails, or if `agent/eval/reports/` has report files and none is a live, complete run on the v1 set.
4. **Review the draft** under Releases. Check that the assets are the sdist, wheel, SBOM (`.cdx.json`), coverage layer and summary, eval report JSON and Markdown (when one exists), and `SHA256SUMS`. Check that the notes are the changelog section.
5. **Verify** a downloaded asset:
   ```bash
   sha256sum -c SHA256SUMS
   gh attestation verify detection_forge-X.Y.Z-py3-none-any.whl --repo <owner>/detection-forge   # public repository only
   ```
6. **Publish** the draft.

## If something goes wrong

- A failed `build` creates nothing. Fix it on `main` through a PR, delete the tag (`git push origin :refs/tags/vX.Y.Z`, which the tag ruleset allows only the maintainer to do), and tag again.
- A bad draft can simply be deleted. Nothing is public until you publish.
