# Tasks 008: Coverage generator and diff

- [x] T1: `forge/coverage.py` level logic with table tests (AC-1, AC-2)
- [x] T2: Technique names from the pinned bundle; unknown-tag and bad-results errors (AC-4, AC-5)
- [x] T3: Layer and summary writers with golden files; determinism test (AC-3, AC-4, AC-7)
- [x] T4: `--diff <ref>` with `git archive`; tests with a temporary git repo (AC-6)
- [x] T5: `forge coverage` command; `summarize --coverage`, schema and comment row (AC-8)
- [x] T6: `ci.yml` coverage step, two-run compare, artifact; `publish-coverage.yml`; workflow tests (AC-8, AC-9)
- [x] T7: Seed-set run on the build PR: record levels, timing (AC-10) and a Navigator compatibility check. Evidence: ci.yml run 48669042677 on PR #15. The seed set scores 12 techniques at validated, 0 tested and 0 tagged, with 0 gained and 0 lost against the base. Both coverage runs together took 4 s against a 30 s budget, and `diff -r` found the two outputs identical. Navigator check: the build environment cannot reach the hosted Navigator, so the layer was checked against the attack-navigator source on master instead. `nav-app/package.json` is version 5.3.2. `src/app/utils/globals.ts` sets `layerVersion` to `'4.5'`. `ViewModel.deserializeDomainVersionID` reads `versions.attack` as a string with `/\d+/`, so `"20"` is accepted. `LayoutOptions.layoutOptions` includes `'side'`. The attack-stix-data `index.json` lists Enterprise 20.1. A live load in Navigator is optional and does not block anything.
