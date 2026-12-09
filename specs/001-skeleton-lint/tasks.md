# Tasks 001: Repo skeleton, rule conventions and `forge lint`

Each task should take under about an hour and be verifiable on its own. Write the test before the implementation.

- [x] T1: Create `pyproject.toml` with deps, `forge/cli.py` with an empty `lint` command, and `tests/integration/test_cli.py` (covers AC-2)
- [x] T2: Create the directory layout with placeholder READMEs and `.github/CODEOWNERS` (owning itself); test in `test_layout.py` (covers AC-1, AC-13)
- [x] T3: Add `Finding`, codes, the check runner, and text/JSON output with sorting; test determinism (covers AC-11)
- [x] T4: Implement `yaml_parse` and `sigma_schema` with the vendored v2.1.0 schema; invalid-sample tests (covers AC-4)
- [x] T5: Implement `pysigma_parse` and `conventions` (required fields, author, UUID); tests (covers AC-3, AC-5)
- [x] T6: Implement `forge/attack.py`, `attack.lock`, `scripts/fetch_attack.py`, and the hash check; tests with the mini bundle (covers AC-10)
- [x] T7: Implement `attack_tags` and `tactic_tag`; tests (covers AC-6, AC-7)
- [x] T8: Implement `regex_safety` (nested quantifiers, overlapping alternation, length); tests with safe and unsafe patterns (covers AC-8)
- [x] T9: Implement `duplicate_ids`; test (covers AC-9)
- [x] T10: Write the five seed rules (`status: experimental`) with references and false-positive notes; `test_seed_rules.py` passes (covers AC-12)
- [x] T10a: Add `.github/workflows/test.yml` that fetches the ATT&CK bundle and fails on fetch or hash errors (covers AC-15)
- [ ] T10b: Write `docs/repo-settings.md` (ruleset + maintainer-only bypass) and ask the maintainer to apply it; record the rulesets API output in the PR (covers AC-14)
- [x] T11: Update README quickstart and DESIGN.md if behavior differs from the design
- [x] T12: Demonstrate every acceptance criterion and record the evidence in the PR description
