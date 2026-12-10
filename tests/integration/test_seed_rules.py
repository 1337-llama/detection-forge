from pathlib import Path

import pytest
from click.testing import CliRunner

from forge.cli import main
from forge.lint.checks import load_yaml

REPO = Path(__file__).resolve().parents[2]
SEED_DIR = REPO / "rules" / "windows" / "credential_access"
EXPECTED = {"attack.t1003.001", "attack.t1003.002", "attack.t1003.006",
            "attack.t1558.003", "attack.t1552.002"}


def test_seed_rules_cover_techniques_and_are_experimental():  # AC-12
    rules = [load_yaml(p.read_text()) for p in sorted(SEED_DIR.glob("*.yml"))]
    assert len(rules) == 15  # grown from 5 (spec 001) by spec 006
    assert all(r["status"] == "experimental" for r in rules)
    tags = {t for r in rules for t in r["tags"]}
    assert EXPECTED <= tags


@pytest.mark.attack_bundle
def test_seed_rules_lint_clean_with_real_bundle():  # AC-12, AC-15
    r = CliRunner().invoke(main, ["lint", "--root", str(REPO), str(REPO / "rules")])
    assert r.exit_code == 0, r.output
