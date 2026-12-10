"""Spec 006 AC-1: the seed rule set."""
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[2]
SEED = {"t1003.001", "t1003.002", "t1003.003", "t1003.004", "t1003.006", "t1558.003", "t1558.004",
        "t1555.003", "t1555.004", "t1552.001", "t1552.002", "t1552.006", "t1649"}  # DESIGN.md §1.2


def rules():
    return [yaml.safe_load(f.read_text()) for f in sorted((REPO / "rules/windows/credential_access").glob("*.yml"))]


def test_fifteen_experimental_rules_covering_ten_seed_techniques():
    rs = [r for r in rules() if r["status"] != "unsupported"]
    assert len(rs) == 15
    assert all(r["status"] == "experimental" and r["author"] == "detection-forge" for r in rs)
    techniques = {t[len("attack."):] for r in rs for t in r["tags"] if t.startswith("attack.t")}
    assert techniques <= SEED, techniques - SEED
    assert len(techniques) >= 10


def test_unsupported_rule_kept_not_deleted():  # FR-017: retiring must not delete a detection
    unsupported = [r for r in rules() if r["status"] == "unsupported"]
    assert [r["id"] for r in unsupported] == ["a92a8c19-ceb8-4105-bc37-8fb68bcb666a"]
    assert "no public capture" in unsupported[0]["description"]


def test_every_rule_has_a_case_file():
    ids = {r["id"] for r in rules() if r["status"] != "unsupported"}
    case_rules = {yaml.safe_load(f.read_text())["rule"] for f in (REPO / "tests/cases").glob("*.yml")}
    assert ids == case_rules
