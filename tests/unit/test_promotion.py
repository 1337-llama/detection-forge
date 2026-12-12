"""Spec 009 AC-10 to AC-12: DF050 promotion check."""

import json
from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner

from forge.cli import main
from forge.lint import RuleFile
from forge.lint.promotion import promotion_findings

RID = "3f1c2d4e-1111-4abc-8def-0123456789ab"
REPO = Path(__file__).resolve().parents[2]


def build(tmp_path, status, cases, results, fixtures):
    """cases: [(name, kind, fixture)], results: {name: status}, fixtures: {rel: source}."""
    for rel, src in fixtures.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text('{"EventID": 1}\n')
        if src:
            p.with_name(p.name[:-6] + ".provenance.yml").write_text(yaml.safe_dump({"source": src}))
    (tmp_path / "tests/cases").mkdir(parents=True, exist_ok=True)
    (tmp_path / "tests/cases/r.yml").write_text(yaml.safe_dump({"rule": RID, "cases": [
        {"name": n, "type": k, "fixture": f,
         "expect": {"min_hits": 1} if k == "true_positive" else {"max_hits": 0}} for n, k, f in cases]}))
    report = tmp_path / "tests.json"
    report.write_text(json.dumps({"errors": [], "results": [
        {"rule_id": RID, "case": n, "kind": k, "status": results.get(n, "pass"), "tier": "sqlite"}
        for n, k, _ in cases]}))
    rf = RuleFile(Path("rules/r.yml"), "rules/r.yml", "",
                  {"id": RID, "title": "R", "status": status, "tags": ["attack.t1003.001"]})
    return [rf], report


PUB, SYN, PTR, BEN = ("fixtures/pub.jsonl", "fixtures/syn.jsonl", "fixtures/pointers/p.yml", "tests/benign/b.jsonl")
FX = {PUB: "public-dataset", SYN: "synthetic", BEN: "public-dataset"}


@pytest.mark.parametrize("status, cases, results, expect", [
    ("experimental", [], {}, None),                                                   # no TP, not promoted
    ("test", [("tp", "true_positive", PUB), ("tn", "true_negative", BEN)], {}, None),  # level 3
    ("test", [("tp", "true_positive", SYN), ("tn", "true_negative", BEN)], {}, "only synthetic"),  # UC-06
    ("stable", [("tp", "true_positive", PUB), ("tn", "true_negative", BEN)], {"tn": "fail"}, "not passing"),
    ("test", [("tp", "true_positive", PTR), ("tn", "true_negative", BEN)], {}, "pointer"),
    ("test", [("tn", "true_negative", BEN)], {}, "no true_positive"),
])
def test_promotion_table(tmp_path, status, cases, results, expect):  # AC-10, AC-12
    rfs, report = build(tmp_path, status, cases, results, FX)
    found = promotion_findings(rfs, tmp_path, report)
    if expect is None:
        assert found == []
    else:
        assert [f.code for f in found] == ["DF050"] and expect in found[0].message


def test_missing_report_fails_closed(tmp_path):  # AC-11, AC-12
    rfs, _ = build(tmp_path, "test", [("tp", "true_positive", PUB)], {}, FX)
    found = promotion_findings(rfs, tmp_path, tmp_path / "missing.json")
    assert [f.code for f in found] == ["DF050"] and "valid test report" in found[0].message


def test_backend_results_do_not_promote(tmp_path):  # D-13 applies to promotion too
    rfs, report = build(tmp_path, "test", [("tp", "true_positive", PUB)], {"tp": "fail"}, FX)
    data = json.loads(report.read_text())
    data["results"].append({**data["results"][0], "status": "pass", "tier": "elastic"})
    report.write_text(json.dumps(data))
    assert [f.code for f in promotion_findings(rfs, tmp_path, report)] == ["DF050"]


@pytest.mark.skipif(not (REPO / ".cache/attack").is_dir(), reason="ATT&CK bundle not fetched")
def test_cli_seed_rules_pass_with_report(tmp_path):  # AC-11: seed rules are experimental, so no DF050
    t = CliRunner().invoke(main, ["test", "--root", str(REPO), "--json-out", str(tmp_path / "t.json")])
    assert t.exit_code == 0, t.output
    r = CliRunner().invoke(main, ["lint", "--root", str(REPO), "--promotion-report", str(tmp_path / "t.json")])
    assert r.exit_code == 0, r.output
