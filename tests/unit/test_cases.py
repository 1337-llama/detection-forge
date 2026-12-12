import json
import shutil
from pathlib import Path

import jsonschema
import yaml
from click.testing import CliRunner

from conftest import VALID_RULE, write_rule
from forge.cli import main
from forge.fixtures import import_attack_data, Where

REPO = Path(__file__).resolve().parents[2]
SAMPLE = Path(__file__).parent / "samples" / "attack_data_sample.log"
RID = "0b5f2f8e-1c2d-4e3f-8a9b-0c1d2e3f4a5b"


def setup_repo(root, cases):
    write_rule(root, "rules/windows/credential_access/a.yml", VALID_RULE)
    import_attack_data(SAMPLE, root / "fixtures/attack_data/tp.jsonl", [Where.parse("EventID=10")], None,
                       "sample", None, "Apache-2.0")
    import_attack_data(SAMPLE, root / "tests/benign/bg.jsonl", [Where.parse("EventID=4769")], None,
                       "sample", None, "Apache-2.0", benign_reason="test")
    write_rule(root, "tests/cases/a.yml", yaml.safe_dump({"rule": RID, "cases": cases}))


def check(root, *args):
    return CliRunner().invoke(main, ["cases", "check", "--root", str(root), *args])


TP = {"name": "tp", "type": "true_positive", "fixture": "fixtures/attack_data/tp.jsonl", "expect": {"min_hits": 1}}
TN = {"name": "tn", "type": "true_negative", "fixture": "tests/benign/bg.jsonl", "expect": {"max_hits": 0}}


def test_valid_repo_passes(tmp_path):  # AC-6, AC-7
    setup_repo(tmp_path, [TP, TN])
    r = check(tmp_path, "--require-coverage")
    assert r.exit_code == 0, r.output


def test_schema_error(tmp_path):  # AC-1, AC-6
    setup_repo(tmp_path, [dict(TP, type="maybe")])
    r = check(tmp_path)
    assert r.exit_code == 1 and "maybe" in r.output


def test_missing_fixture_and_unknown_rule(tmp_path):  # AC-6
    setup_repo(tmp_path, [dict(TP, fixture="fixtures/nope.jsonl")])
    (tmp_path / "tests/cases/b.yml").write_text(yaml.safe_dump(
        {"rule": "11111111-1111-4111-8111-111111111111", "cases": [TN]}))
    r = check(tmp_path)
    assert "fixtures/nope.jsonl: fixture not found" in r.output
    assert "not found in rules/" in r.output and r.exit_code == 1


def test_hash_mismatch_and_license(tmp_path):  # AC-6
    setup_repo(tmp_path, [TP, TN])
    with open(tmp_path / "fixtures/attack_data/tp.jsonl", "a") as f:
        f.write("{}\n")
    side = tmp_path / "tests/benign/bg.provenance.yml"
    meta = yaml.safe_load(side.read_text())
    meta["license"] = "GPL-3.0"
    side.write_text(yaml.safe_dump(meta))
    r = check(tmp_path)
    assert "does not match its sidecar" in r.output and "GPL-3.0" in r.output and r.exit_code == 1


def test_path_traversal_rejected(tmp_path):  # review: '..' escape
    setup_repo(tmp_path, [TP, dict(TN, fixture="tests/benign/../../fixtures/attack_data/tp.jsonl")])
    r = check(tmp_path)
    assert r.exit_code == 1


def test_benign_reason_required(tmp_path):
    setup_repo(tmp_path, [TP, TN])
    side = tmp_path / "tests/benign/bg.provenance.yml"
    meta = yaml.safe_load(side.read_text())
    del meta["benign_reason"]
    side.write_text(yaml.safe_dump(meta))
    assert "needs benign_reason" in check(tmp_path).output


def test_coverage_gaps(tmp_path):  # AC-7
    setup_repo(tmp_path, [TP, dict(TN, fixture="fixtures/attack_data/tp.jsonl")])
    r = check(tmp_path)
    assert r.exit_code == 0 and "no true_negative case on the benign baseline" in r.output
    assert check(tmp_path, "--require-coverage").exit_code == 1


def test_notice_and_no_project_pipeline():  # AC-8, AC-9
    notice = (REPO / "NOTICE").read_text()
    assert "splunk/attack_data" in notice and "Apache License 2.0" in notice
    assert not (REPO / "pipelines/forge_windows.yml").exists()
    assert "No project field-mapping pipeline is needed" in (REPO / "DESIGN.md").read_text()


def test_unsupported_rule_exempt_from_coverage(tmp_path):  # spec 006 review: retired, not deleted
    setup_repo(tmp_path, [TP, TN])
    other = VALID_RULE.replace("0b5f2f8e-1c2d-4e3f-8a9b-0c1d2e3f4a5b", "1c6a3f9e-2d3e-4f40-9bac-1d2e3f4a5b6c")
    write_rule(tmp_path, "rules/windows/credential_access/b.yml", other)
    assert check(tmp_path, "--require-coverage").exit_code == 1
    write_rule(tmp_path, "rules/windows/credential_access/b.yml",
               other.replace("status: experimental", "status: unsupported"))
    r = check(tmp_path, "--require-coverage")
    assert r.exit_code == 0, r.output


def test_tp_needs_min_hits_at_least_1_and_tn_needs_max_hits(tmp_path):  # spec 009 review
    schema = json.loads((REPO / "forge/schemas/test_case.schema.json").read_text())
    v = jsonschema.Draft202012Validator(schema)

    def doc(kind, expect):
        return {"rule": "3f1c2d4e-1111-4abc-8def-0123456789ab",
                "cases": [{"name": "c", "type": kind, "fixture": "fixtures/a.jsonl", "expect": expect}]}
    assert not list(v.iter_errors(doc("true_positive", {"min_hits": 1})))
    assert list(v.iter_errors(doc("true_positive", {"max_hits": 3})))
    assert list(v.iter_errors(doc("true_positive", {"min_hits": 0})))
    assert not list(v.iter_errors(doc("true_negative", {"max_hits": 0})))
    assert list(v.iter_errors(doc("true_negative", {"min_hits": 0})))
