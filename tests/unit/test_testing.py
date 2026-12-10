import json
import shutil
from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner

from conftest import write_rule
from forge.cli import main
from forge.testing import referenced_columns, run_query

REPO = Path(__file__).resolve().parents[2]
LSASS = REPO / "rules/windows/credential_access/lsass_memory_access_suspicious_rights.yml"
LSASS_ID = yaml.safe_load(LSASS.read_text())["id"]
SYSMON = {"Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": 10, "Provider_Name": "Microsoft-Windows-Sysmon",
          "Computer": "ws01.example.com", "TimeCreated": "2026-01-01T00:00:00Z"}


def ev(**kw):
    return {**SYSMON, **kw}


def fixture(root, rel, events, benign=False):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    data = "".join(json.dumps(e, sort_keys=True) + "\n" for e in events)
    p.write_text(data)
    import hashlib
    side = {"source": "synthetic" if not benign else "public-dataset", "origin": "unit test",
            "license": "CC0-1.0", "retrieved_at": "2026-12-10", "sha256": hashlib.sha256(data.encode()).hexdigest()}
    if benign:
        side["benign_reason"] = "unit test"
    p.with_name(p.name[:-6] + ".provenance.yml").write_text(yaml.safe_dump(side))


@pytest.fixture
def repo(tmp_path):
    (tmp_path / "pipelines").mkdir()
    shutil.copy(REPO / "pipelines/forge.yml", tmp_path / "pipelines/forge.yml")
    shutil.copy(LSASS, tmp_path / "rules.yml") if False else None
    write_rule(tmp_path, "rules/windows/credential_access/lsass.yml", LSASS.read_text())
    return tmp_path


def cases(root, *cs):
    write_rule(root, "tests/cases/lsass.yml", yaml.safe_dump({"rule": LSASS_ID, "cases": list(cs)}))


def run(root, *args):
    return CliRunner().invoke(main, ["test", "--root", str(root), *args])


TP = {"name": "tp", "type": "true_positive", "fixture": "fixtures/synthetic/tp.jsonl", "expect": {"min_hits": 1}}
TN = {"name": "tn", "type": "true_negative", "fixture": "tests/benign/bg.jsonl", "expect": {"max_hits": 0}}


def test_pass_and_junit(repo, tmp_path):  # AC-1, AC-4
    fixture(repo, "fixtures/synthetic/tp.jsonl",
            [ev(SourceImage="C:\\Tools\\x.exe", TargetImage="C:\\Windows\\System32\\lsass.exe", GrantedAccess="0x1010")])
    fixture(repo, "tests/benign/bg.jsonl", [ev(SourceImage="C:\\Windows\\System32\\svchost.exe",
                                                TargetImage="C:\\Windows\\sysmon64.exe", GrantedAccess="0x1400")], benign=True)
    cases(repo, TP, TN)
    junit = tmp_path / "out/junit.xml"
    r = run(repo, "--junit", str(junit), "--require-coverage")
    assert r.exit_code == 0, r.output
    x = junit.read_text()
    assert f'name="{LSASS_ID}::tp"' in x and 'failures="0"' in x


def test_case_insensitive_matching(repo):  # AC-2
    fixture(repo, "fixtures/synthetic/tp.jsonl",
            [ev(SourceImage="C:\\TOOLS\\X.EXE", TargetImage="C:\\WINDOWS\\system32\\LSASS.EXE", GrantedAccess="0X1010")])
    # benign: exact-path filter must match despite case differences
    fixture(repo, "tests/benign/bg.jsonl",
            [ev(SourceImage="c:\\windows\\system32\\WBEM\\wmiprvse.EXE", TargetImage="C:\\Windows\\System32\\lsass.exe",
                GrantedAccess="0x1010")], benign=True)
    cases(repo, TP, TN)
    r = run(repo)
    assert r.exit_code == 0, r.output


def test_missing_field_is_no_match():  # AC-2a
    q_pos = "SELECT * FROM logs WHERE Missing='x'"
    q_not = "SELECT * FROM logs WHERE Image='a' AND NOT COALESCE(Missing='x', 0)"
    assert run_query(q_pos, [{"Image": "a"}]) == 0
    assert run_query(q_not, [{"Image": "a"}]) == 1


def test_eventid_text_affinity():
    assert run_query("SELECT * FROM logs WHERE EventID=10", [{"EventID": 10}]) == 1


def test_referenced_columns_ignores_strings():
    cols = referenced_columns("SELECT * FROM logs WHERE \"Odd Name\"='x y' AND Image LIKE '%where%'")
    assert cols == {"Odd Name", "Image"}


def test_failure_and_rule_filter(repo):  # AC-3, AC-4
    fixture(repo, "fixtures/synthetic/tp.jsonl", [ev(TargetImage="C:\\notepad.exe", GrantedAccess="0x1010")])
    cases(repo, TP)
    r = run(repo)
    assert r.exit_code == 1 and "FAIL" in r.output and "expected at least 1" in r.output
    r = run(repo, "--rule", "00000000-0000-4000-8000-000000000000")
    assert "0/0 cases passed" in r.output


def test_require_coverage(repo):  # AC-5
    fixture(repo, "fixtures/synthetic/tp.jsonl",
            [ev(SourceImage="C:\\T\\x.exe", TargetImage="C:\\Windows\\System32\\lsass.exe", GrantedAccess="0x1010")])
    cases(repo, TP)
    assert run(repo).exit_code == 0
    r = run(repo, "--require-coverage")
    assert r.exit_code == 1 and "no true_negative case" in r.output


def test_unfetched_pointer_is_error(repo):  # AC-6
    p = repo / "fixtures/pointers/remote.yml"
    p.parent.mkdir(parents=True)
    p.write_text(yaml.safe_dump({"url": "https://example.com/x.jsonl", "sha256": "0" * 64,
                                 "license": "unclear", "format": "jsonl"}))
    cases(repo, dict(TP, fixture="fixtures/pointers/remote.yml"))
    r = run(repo)
    assert r.exit_code == 1 and "ERROR" in r.output and "forge fixtures fetch" in r.output


def test_known_fp_marked(repo, tmp_path):  # review nit: known FP visible
    fixture(repo, "fixtures/synthetic/tp.jsonl",
            [ev(SourceImage="C:\\T\\x.exe", TargetImage="C:\\Windows\\System32\\lsass.exe", GrantedAccess="0x1010")])
    fixture(repo, "tests/benign/bg.jsonl",
            [ev(SourceImage="C:\\Backup\\agent.exe", TargetImage="C:\\Windows\\System32\\lsass.exe", GrantedAccess="0x1010")],
            benign=True)
    cases(repo, TP, dict(TN, expect={"max_hits": 1}))
    out = tmp_path / "r.json"
    r = run(repo, "--json-out", str(out))
    assert r.exit_code == 0 and "known FP" in r.output
    assert any(x["known_fp"] for x in json.loads(out.read_text())["results"])


def test_deterministic_outputs(repo, tmp_path):  # AC-8
    fixture(repo, "fixtures/synthetic/tp.jsonl",
            [ev(SourceImage="C:\\T\\x.exe", TargetImage="C:\\Windows\\System32\\lsass.exe", GrantedAccess="0x1010")])
    cases(repo, TP)
    a, b = tmp_path / "a.xml", tmp_path / "b.xml"
    run(repo, "--junit", str(a)); run(repo, "--junit", str(b))
    strip = lambda s: __import__("re").sub(r'time="[^"]*"', "", s)
    assert strip(a.read_text()) == strip(b.read_text())


RE_RULE = """\
title: Regex Test Rule
id: 2c7e9a10-4b5d-4c6e-9f70-8a1b2c3d4e5f
status: experimental
description: Exercises the re modifier end to end.
author: detection-forge
date: 2026-12-10
tags:
    - attack.t1003.001
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|re: 'sekurlsa::[a-z]+'
    condition: selection
level: high
"""

CIDR_RULE = """\
title: CIDR Test Rule
id: 3d8f0b21-5c6e-4d7f-a081-9b2c3d4e5f60
status: experimental
description: Exercises the cidr modifier end to end.
author: detection-forge
date: 2026-12-10
tags:
    - attack.t1003.001
logsource:
    category: network_connection
    product: windows
detection:
    selection:
        DestinationIp|cidr: '198.51.100.0/24'
    condition: selection
level: high
"""


@pytest.mark.parametrize("rule,rid,eid,hit,miss", [
    (RE_RULE, "2c7e9a10-4b5d-4c6e-9f70-8a1b2c3d4e5f", 1,
     {"CommandLine": "tool.exe sekurlsa::logonpasswords"}, {"CommandLine": "tool.exe sekurlsa::"}),
    (CIDR_RULE, "3d8f0b21-5c6e-4d7f-a081-9b2c3d4e5f60", 3,
     {"DestinationIp": "198.51.100.25"}, {"DestinationIp": "203.0.113.25"}),
])
def test_re_and_cidr_rules_end_to_end(tmp_path, rule, rid, eid, hit, miss):  # review: REGEXP/CIDR registered
    (tmp_path / "pipelines").mkdir()
    shutil.copy(REPO / "pipelines/forge.yml", tmp_path / "pipelines/forge.yml")
    write_rule(tmp_path, "rules/windows/credential_access/r.yml", rule)
    fixture(tmp_path, "fixtures/synthetic/tp.jsonl", [ev(EventID=eid, **hit)])
    fixture(tmp_path, "tests/benign/bg.jsonl", [ev(EventID=eid, **miss)], benign=True)
    write_rule(tmp_path, "tests/cases/r.yml", yaml.safe_dump({"rule": rid, "cases": [
        TP, TN, {**TN, "name": "tp-as-tn", "fixture": "fixtures/synthetic/tp.jsonl"}]}))
    r = run(tmp_path)
    assert r.exit_code == 1, r.output  # only the deliberately wrong case fails
    assert "FAIL" in r.output and "tp-as-tn" in r.output and "2/3 cases passed" in r.output
    assert "ERROR" not in r.output


def test_duplicate_case_names_rejected(repo):  # review nit
    fixture(repo, "fixtures/synthetic/tp.jsonl",
            [ev(SourceImage="C:\\Tools\\x.exe", TargetImage="C:\\Windows\\System32\\lsass.exe", GrantedAccess="0x1010")])
    cases(repo, TP, {**TP})
    r = CliRunner().invoke(main, ["cases", "check", "--root", str(repo)])
    assert r.exit_code != 0 and "duplicate case name 'tp'" in r.output
