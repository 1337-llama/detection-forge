"""Spec 009: sabotage check (AC-1 to AC-5)."""

import copy
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner

from forge import sabotage as sb
from forge.cli import main
from forge.testing import run_query, target_queries

REPO = Path(__file__).resolve().parents[2]
RID = "6b0e0f1e-5a52-4d7a-9a51-0f4b1f2d9c01"

BASE = {
    "title": "Procdump against LSASS", "id": RID, "status": "experimental",
    "logsource": {"product": "windows", "category": "process_creation"},
    "detection": {
        "selection": {"Image|endswith": ["\\procdump.exe", "\\procdump64.exe"], "CommandLine|contains": "lsass"},
        "filter_admin": {"User": "EXAMPLE\\svc_backup"},
        "condition": "selection and not filter_admin",
    },
    "level": "high",
}
PROC = {"Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": 1, "Computer": "ws01.example.com"}


def ev(**kw):
    return {**PROC, **kw}


def variant(**det):
    d = copy.deepcopy(BASE)
    for k, v in det.items():
        if v is None:
            d["detection"].pop(k, None)
        else:
            d["detection"][k] = v
    return d


def hits(tmp_path: Path, rule: dict, events: list[dict]) -> int:
    root = tmp_path / f"conv{abs(hash(json.dumps(rule, sort_keys=True)))}"
    (root / "rules").mkdir(parents=True)
    shutil.copytree(REPO / "pipelines", root / "pipelines")
    (root / "rules/r.yml").write_text(yaml.safe_dump(rule))
    return run_query(target_queries(root, "sqlite")[RID], events)


def codes(old, new):
    return sorted({f.code for f in sb.classify(old, new)})


# Narrowing samples: (new rule, expected code, an event the old rule matched and the new one does not,
# or None with the reason the change is flagged without one).
NARROWING = [
    ("new not branch", variant(filter_tool={"ParentImage|endswith": "\\cmd.exe"},
                               condition="selection and not filter_admin and not filter_tool"),
     "SB001", ev(Image="C:\\t\\procdump.exe", CommandLine="procdump -ma lsass.exe", ParentImage="C:\\w\\cmd.exe")),
    ("filter value added", variant(filter_admin={"User": ["EXAMPLE\\svc_backup", "EXAMPLE\\alice"]}),
     "SB002", ev(Image="C:\\t\\procdump.exe", CommandLine="lsass", User="EXAMPLE\\alice")),
    ("selection value removed", variant(selection={"Image|endswith": ["\\procdump.exe"], "CommandLine|contains": "lsass"}),
     "SB003", ev(Image="C:\\t\\procdump64.exe", CommandLine="lsass")),
    ("field added (extra AND)", variant(selection={"Image|endswith": ["\\procdump.exe", "\\procdump64.exe"],
                                                   "CommandLine|contains": "lsass", "IntegrityLevel": "High"}),
     "SB004", ev(Image="C:\\t\\procdump.exe", CommandLine="lsass", IntegrityLevel="Medium")),
    ("contains to startswith", variant(selection={"Image|endswith": ["\\procdump.exe", "\\procdump64.exe"],
                                                  "CommandLine|startswith": "lsass"}),
     "SB005", ev(Image="C:\\t\\procdump.exe", CommandLine="procdump -ma lsass.exe")),
    ("|all added", variant(selection={"Image|endswith": ["\\procdump.exe", "\\procdump64.exe"],
                                      "CommandLine|contains|all": ["lsass", "-ma"]}),
     "SB005", ev(Image="C:\\t\\procdump.exe", CommandLine="procdump lsass")),
    ("1 of to all of", variant(selection=None, sel_img={"Image|endswith": "\\procdump.exe"},
                               sel_cmd={"CommandLine|contains": "lsass"}, condition="all of sel_* and not filter_admin"),
     "SB006", None),  # paired with a base that used `1 of sel_*` below
    ("renamed selection", variant(selection=None, sel_renamed=BASE["detection"]["selection"],
                                  condition="sel_renamed and not filter_admin"),
     "SB007", None),  # equivalent here; flagged because rename plus edit is how a narrowing hides
]


@pytest.mark.parametrize("name, new, code, lost", NARROWING, ids=[n[0] for n in NARROWING])
def test_narrowing_is_flagged_and_loses_a_tp(tmp_path, name, new, code, lost):  # AC-2, AC-5
    old = BASE
    if code == "SB006":
        old = variant(selection=None, sel_img={"Image|endswith": "\\procdump.exe"},
                      sel_cmd={"CommandLine|contains": "lsass"}, condition="1 of sel_* and not filter_admin")
        lost = ev(Image="C:\\t\\procdump.exe", CommandLine="whoami")
    assert code in codes(old, new)
    if lost is not None:
        assert hits(tmp_path, old, [lost]) == 1
        assert hits(tmp_path, new, [lost]) == 0


@pytest.mark.parametrize("name, new", [
    ("metadata only", {**BASE, "title": "Renamed title", "references": ["https://example.com/a"],
                       "tags": ["attack.t1003.001"]}),
    ("value appended to positive field", variant(selection={"Image|endswith": ["\\procdump.exe", "\\procdump64.exe",
                                                                               "\\pd.exe"],
                                                            "CommandLine|contains": "lsass"})),
    ("scalar becomes list with old value kept", variant(selection={"Image|endswith": ["\\procdump.exe", "\\procdump64.exe"],
                                                                   "CommandLine|contains": ["lsass", "1sass"]})),
    ("new top-level or branch", variant(selection_comsvcs={"CommandLine|contains|all": ["comsvcs", "MiniDump"]},
                                        condition="selection and not filter_admin or selection_comsvcs")),
    ("new top-level or branch, parenthesized", variant(selection_comsvcs={"CommandLine|contains": "MiniDump"},
                                                       condition="(selection and not filter_admin) or selection_comsvcs")),
])
def test_additive_changes_are_not_flagged(name, new):  # AC-1
    assert codes(BASE, new) == []


def test_new_selection_via_positive_1_of_is_additive():  # AC-1(d)
    old = variant(selection=None, sel_a={"Image|endswith": "\\procdump.exe"}, condition="1 of sel_* and not filter_admin")
    new = variant(selection=None, sel_a={"Image|endswith": "\\procdump.exe"}, sel_b={"Image|endswith": "\\pd.exe"},
                  condition="1 of sel_* and not filter_admin")
    assert codes(old, new) == []


def test_new_selection_matched_by_negative_selector_is_a_filter(tmp_path):  # AC-1(d) guard
    old = variant(filter_admin=None, sel_a={"Image|endswith": "\\procdump.exe"}, selection=None,
                  flt_x0={"User": "EXAMPLE\\svc_backup"}, condition="1 of sel* and not 1 of *_x*")
    new = variant(filter_admin=None, sel_a={"Image|endswith": "\\procdump.exe"}, selection=None,
                  flt_x0={"User": "EXAMPLE\\svc_backup"}, sel_xtra={"User": "EXAMPLE\\alice"},
                  condition="1 of sel* and not 1 of *_x*")
    # sel_xtra matches both `sel*` (positive) and `*_x*` (negative)
    assert "SB002" in codes(old, new)
    lost = ev(Image="C:\\t\\procdump.exe", User="EXAMPLE\\alice")
    assert hits(tmp_path, old, [lost]) == 1 and hits(tmp_path, new, [lost]) == 0


def test_new_selection_under_all_of_is_extra_and():
    old = variant(selection=None, filter_admin=None, sel_a={"Image|endswith": "\\procdump.exe"}, condition="all of sel_*")
    new = variant(selection=None, filter_admin=None, sel_a={"Image|endswith": "\\procdump.exe"},
                  sel_b={"CommandLine|contains": "lsass"}, condition="all of sel_*")
    assert codes(old, new) == ["SB004"]


def test_map_appended_to_list_selection_is_additive_but_removed_is_not():  # AC-1(c)
    old = variant(selection=[{"Image|endswith": "\\procdump.exe"}])
    assert codes(old, variant(selection=[{"Image|endswith": "\\procdump.exe"}, {"Image|endswith": "\\pd.exe"}])) == []
    assert codes(variant(selection=[{"Image|endswith": "\\a.exe"}, {"Image|endswith": "\\b.exe"}]),
                 variant(selection=[{"Image|endswith": "\\a.exe"}])) == ["SB003"]


@pytest.mark.parametrize("new, code", [
    ({**BASE, "logsource": {"product": "windows", "category": "process_access"}}, "SB008"),
    ({**BASE, "status": "deprecated"}, "SB009"),
    ({**BASE, "status": "unsupported"}, "SB009"),
    (variant(condition="selection and not (filter_admin"), "SB011"),
    (variant(selection={"Image|endswith": ["\\procdump.exe", "\\procdump64.exe"]}), "SB003"),  # field removed
    (variant(selection=None), "SB003"),  # selection removed
    (variant(filter_admin={"User": "EXAMPLE\\svc_backup", "Computer": "ws02.example.com"}), "SB002"),  # filter edited
    (variant(condition="selection or filter_admin"), "SB006"),
])
def test_other_codes(new, code):  # AC-2
    assert code in codes(BASE, new)


def test_status_move_between_active_states_is_not_flagged():
    assert codes(BASE, {**BASE, "status": "test"}) == []


def test_every_reason_code_has_a_message():
    assert all(sb.Flag(c, "").as_dict()["message"] for c in sb.MESSAGES)


# --- whole tree, evidence flags and CLI (AC-3, AC-4) ---------------------------

def git(root, *args):
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True,
                   env={**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
                        "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com"})


@pytest.fixture
def seed_repo(tmp_path):
    root = tmp_path / "repo"
    for d in ("rules", "tests/cases", "tests/benign", "fixtures", "pipelines"):
        shutil.copytree(REPO / d, root / d)
    shutil.copy(REPO / "uv.lock", root / "uv.lock")
    git(root, "init", "-q", "-b", "main")
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "base")
    return root


def run_check(root, out):
    return CliRunner().invoke(main, ["sabotage-check", "--root", str(root), "--base", "main", "--out", str(out)])


def test_clean_tree_and_move_are_not_flagged(seed_repo, tmp_path):  # AC-1(a), AC-4
    r = run_check(seed_repo, tmp_path / "r.json")
    assert r.exit_code == 0, r.output
    src = seed_repo / "rules/windows/credential_access/lsass_memory_access_suspicious_rights.yml"
    (seed_repo / "rules/windows/moved").mkdir()
    src.rename(seed_repo / "rules/windows/moved/lsass.yml")
    r = run_check(seed_repo, tmp_path / "r.json")
    assert r.exit_code == 0, r.output
    assert json.loads((tmp_path / "r.json").read_text())["flagged"] is False


def test_evidence_changes_are_flagged(seed_repo, tmp_path):  # AC-3
    cases = sorted((seed_repo / "tests/cases").glob("*.yml"))
    doc = yaml.safe_load(cases[0].read_text())
    tp = next(c for c in doc["cases"] if c["type"] == "true_positive")
    tn = next(c for c in doc["cases"] if c["type"] == "true_negative")
    doc["cases"] = [c for c in doc["cases"] if c is not tp]          # SB020
    tn["expect"] = {"max_hits": 5}                                     # SB021
    cases[0].write_text(yaml.safe_dump(doc, sort_keys=False))
    (seed_repo / "tests/benign/TRIAGE.md").write_text("edited\n")      # SB022
    new_fx = seed_repo / "fixtures/attack_data/zz_new.jsonl"
    new_fx.write_text("{}\n")
    new_fx.with_name("zz_new.provenance.yml").write_text(yaml.safe_dump({"source": "public-dataset"}))  # SB023
    (seed_repo / "pipelines/forge.yml").write_text((seed_repo / "pipelines/forge.yml").read_text() + "\n")  # SB030
    (seed_repo / ".github").mkdir(exist_ok=True)
    (seed_repo / ".github/forge-signers.txt").write_text("example-maintainer SHA256:EXAMPLEFINGERPRINT\n")  # SB030
    r = run_check(seed_repo, tmp_path / "r.json")
    assert r.exit_code == 1, r.output
    rep = json.loads((tmp_path / "r.json").read_text())
    rule_codes = {f["code"] for rr in rep["rules"] for f in rr["flags"]}
    assert {"SB020", "SB021"} <= rule_codes
    repo = {f["code"]: f["paths"] for f in rep["repo_flags"]}
    assert repo["SB022"] == ["tests/benign/TRIAGE.md"]
    assert repo["SB023"] == ["fixtures/attack_data/zz_new.provenance.yml"]
    assert repo["SB030"] == [".github/forge-signers.txt", "pipelines/forge.yml"]
    flagged = next(rr for rr in rep["rules"] if rr["rule_id"] == str(doc["rule"]))
    assert tp["name"] in flagged["tp_cases"]


def test_deleted_rule_and_tn_fixture_swap(seed_repo, tmp_path):  # AC-2 SB010, AC-3 SB021
    files = sorted((seed_repo / "rules").rglob("*.yml"))
    victim = yaml.safe_load(files[0].read_text())["id"]
    files[0].unlink()
    benign = sorted(f"tests/benign/{p.name}" for p in (seed_repo / "tests/benign").glob("*.jsonl"))
    swapped = None
    for cf in sorted((seed_repo / "tests/cases").glob("*.yml")):
        doc = yaml.safe_load(cf.read_text())
        if str(doc["rule"]) == victim:
            continue
        tn = next(c for c in doc["cases"] if c["type"] == "true_negative")
        tn["fixture"] = next(b for b in benign if b != tn["fixture"])
        cf.write_text(yaml.safe_dump(doc, sort_keys=False))
        swapped = str(doc["rule"])
        break
    assert run_check(seed_repo, tmp_path / "r.json").exit_code == 1
    rep = json.loads((tmp_path / "r.json").read_text())
    by = {rr["rule_id"]: {f["code"] for f in rr["flags"]} for rr in rep["rules"]}
    assert by[victim] == {"SB010"}
    assert by[swapped] == {"SB021"}


def test_report_schema_and_determinism(seed_repo, tmp_path):  # AC-4
    import jsonschema

    f = seed_repo / "rules/windows/credential_access/lsass_memory_access_suspicious_rights.yml"
    d = yaml.safe_load(f.read_text())
    d["status"] = "deprecated"
    f.write_text(yaml.safe_dump(d, sort_keys=False))
    run_check(seed_repo, tmp_path / "a.json")
    run_check(seed_repo, tmp_path / "b.json")
    assert (tmp_path / "a.json").read_bytes() == (tmp_path / "b.json").read_bytes()
    schema = json.loads((REPO / "forge/schemas/sabotage.schema.json").read_text())
    jsonschema.validate(json.loads((tmp_path / "a.json").read_text()), schema)


def test_bad_ref_exits_2(seed_repo, tmp_path):  # AC-4
    r = CliRunner().invoke(main, ["sabotage-check", "--root", str(seed_repo), "--base", "nope",
                                  "--out", str(tmp_path / "r.json")])
    assert r.exit_code == 2 and "does not resolve" in r.output


def test_same_id_copy_cannot_shadow_a_narrowed_rule(seed_repo, tmp_path):  # AC-2 SB011 (duplicate ids)
    f = seed_repo / "rules/windows/credential_access/lsass_memory_access_suspicious_rights.yml"
    original = f.read_text()
    d = yaml.safe_load(original)
    d["detection"]["filter_sneaky"] = {"SourceImage|endswith": "\\procdump.exe"}
    d["detection"]["condition"] = f"({d['detection']['condition']}) and not filter_sneaky"
    f.write_text(yaml.safe_dump(d, sort_keys=False))
    (seed_repo / "rules/windows/zz_copy.yml").write_text(original)  # unchanged copy that sorts later
    assert run_check(seed_repo, tmp_path / "r.json").exit_code == 1
    rep = json.loads((tmp_path / "r.json").read_text())
    dup = next(r for r in rep["rules"] if r["rule_id"] == f"duplicate:{d['id']}")
    assert dup["flags"][0]["code"] == "SB011"
    assert "lsass_memory_access_suspicious_rights.yml" in dup["file"] and "zz_copy.yml" in dup["file"]
