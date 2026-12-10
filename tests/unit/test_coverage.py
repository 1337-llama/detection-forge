"""Spec 008: coverage levels, layer, summary, determinism and --diff."""

import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner

from forge import coverage as cov
from forge.cases import Case
from forge.cli import main

REPO = Path(__file__).resolve().parents[2]
GOLDEN = REPO / "tests/golden/coverage"


def side(root: Path, rel: str, source: str) -> str:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text('{"EventID": 1}\n')
    p.with_name(p.name[:-6] + ".provenance.yml").write_text(yaml.safe_dump({"source": source}))
    return rel


def rule(rid="r1", techs=("T1003.001",), status="experimental"):
    return cov.Rule(rid, f"rules/{rid}.yml", f"Rule {rid}", status, tuple(techs))


def case(name, kind="true_positive", fixture="fixtures/pub.jsonl", rid="r1"):
    return Case(rid, name, kind, fixture, 1 if kind == "true_positive" else None,
                0 if kind == "true_negative" else None, "tests/cases/x.yml")


def res(name, status="pass", tier="sqlite", rid="r1", kind="true_positive"):
    return {"rule_id": rid, "case": name, "kind": kind, "status": status, "tier": tier}


@pytest.fixture
def tree(tmp_path):
    side(tmp_path, "fixtures/pub.jsonl", "public-dataset")
    side(tmp_path, "fixtures/lab.jsonl", "lab")
    side(tmp_path, "fixtures/syn.jsonl", "synthetic")
    return tmp_path


TP, TN = "true_positive", "true_negative"


@pytest.mark.parametrize("cases, results, status, expected", [
    # tag only: no cases
    ([], [], "experimental", 1),
    # passing TP on public data, passing TN → validated
    ([case("tp"), case("tn", TN, "tests/benign/b.jsonl")], [res("tp"), res("tn", kind=TN)], "experimental", 3),
    # lab fixture validates too
    ([case("tp", fixture="fixtures/lab.jsonl")], [res("tp")], "experimental", 3),
    # passing TP but failing TN → only tagged (a broken rule is not tested)
    ([case("tp"), case("tn", TN)], [res("tp"), res("tn", "fail", kind=TN)], "experimental", 1),
    # an errored case also blocks
    ([case("tp"), case("tn", TN)], [res("tp"), res("tn", "error", kind=TN)], "experimental", 1),
    # a case with no result counts as not passing
    ([case("tp"), case("tn", TN)], [res("tp")], "experimental", 1),
    # synthetic-only TP → tested, never validated
    ([case("tp", fixture="fixtures/syn.jsonl")], [res("tp")], "experimental", 2),
    # pointer-only TP → tested (pointers record no source)
    ([case("tp", fixture="fixtures/pointers/p.yml")], [res("tp")], "experimental", 2),
    # synthetic TP plus public TP → validated through the public one
    ([case("a", fixture="fixtures/syn.jsonl"), case("b")], [res("a"), res("b")], "experimental", 3),
    # backend-only pass does not count (D-13)
    ([case("tp")], [res("tp", tier="elastic"), res("tp", tier="differential")], "experimental", 1),
    # TN only → tagged
    ([case("tn", TN)], [res("tn", kind=TN)], "experimental", 1),
    # unsupported rule → not counted at all
    ([case("tp")], [res("tp")], "unsupported", 0),
    ([case("tp")], [res("tp")], "deprecated", 0),
])
def test_levels(tree, cases, results, status, expected):  # AC-1, AC-2
    techs = cov.compute(tree, [rule(status=status)], cases, results)
    assert (techs["T1003.001"].level if techs else 0) == expected


def test_mixed_fixture_case_is_not_validated(tree, monkeypatch):  # AC-1: every fixture must validate
    monkeypatch.setattr(cov, "case_fixtures", lambda c: ["fixtures/pub.jsonl", "fixtures/syn.jsonl"])
    techs = cov.compute(tree, [rule()], [case("tp")], [res("tp")])
    assert techs["T1003.001"].level == 2


def test_sidecar_without_valid_yaml_does_not_validate(tree):
    (tree / "fixtures/bad.provenance.yml").write_text("source: [unclosed")
    (tree / "fixtures/bad.jsonl").write_text("{}\n")
    assert not cov.fixture_validates(tree, "fixtures/bad.jsonl")


def test_highest_rule_wins_and_no_rollup(tree):  # AC-1
    rules = [rule("a", ("T1003.001",)), rule("b", ("T1003.001", "T1003")), rule("c", ("T1558.003",))]
    cases = [case("tp", rid="a"), case("tp", rid="b", fixture="fixtures/syn.jsonl")]
    techs = cov.compute(tree, rules, cases, [res("tp", rid="a"), res("tp", rid="b")])
    assert techs["T1003.001"].level == 3
    assert techs["T1003"].level == 2  # tagged directly; not lifted by its sub-technique
    assert techs["T1558.003"].level == 1
    assert "T1558" not in techs  # never rolled up


def test_tags_parsed_case_insensitively(tmp_path):
    (tmp_path / "rules").mkdir()
    (tmp_path / "rules/x.yml").write_text(yaml.safe_dump(
        {"id": "x", "title": "X", "status": "test", "tags": ["attack.T1003.001", "attack.credential-access", "cve.2021"]}))
    assert cov.load_rules(tmp_path)[0].techniques == ("T1003.001",)


def test_unknown_tag_is_config_error():  # AC-5
    with pytest.raises(cov.CoverageError, match="attack.t9999 is not an active"):
        cov.check_tags([rule(techs=("T9999",))], {"T1003.001"})


@pytest.mark.parametrize("content", ["not json", '{"results": [{"rule_id": "x"}], "errors": []}', '{"errors": []}'])
def test_bad_results_file(tmp_path, content):  # AC-5
    p = tmp_path / "t.json"
    p.write_text(content)
    with pytest.raises(cov.CoverageError):
        cov.load_results(p)
    with pytest.raises(cov.CoverageError):
        cov.load_results(tmp_path / "missing.json")


def _golden_inputs(tree):
    rules = [rule("a", ("T1003.001", "T1003")), rule("b", ("T1558.003",)), rule("c", ("T1649",)),
             rule("d", ("T1552.002",), "unsupported")]
    cases = [case("tp", rid="a"), case("tp", rid="b", fixture="fixtures/syn.jsonl")]
    techs = cov.compute(tree, rules, cases, [res("tp", rid="a"), res("tp", rid="b")])
    names = {"T1003": "OS Credential Dumping", "T1003.001": "LSASS Memory", "T1558.003": "Kerberoasting",
             "T1649": "Steal or Forge Authentication Certificates", "T1552.002": "Credentials in Registry"}
    old = cov.compute(tree, rules[1:], [], [])
    return rules, techs, names, cov.diff(old, techs, names, "base")


def test_layer_and_summary_golden(tree):  # AC-3, AC-4, AC-6, AC-7
    rules, techs, names, change = _golden_inputs(tree)
    out = {
        "layer.json": cov.dump_json(cov.layer(techs, {r.rule_id: r.title for r in rules})),
        "summary.md": cov.summary_md(techs, names, rules, change),
        "diff.json": cov.dump_json(change),
    }
    if os.environ.get("FORGE_UPDATE_GOLDEN"):
        GOLDEN.mkdir(parents=True, exist_ok=True)
        for k, v in out.items():
            (GOLDEN / k).write_text(v)
    for k, v in out.items():
        assert v == (GOLDEN / k).read_text(), k


def test_layer_required_fields(tree):  # AC-3
    _, techs, _, _ = _golden_inputs(tree)
    lay = cov.layer(techs, {})
    assert lay["versions"] == {"attack": "20", "navigator": "5.3.2", "layer": "4.5"}
    assert lay["domain"] == "enterprise-attack"
    assert lay["gradient"]["minValue"] == 0 and lay["gradient"]["maxValue"] == 3
    assert len(lay["legendItems"]) == 3
    by_id = {t["techniqueID"]: t for t in lay["techniques"]}
    assert by_id["T1003"]["showSubtechniques"] is True and by_id["T1003"]["score"] == 3
    assert {t["score"] for t in lay["techniques"] if "score" in t} <= {1, 2, 3}
    assert "T1552.002" not in by_id  # unsupported rule excluded
    assert [t["techniqueID"] for t in lay["techniques"]] == sorted(by_id)


def test_diff_classifies_gain_and_loss():  # AC-6
    old = {"T1": cov.Technique(3), "T2": cov.Technique(1)}
    new = {"T2": cov.Technique(2), "T3": cov.Technique(1)}
    d = cov.diff(old, new, {}, "main")
    assert [(c["technique"], c["old"], c["new"]) for c in d["changes"]] == [
        ("T1", "validated", "none"), ("T2", "tagged", "tested"), ("T3", "none", "tagged")]
    assert (d["gained"], d["lost"]) == (2, 1)


# --- CLI and --diff against a temporary git repository ----------------------

def git(root, *args):
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True,
                   env={**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
                        "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com"})


@pytest.fixture
def seed_repo(tmp_path):
    """A copy of the seed set in a fresh git repo, with the ATT&CK cache linked in."""
    root = tmp_path / "repo"
    for d in cov.DIFF_PATHS:
        shutil.copytree(REPO / d, root / d)
    (root / ".cache").mkdir()
    (root / ".cache/attack").symlink_to(REPO / ".cache/attack")
    git(root, "init", "-q", "-b", "main")
    git(root, "add", "rules", "tests", "fixtures", "pipelines")
    git(root, "commit", "-q", "-m", "base")
    return root


needs_attack = pytest.mark.skipif(not (REPO / ".cache/attack").is_dir(),
                                  reason="ATT&CK bundle not fetched (scripts/fetch_attack.py)")


def run_cov(root, *args):
    return CliRunner().invoke(main, ["coverage", "--root", str(root), *args])


@needs_attack
def test_diff_against_base_and_determinism(seed_repo, tmp_path):  # AC-6, AC-7
    # Narrow one rule's coverage: mark it unsupported, so its technique leaves the layer.
    target = seed_repo / "rules/windows/credential_access/certificate_request_for_alternate_identity.yml"
    target.write_text(target.read_text().replace("status: experimental", "status: unsupported"))
    git(seed_repo, "commit", "-qam", "narrow")
    outs = []
    for i in (1, 2):
        r = run_cov(seed_repo, "--out", str(tmp_path / f"c{i}"), "--diff", "HEAD~1")
        assert r.exit_code == 0, r.output
        outs.append({f: (tmp_path / f"c{i}" / f).read_bytes() for f in ("layer.json", "summary.md", "diff.json")})
    assert outs[0] == outs[1]
    d = json.loads(outs[0]["diff.json"])
    # Only T1649 changed: every other base technique stayed validated, which proves the
    # base TN cases ran against the extracted benign baseline and pipeline.
    assert d["changes"] == [{"technique": "T1649", "name": "Steal or Forge Authentication Certificates",
                             "old": "validated", "new": "none"}]
    assert b"/tmp" not in outs[0]["summary.md"] and str(tmp_path).encode() not in outs[0]["layer.json"]


@needs_attack
def test_results_file_matches_running_fast_tier(seed_repo, tmp_path):  # AC-2
    t = CliRunner().invoke(main, ["test", "--root", str(seed_repo), "--json-out", str(tmp_path / "t.json")])
    assert t.exit_code == 0, t.output
    a = run_cov(seed_repo, "--out", str(tmp_path / "a"), "--results", str(tmp_path / "t.json"))
    b = run_cov(seed_repo, "--out", str(tmp_path / "b"))
    assert a.exit_code == b.exit_code == 0
    assert (tmp_path / "a/layer.json").read_bytes() == (tmp_path / "b/layer.json").read_bytes()
    assert "12 validated" in a.output


@needs_attack
def test_bad_ref_and_bad_tag_exit_2(seed_repo, tmp_path):  # AC-5, AC-6
    r = run_cov(seed_repo, "--out", str(tmp_path / "o"), "--diff", "no-such-ref")
    assert r.exit_code == 2 and "does not resolve" in r.output
    f = seed_repo / "rules/windows/credential_access/certificate_request_for_alternate_identity.yml"
    f.write_text(f.read_text().replace("attack.t1649", "attack.t9999"))
    r = run_cov(seed_repo, "--out", str(tmp_path / "o"))
    assert r.exit_code == 2 and "attack.t9999" in r.output


def test_pointer_cache_used_only_on_hash_match(tmp_path):  # AC-6
    root, base = tmp_path / "root", tmp_path / "base"
    data = b'{"EventID": 1}\n'
    (root / ".cache/fixtures").mkdir(parents=True)
    (root / ".cache/fixtures/good.jsonl").write_bytes(data)
    (root / ".cache/fixtures/stale.jsonl").write_bytes(data)
    (base / "fixtures/pointers").mkdir(parents=True)
    (base / "fixtures/pointers/good.yml").write_text(yaml.safe_dump({"sha256": hashlib.sha256(data).hexdigest()}))
    (base / "fixtures/pointers/stale.yml").write_text(yaml.safe_dump({"sha256": "0" * 64}))
    cov.seed_pointer_cache(root, base)
    assert (base / ".cache/fixtures/good.jsonl").read_bytes() == data
    assert not (base / ".cache/fixtures/stale.jsonl").exists()


def test_extract_base_skips_paths_missing_at_ref(tmp_path):
    root = tmp_path / "r"
    (root / "rules").mkdir(parents=True)
    (root / "rules/a.yml").write_text("id: a\n")
    git(root, "init", "-q", "-b", "main")
    git(root, "add", ".")
    git(root, "commit", "-q", "-m", "only rules")
    dest = tmp_path / "d"
    dest.mkdir()
    cov.extract_base(root, "HEAD", dest)
    assert (dest / "rules/a.yml").is_file() and not (dest / "fixtures").exists()
