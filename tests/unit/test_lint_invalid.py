import pytest

from conftest import VALID_RULE, mutate, write_rule
from forge.lint import collect_rule_files, run_lint

CA = "rules/windows/credential_access/r.yml"


def codes(tmp_path, ctx, text, rel=CA):
    p = write_rule(tmp_path, rel, text)
    return {f.code for f in run_lint(collect_rule_files([p], tmp_path), ctx)}


@pytest.mark.parametrize("text,code", [
    ("title: [unclosed", "DF001"),                                   # AC-4 YAML
    ("- just\n- a list\n", "DF001"),
    (mutate(VALID_RULE, level="catastrophic"), "DF002"),             # AC-4 schema
    (mutate(VALID_RULE, description=None), "DF010"),                 # AC-5
    (mutate(VALID_RULE, author="Jane Example"), "DF011"),
    (mutate(VALID_RULE, id="not-a-uuid"), "DF012"),
    (mutate(VALID_RULE, id="0b5f2f8e-1c2d-1e3f-8a9b-0c1d2e3f4a5b"), "DF012"),  # UUID v1
    (mutate(VALID_RULE, tags=["attack.credential-access"]), "DF020"),           # AC-6
    (mutate(VALID_RULE, tags=["attack.credential-access", "attack.t1234"]), "DF021"),
    (mutate(VALID_RULE, tags=["attack.credential-access", "attack.t9999"]), "DF021"),  # revoked
    (mutate(VALID_RULE, tags=["attack.t1003.001"]), "DF022"),        # AC-7
])
def test_invalid_rule_reports_code(tmp_path, ctx, text, code):
    assert code in codes(tmp_path, ctx, text)


def test_tactic_tag_only_required_under_tactic_dir(tmp_path, ctx):
    text = mutate(VALID_RULE, tags=["attack.t1003.001"])
    assert "DF022" not in codes(tmp_path, ctx, text, rel="rules/other/r.yml")


def test_pysigma_parse_error_reported(tmp_path, ctx):  # AC-4 / DF003
    text = mutate(VALID_RULE, detection={"selection": {"Image": "x"}, "condition": "selection and missing"})
    assert "DF003" in codes(tmp_path, ctx, text)


@pytest.mark.parametrize("pattern", [
    "(a+)+", "(?:ab*)*", "(a|a)+", "(a|ab)*", "x" * 513,
])
def test_unsafe_regex(tmp_path, ctx, pattern):  # AC-8
    det = {"selection": {"CommandLine|re": pattern}, "condition": "selection"}
    assert "DF030" in codes(tmp_path, ctx, mutate(VALID_RULE, detection=det))


@pytest.mark.parametrize("pattern", ["^cmd\\.exe$", "(a|b)+", "a+b*", "(abc)+"])
def test_safe_regex(tmp_path, ctx, pattern):
    det = {"selection": {"CommandLine|re": pattern}, "condition": "selection"}
    assert "DF030" not in codes(tmp_path, ctx, mutate(VALID_RULE, detection=det))


def test_duplicate_ids(tmp_path, ctx):  # AC-9
    a = write_rule(tmp_path, "rules/windows/credential_access/a.yml", VALID_RULE)
    b = write_rule(tmp_path, "rules/windows/credential_access/b.yml", VALID_RULE)
    found = run_lint(collect_rule_files([a, b], tmp_path), ctx)
    dup = sorted(f.file for f in found if f.code == "DF040")
    assert dup == ["rules/windows/credential_access/a.yml", "rules/windows/credential_access/b.yml"]
