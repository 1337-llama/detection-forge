from conftest import VALID_RULE, write_rule
from forge.lint import collect_rule_files, run_lint


def test_valid_rule_has_no_findings(tmp_path, ctx):  # AC-3
    p = write_rule(tmp_path, "rules/windows/credential_access/ok.yml", VALID_RULE)
    assert run_lint(collect_rule_files([p], tmp_path), ctx) == []
