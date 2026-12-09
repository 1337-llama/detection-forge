import json

from click.testing import CliRunner

from conftest import VALID_RULE, mutate, write_rule
from forge.cli import main


def _run(tmp_path, lock, fmt):
    return CliRunner().invoke(main, ["lint", "--root", str(tmp_path), "--attack-lock", str(lock),
                                     "--format", fmt, str(tmp_path / "rules")])


def test_output_sorted_and_deterministic(tmp_path, mini_attack):  # AC-11
    write_rule(tmp_path, "rules/windows/credential_access/b.yml", mutate(VALID_RULE, author="x", level="bad"))
    write_rule(tmp_path, "rules/windows/credential_access/a.yml", mutate(VALID_RULE, id="nope"))
    for fmt in ("text", "json"):
        r1, r2 = _run(tmp_path, mini_attack, fmt), _run(tmp_path, mini_attack, fmt)
        assert r1.exit_code == 1 and r1.output == r2.output
    data = json.loads(_run(tmp_path, mini_attack, "json").output)
    keys = [(d["file"], d["code"], d["path"]) for d in data]
    assert keys == sorted(keys)
    text_lines = _run(tmp_path, mini_attack, "text").output.splitlines()
    assert text_lines == sorted(text_lines)


def test_exit_2_on_hash_mismatch(tmp_path, mini_attack):  # AC-10
    lock = json.loads(mini_attack.read_text())
    with open(lock["path"], "a") as f:
        f.write(" ")
    write_rule(tmp_path, "rules/windows/credential_access/a.yml", VALID_RULE)
    r = _run(tmp_path, mini_attack, "text")
    assert r.exit_code == 2 and lock["sha256"] in r.output


def test_exit_0_and_silent_on_valid(tmp_path, mini_attack):  # AC-3
    write_rule(tmp_path, "rules/windows/credential_access/a.yml", VALID_RULE)
    r = _run(tmp_path, mini_attack, "text")
    assert r.exit_code == 0 and r.output == ""
