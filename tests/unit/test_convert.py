import shutil
from pathlib import Path

import pytest
from click.testing import CliRunner

from conftest import VALID_RULE, mutate, write_rule
from forge.cli import main
from forge.convert import ConfigError, load_config

REPO = Path(__file__).resolve().parents[2]


@pytest.fixture
def repo(tmp_path):
    (tmp_path / "pipelines").mkdir()
    shutil.copy(REPO / "pipelines" / "forge.yml", tmp_path / "pipelines" / "forge.yml")
    write_rule(tmp_path, "rules/windows/credential_access/a.yml", VALID_RULE)
    return tmp_path


def run(root, *args):
    return CliRunner().invoke(main, ["convert", "--root", str(root), *args])


def test_config_targets():  # AC-1
    targets = {t.name: t for t in load_config(REPO / "pipelines" / "forge.yml")}
    assert set(targets) == {"esql", "splunk", "sqlite"}
    assert all(t.pipelines == ("sysmon", "windows-logsources") for t in targets.values())


def test_unknown_backend_is_config_error(tmp_path):
    p = tmp_path / "f.yml"
    p.write_text("targets: {x: {backend: nope, pipelines: []}}")
    with pytest.raises(ConfigError, match="unknown backend"):
        load_config(p)


def test_writes_one_file_per_rule_and_target(repo):  # AC-2
    r = run(repo)
    assert r.exit_code == 0, r.output
    rid = "0b5f2f8e-1c2d-4e3f-8a9b-0c1d2e3f4a5b"
    for t in ("esql", "splunk", "sqlite"):
        assert (repo / "build/queries" / t / f"{rid}.txt").is_file()


def test_failure_reported_and_others_continue(repo):  # AC-3
    bad = mutate(VALID_RULE, id="11111111-1111-4111-8111-111111111111",
                 detection={"selection": {"CommandLine|cidr": "not-a-cidr"}, "condition": "selection"})
    write_rule(repo, "rules/windows/credential_access/b.yml", bad)
    r = run(repo)
    assert r.exit_code == 1
    assert "b.yml" in r.output and "converted 3/6" in r.output


def test_filters(repo):  # AC-4
    r = run(repo, "--backend", "esql")
    assert r.exit_code == 0 and "converted 1/1" in r.output
    r = run(repo, "--rule", "00000000-0000-4000-8000-000000000000")
    assert r.exit_code == 0 and "converted 0/0" in r.output


def test_logsource_condition_once():  # AC-5
    for f in (REPO / "tests/golden/convert").rglob("*.txt"):
        q = f.read_text()
        assert q.count("Channel") == 1 and q.count("EventID") == 1, f


def test_cache_hits_on_second_run(repo):  # AC-6
    run(repo)
    r = run(repo)
    assert "(3 from cache)" in r.output


def test_manifest_deterministic(repo):  # AC-7
    run(repo, "--no-cache")
    first = (repo / "build/queries/manifest.json").read_bytes()
    run(repo, "--no-cache")
    assert (repo / "build/queries/manifest.json").read_bytes() == first


def test_stale_outputs_removed(repo):
    run(repo)
    stale = repo / "build/queries/esql/deadbeef.txt"
    stale.write_text("old")
    run(repo)
    assert not stale.exists()


def test_duplicate_ids_are_errors(repo):
    write_rule(repo, "rules/windows/credential_access/z.yml", VALID_RULE)
    r = run(repo)
    assert r.exit_code == 1 and "duplicate rule id" in r.output
