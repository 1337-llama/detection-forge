from pathlib import Path

from click.testing import CliRunner

from forge.cli import main

REPO = Path(__file__).resolve().parents[2]
GOLDEN = REPO / "tests" / "golden" / "convert"


def test_seed_rules_match_golden(tmp_path):  # AC-8
    out = tmp_path / "out"
    (out / "pipelines").mkdir(parents=True)
    (out / "pipelines" / "forge.yml").write_text((REPO / "pipelines/forge.yml").read_text())
    r = CliRunner().invoke(main, ["convert", "--root", str(out), "--no-cache", str(REPO / "rules")])
    assert r.exit_code == 0, r.output
    golden = sorted(p.relative_to(GOLDEN) for p in GOLDEN.rglob("*.txt"))
    produced = sorted(p.relative_to(out / "build/queries") for p in (out / "build/queries").rglob("*.txt"))
    assert golden == produced and len(golden) == 45  # 15 rules x 3 targets
    for rel in golden:
        assert (out / "build/queries" / rel).read_text() == (GOLDEN / rel).read_text(), rel
