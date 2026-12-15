"""Spec 017 AC-11: release workflow and scripts."""
import hashlib
import importlib.util
import json
import re
import subprocess
from pathlib import Path

import pytest
from test_workflows import load, uses

REPO = Path(__file__).resolve().parents[2]


def _script(name):
    spec = importlib.util.spec_from_file_location(name, REPO / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


notes = _script("release_notes")
check = _script("check_release")


# --- AC-1, AC-3, AC-5, AC-6, AC-8: workflow -----------------------------------------------

def _jobs():
    return load("release.yml")["jobs"]


def test_release_trigger_and_per_job_permissions():
    wf = load("release.yml")
    assert wf["on"] == {"push": {"tags": ["v*.*.*"]}}
    assert wf["permissions"] == {}
    jobs = wf["jobs"]
    assert set(jobs) == {"build", "attest", "release"}
    assert jobs["build"]["permissions"] == {"contents": "read"}
    assert jobs["attest"]["permissions"] == {"id-token": "write", "attestations": "write", "artifact-metadata": "write"}
    assert jobs["release"]["permissions"] == {"contents": "write"}
    text = (REPO / ".github/workflows/release.yml").read_text()
    assert re.findall(r"secrets\.\w+", text) == []
    assert all(re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", u) for u in uses(wf))


def test_privileged_jobs_run_no_repository_code():
    for name in ("attest", "release"):
        job = _jobs()[name]
        steps_text = repr(job["steps"])
        assert "actions/checkout@" not in steps_text and "setup-uv@" not in steps_text, name
        assert "uv " not in "\n".join(s.get("run", "") for s in job["steps"]), name
        assert all(s.get("uses", "").startswith(("actions/download-artifact@", "actions/attest@")) or "run" in s
                   for s in job["steps"]), name


def test_build_steps_in_order():
    job = _jobs()["build"]
    checkout = job["steps"][0]
    assert checkout["uses"].startswith("actions/checkout@")
    assert checkout["with"] == {"persist-credentials": False, "fetch-depth": 0}
    runs = "\n".join(s.get("run", "") for s in job["steps"])
    order = ["uv sync --locked", "scripts/check_release.py", "scripts/release_notes.py",
             "forge test --require-coverage", "forge coverage", "uv build",
             "uv export --format cyclonedx1.5 --preview-features sbom-export", "sha256sum"]
    pos = [runs.index(x) for x in order]
    assert pos == sorted(pos)
    setup = next(s for s in job["steps"] if s.get("uses", "").startswith("astral-sh/setup-uv@"))
    assert re.fullmatch(r"\d+\.\d+\.\d+", setup["with"]["version"])  # AC-5: uv pinned


def test_release_is_draft_only():
    job = _jobs()["release"]
    assert job["needs"] == ["build", "attest"]
    assert "needs.attest.result == 'skipped'" in job["if"]
    run = "\n".join(s.get("run", "") for s in job["steps"])
    assert "gh release create" in run and "--draft" in run and "--verify-tag" in run
    assert '--repo "$GITHUB_REPOSITORY"' in run
    for name in ("attest", "release"):
        steps = _jobs()[name]["steps"]
        assert steps[1]["run"] == "cd out/dist && sha256sum -c SHA256SUMS", name
    assert "gh release edit" not in run and "--draft=false" not in run  # never publishes (D-34)


def test_attestation_only_when_public():
    job = _jobs()["attest"]
    assert job["needs"] == "build"
    assert job["if"] == "${{ !github.event.repository.private }}"
    att = next(s for s in job["steps"] if s.get("uses", "").startswith("actions/attest@"))
    assert "out/dist/*.whl" in att["with"]["subject-path"]


# --- AC-7: release notes -------------------------------------------------------------------

CHANGELOG = """# Changelog

## [Unreleased]

## [0.2.0]

## [0.1.0] - 2026-12-20
### Added
- Thing one.

## [0.0.1]
- Old.

[0.1.0]: https://example.com/compare
"""


def test_release_notes_section(tmp_path, capsys):
    assert notes.section(CHANGELOG, "0.1.0") == "### Added\n- Thing one."
    assert notes.section(CHANGELOG, "0.0.1") == "- Old."
    assert not notes.section(CHANGELOG, "0.2.0")      # empty
    assert notes.section(CHANGELOG, "9.9.9") is None   # missing
    f = tmp_path / "CHANGELOG.md"
    f.write_text(CHANGELOG)
    assert notes.main(["x", "0.1.0", str(f)]) == 0
    assert notes.main(["x", "0.2.0", str(f)]) == 1
    assert notes.main(["x", "9.9.9", str(f)]) == 1


def test_repo_changelog_covers_current_version():
    import tomllib

    text = (REPO / "CHANGELOG.md").read_text()
    version = tomllib.loads((REPO / "pyproject.toml").read_text())["project"]["version"]
    assert "## [Unreleased]" in text
    assert notes.section(text, version) or notes.section(text, "Unreleased")


# --- AC-2, AC-4: preconditions -------------------------------------------------------------

def _git(root, *args):
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)


def _sha(root, ref="HEAD"):
    return subprocess.run(["git", "-C", str(root), "rev-parse", ref], check=True, capture_output=True,
                          text=True).stdout.strip()


@pytest.fixture
def rel(tmp_path):
    """A repository at version 0.1.0 with `origin/main` at HEAD and the v1 set."""
    root = tmp_path / "r"
    (root / "forge").mkdir(parents=True)
    (root / "pyproject.toml").write_text('[project]\nname = "x"\nversion = "0.1.0"\n')
    (root / "forge/__init__.py").write_text('__version__ = "0.1.0"\n')
    (root / "agent/schemas").mkdir(parents=True)
    (root / "agent/schemas/eval_report.schema.json").write_text(
        (REPO / "agent/schemas/eval_report.schema.json").read_text())
    (root / "agent/eval/benchmarks/v1").mkdir(parents=True)
    (root / "agent/eval/benchmarks/v1/set.yml").write_text("entries: []\n")
    _git(root, "init", "-q", "-b", "main")
    _git(root, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "--allow-empty", "-m", "base")
    _git(root, "add", "-A")
    _git(root, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "-m", "v0.1.0")
    _git(root, "update-ref", "refs/remotes/origin/main", "HEAD")
    return root


def _report(root, **over):
    from types import SimpleNamespace

    from forge.agent import evaluate as ev

    ctx = SimpleNamespace(model="claude-opus-5-5", scope=("T1003.001",), budget=1.0)
    doc = ev.build_report(root / "agent/eval/benchmarks/v1", {"attack_version": "20.1"}, [], ctx,
                          served={"claude-opus-5-5"}, prompt_versions={"extract": "extract_v1", "author": "author_v1"},
                          commit=_sha(root, "HEAD~1"), incomplete=False, cassettes=False)
    doc["set"]["sha256"] = hashlib.sha256((root / "agent/eval/benchmarks/v1/set.yml").read_bytes()).hexdigest()
    doc["set"]["by_status"] = {"scored": 18, "unavailable": 2}
    doc["generated_at"] = "2026-12-20T00:00:00Z"
    for k, v in over.items():
        if "." in k:
            a, b = k.split(".")
            doc[a] = dict(doc[a], **{b: v})
        else:
            doc[k] = v
    return doc


def _write(root, name, doc, md=True):
    d = root / "agent/eval/reports"
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{name}.json").write_text(json.dumps(doc))
    if md:
        (d / f"{name}.md").write_text("x")


def test_tag_must_match_both_versions(rel):
    assert check.check_tag("v0.1.0", rel) == "0.1.0"
    with pytest.raises(check.ReleaseError, match="must equal"):
        check.check_tag("v0.1.1", rel)
    (rel / "forge/__init__.py").write_text('__version__ = "0.0.9"\n')
    with pytest.raises(check.ReleaseError, match="must equal"):
        check.check_tag("v0.1.0", rel)


def test_tagged_commit_must_be_on_main(rel):
    _git(rel, "update-ref", "refs/remotes/origin/main", "HEAD~1")
    with pytest.raises(check.ReleaseError, match="not on origin/main"):
        check.check_tag("v0.1.0", rel)


def test_pre_0_1_needs_no_report(rel, capsys):
    (rel / "pyproject.toml").write_text('[project]\nname = "x"\nversion = "0.0.9"\n')
    (rel / "forge/__init__.py").write_text('__version__ = "0.0.9"\n')
    (rel / "CHANGELOG.md").write_text("## [0.0.9]\n- agent quality is not measured\n")
    assert check.main(["x", "v0.0.9", str(rel)]) == 0
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize("over, why", [
    ({"incomplete": True}, "incomplete run"),
    ({"cassettes": True}, "replayed cassettes"),
    ({"set.path": "agent/eval/benchmarks/v2"}, "not agent/eval/benchmarks/v1"),
    ({"set.sha256": "0" * 64}, "does not match"),
    ({"model.served": []}, "no served model"),
    ({"set.by_status": {"scored": 14}}, "14 scored entries"),
    ({"commit": "f" * 64}, "not an ancestor"),
    ({"limitations": 3}, "schema"),
])
def test_report_rejections(rel, over, why):
    schema = json.loads((rel / "agent/schemas/eval_report.schema.json").read_text())
    p = rel / "agent/eval/reports/a.json"
    p.parent.mkdir(parents=True)
    p.with_suffix(".md").write_text("x")
    reason = check.reject_reason(_report(rel, **over), p, rel, schema)
    assert reason and why in reason
    assert check.reject_reason(_report(rel), p, rel, schema) is None


def test_no_report_needs_the_unmeasured_marker(rel, capsys):  # D-35
    assert check.main(["x", "v0.1.0", str(rel)]) == 1
    assert "agent quality is not measured" in capsys.readouterr().err
    (rel / "CHANGELOG.md").write_text("## [0.1.0]\n- Note: agent quality is not measured.\n")
    assert check.main(["x", "v0.1.0", str(rel)]) == 0
    assert capsys.readouterr().out == ""
    (rel / "CHANGELOG.md").write_text("## [0.1.0]\n- x\n\n## [0.0.9]\n- agent quality is not measured\n")
    assert check.main(["x", "v0.1.0", str(rel)]) == 1  # the marker must be in this version's section


def test_newest_valid_report_is_chosen(rel, capsys):
    _write(rel, "a", _report(rel, cassettes=True, generated_at="2026-12-22T00:00:00Z"))
    _write(rel, "b", _report(rel, generated_at="2026-12-21T00:00:00Z"), md=False)
    (rel / "agent/eval/reports/c.json").write_text("{not json")
    assert check.main(["x", "v0.1.0", str(rel)]) == 1
    assert "replayed cassettes" in capsys.readouterr().err
    _write(rel, "d", _report(rel, generated_at="2026-12-19T00:00:00Z"))
    _write(rel, "e", _report(rel, generated_at="2026-12-20T00:00:00Z"))
    assert check.main(["x", "v0.1.0", str(rel)]) == 0
    assert capsys.readouterr().out.strip() == "agent/eval/reports/e.json"


def test_eval_run_marks_cassette_reports():
    src = (REPO / "forge/cli.py").read_text()
    assert "cassettes=cassettes is not None" in src


def test_unsafe_report_path_refused(rel, capsys):
    _write(rel, "bad name;x", _report(rel))
    assert check.main(["x", "v0.1.0", str(rel)]) == 1
    assert "characters outside" in capsys.readouterr().err
