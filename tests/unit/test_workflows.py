import re
from pathlib import Path

import yaml

WF = Path(__file__).resolve().parents[2] / ".github" / "workflows"


def load(name):
    data = yaml.safe_load((WF / name).read_text())
    data["on"] = data.pop(True, data.get("on"))  # YAML 1.1 parses `on` as True
    return data


def uses(data):
    return [s["uses"] for j in data["jobs"].values() for s in j["steps"] if "uses" in s]


def test_all_actions_pinned_to_sha():  # AC-8
    for f in WF.glob("*.yml"):
        for u in uses(load(f.name)):
            assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", u), f"{f.name}: {u}"


def test_ci_is_read_only_pull_request():  # AC-1
    ci = load("ci.yml")
    assert set(ci["on"]) == {"pull_request"}
    assert ci["permissions"] == {"contents": "read"}
    assert all("if" not in j for j in ci["jobs"].values())  # a skipped job reports success
    assert "secrets." not in (WF / "ci.yml").read_text()


def test_comment_job_never_runs_pr_code():  # AC-4
    c = load("comment.yml")
    assert set(c["on"]) == {"workflow_run"}
    assert c["permissions"] == {}
    job = c["jobs"]["comment"]
    assert job["permissions"] == {"actions": "read", "pull-requests": "write"}
    checkout = next(s for s in job["steps"] if s.get("uses", "").startswith("actions/checkout@"))
    assert checkout["with"]["ref"] == "${{ github.event.repository.default_branch }}"
    text = (WF / "comment.yml").read_text()
    assert "head_sha }}" not in text.split("run: |", 1)[0].split("checkout@", 1)[1]
    # untrusted event values reach the shell only through env, never inline
    run_block = text.split("run: |", 1)[1]
    assert "${{" not in run_block
    assert "pull_requests" not in text


def test_ci_runs_fast_tier_and_gates_on_it():  # spec 005 AC-7
    steps = load("ci.yml")["jobs"]["checks"]["steps"]
    test = next(s for s in steps if s.get("id") == "test")
    assert "forge test --require-coverage --junit build/junit.xml --json-out build/tests.json" in test["run"]
    gate = steps[-1]
    assert "steps.test.outcome" in gate["if"]


def test_comment_lookup_pages_through_all_comments():  # spec 005 AC-7
    text = (WF / "comment.yml").read_text()
    assert '-f page="$page"' in text and "per_page=100" in text and "jq -s" in text


def test_backend_workflow_triggers_and_permissions():  # spec 007 AC-7
    b = load("backend.yml")
    assert set(b["on"]) == {"schedule", "pull_request", "workflow_dispatch"}
    assert "labeled" in b["on"]["pull_request"]["types"]
    assert b["permissions"] == {"contents": "read"}
    text = (WF / "backend.yml").read_text()
    assert "secrets." not in text and "backend-test" in text and "^(pipelines/" in text
    svc = b["jobs"]["backend"]["services"]["elasticsearch"]
    assert re.fullmatch(r"elasticsearch:\d+\.\d+\.\d+", svc["image"])  # pinned version
    run = " ".join(s.get("run", "") for s in b["jobs"]["backend"]["steps"])
    assert "forge test --differential --require-coverage" in run and "diff -u" in run


def test_compose_pins_image_and_binds_localhost():  # spec 007 AC-6
    c = yaml.safe_load((WF.parents[1] / "docker-compose.backend.yml").read_text())
    es = c["services"]["elasticsearch"]
    assert re.fullmatch(r"elasticsearch:\d+\.\d+\.\d+", es["image"])
    assert es["ports"] == ["127.0.0.1:9200:9200"]
    assert es["environment"]["ES_JAVA_OPTS"] == "-Xms1g -Xmx1g"


def test_ci_builds_coverage_twice_and_gates():  # spec 008 AC-8
    ci = load("ci.yml")
    steps = ci["jobs"]["checks"]["steps"]
    assert steps[0]["with"]["fetch-depth"] == 0
    cov = next(s for s in steps if s.get("id") == "coverage")
    assert cov["run"].count("forge coverage --results build/tests.json --diff \"$BASE_SHA\"") == 2
    assert "diff -r build/coverage build/coverage-rerun" in cov["run"]
    assert cov["env"]["BASE_SHA"] == "${{ github.event.pull_request.base.sha }}"
    summ = next(s for s in steps if s.get("name") == "Summarize")
    assert "--coverage-dir build/coverage" in summ["run"]
    assert "steps.coverage.outcome" in steps[-1]["if"]
    assert any(s.get("with", {}).get("name") == "coverage" for s in steps)


def test_publish_coverage_trusted_and_read_only():  # spec 008 AC-9
    p = load("publish-coverage.yml")
    assert p["on"] == {"push": {"branches": ["main"]}}
    assert p["permissions"] == {"contents": "read"}
    text = (WF / "publish-coverage.yml").read_text()
    assert "secrets." not in text and "pages:" not in text.split("permissions:", 1)[1].split("jobs:", 1)[0]
    run = " ".join(s.get("run", "") for s in p["jobs"]["coverage"]["steps"])
    assert "forge coverage --results build/tests.json" in run


def test_ci_lint_runs_after_tests_with_promotion_report():  # spec 009 AC-11
    steps = load("ci.yml")["jobs"]["checks"]["steps"]
    ids = [s.get("id") for s in steps]
    assert ids.index("lint") > ids.index("test")
    lint = steps[ids.index("lint")]
    assert "--promotion-report build/tests.json" in lint["run"]


def test_ci_runs_sabotage_check_into_summary():  # spec 009 AC-8 (advisory until the gate, T5)
    steps = load("ci.yml")["jobs"]["checks"]["steps"]
    sab = next(s for s in steps if s.get("id") == "sabotage")
    assert 'forge sabotage-check --base "$BASE_SHA" --out build/sabotage.json' in sab["run"]
    assert sab["env"]["BASE_SHA"] == "${{ github.event.pull_request.base.sha }}"
    summ = next(s for s in steps if s.get("name") == "Summarize")
    assert "--sabotage-json build/sabotage.json" in summ["run"]


def test_sabotage_gate_job_runs_base_tooling():  # spec 009 AC-6, D-16
    wf = load("sabotage-gate.yml")
    assert set(wf["on"]) == {"pull_request", "pull_request_review"}
    assert wf["on"]["pull_request_review"]["types"] == ["submitted", "dismissed"]
    assert wf["permissions"] == {"contents": "read"} and list(wf["jobs"]) == ["sabotage-gate"]
    assert "sabotage-gate" not in load("ci.yml")["jobs"]
    job = wf["jobs"]["sabotage-gate"]
    assert "if" not in job
    assert job["permissions"] == {"contents": "read", "pull-requests": "read"}
    steps = job["steps"]
    co = [s for s in steps if str(s.get("uses", "")).startswith("actions/checkout@")]
    assert [c["with"]["path"] for c in co] == ["base", "head"]
    assert co[0]["with"]["ref"] == "${{ github.event.pull_request.base.sha }}"
    assert co[1]["with"]["ref"] == "${{ github.event.pull_request.head.sha }}"
    assert all(c["with"]["persist-credentials"] is False for c in co)
    runs = [s for s in steps if "run" in s]
    assert all(s.get("working-directory") == "base" for s in runs)  # nothing from head/ is installed or run
    check = next(s for s in runs if "sabotage-check" in s["run"])
    assert "--root ../head" in check["run"] and 'if [ "$rc" -ge 2 ]' in check["run"]
    gate = next(s for s in runs if s.get("name") == "Sabotage gate")
    assert "forge sabotage-gate --report ../build/sabotage.json --base-dir ." in gate["run"]
    assert "sys.exit(1 if f else 0)" in gate["run"]  # bootstrap fails closed on flags
    assert gate["env"]["GITHUB_TOKEN"] == "${{ github.token }}"
