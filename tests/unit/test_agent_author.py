"""Spec 011: planning, authoring loop, workspace guards and the D-24 coverage cap (no API calls)."""

import json
import shutil
import subprocess
from pathlib import Path

import jsonschema
import pytest
import yaml
from click.testing import CliRunner

from forge import coverage as cov
from forge.agent import author as au
from forge.agent import plan as pl
from forge.agent.workspace import Workspace, WorkspaceAbort, allowed
from forge.attack import AttackLock, load_techniques
from forge.cli import main

REPO = Path(__file__).resolve().parents[2]
ACTIVE = load_techniques(AttackLock.load(), REPO)
RUN = "0123456789abcdef0123456789abcdef"
TARGET = {"index": 0, "technique": "T1555.004", "log_source": "windows/process_creation",
          "tactic": "credential-access", "tactic_dir": "rules/windows/credential_access", "confidence": 0.9}
BEHAVIOR = {"summary": "Lists saved Windows credentials with vaultcmd", "attack": ["T1555.004"],
            "evidence_quote": "the operator ran vaultcmd.exe /listcreds on the Example Corp host",
            "log_sources": ["windows/process_creation"], "detectable_with_current_sources": True, "confidence": 0.9}
GOOD_RULE = r"""title: Windows Credential Manager Listed With Vaultcmd
description: Detects vaultcmd.exe listing saved Windows Credential Manager entries.
references:
  - https://attack.mitre.org/techniques/T1555/004/
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\vaultcmd.exe'
    CommandLine|contains: '/listcreds'
  condition: selection
falsepositives:
  - Administrators reviewing stored credentials
level: medium
"""
EVENT = json.dumps({"Image": "C:\\Windows\\System32\\VaultCmd.exe",
                    "CommandLine": "vaultcmd.exe /listcreds:\"Windows Credentials\" /all",
                    "User": "EXAMPLE\\example-user", "Computer": "host1.example.com"})


def answer(rule=GOOD_RULE, events=(EVENT,), **kw):
    return {"rule_yaml": rule, "tp_events": list(events), "rationale": "Lists vault credentials.",
            "false_positives": "Admins.", **kw}


def resp(ans=None, stop="end_turn", model="claude-sonnet-5-5", out=500):
    text = json.dumps(ans if ans is not None else answer())
    return {"model": model, "stop_reason": stop, "content": [{"type": "text", "text": text}],
            "usage": {"input_tokens": 3000, "output_tokens": out}}


class Stub:
    def __init__(self, *responses, tokens=3000):
        self.responses, self.tokens, self.requests = list(responses), tokens, []

    def count_tokens(self, request):
        return self.tokens

    def create(self, request):
        self.requests.append(request)
        return self.responses.pop(0)


def git(root, *args):
    import os
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True,
                   env={**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
                        "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com"})


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    for d in ("rules", "tests/cases", "tests/benign", "fixtures", "pipelines", "agent"):
        shutil.copytree(REPO / d, root / d, ignore=shutil.ignore_patterns("traces"))
    for f in (".gitignore", "uv.lock"):
        shutil.copy(REPO / f, root / f)
    git(root, "init", "-q", "-b", "main")
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "base")
    (root / ".cache").mkdir()
    shutil.copytree(REPO / ".cache/attack", root / ".cache/attack")
    traces = root / "agent/traces"
    traces.mkdir(parents=True)
    (traces / f"{RUN}.jsonl").write_text(json.dumps({"run_id": RUN, "step": "extract", "cost_usd": 0.05}) + "\n")
    return root


def run_one(repo, *responses, budget=1.0, max_iterations=5):
    ws = Workspace.create(repo, RUN)
    stub = Stub(*responses)
    plan = {"planned": [TARGET], "skipped": []}
    results, trace, spent = au.run({"behaviors": [BEHAVIOR]}, plan, ws, stub, repo, ACTIVE, RUN,
                                   budget=budget, max_iterations=max_iterations)
    return ws, stub, results[0], trace, spent


# --- planning (AC-1 to AC-3) -----------------------------------------------------------

TACTICS = {"T1555.004": ["credential-access"], "T1003.001": ["credential-access"],
           "T1078": ["initial-access", "persistence"]}


def b(i, attack, src="windows/process_creation", det=True, conf=0.5):
    return {"summary": f"b{i}", "attack": attack, "evidence_quote": "x" * 20, "log_sources": [src],
            "detectable_with_current_sources": det, "confidence": conf}


def test_plan_skip_reasons_and_ranking():
    ext = {"behaviors": [
        b(0, ["T1003.001"]),                                   # already tested
        b(1, ["T1555.004"], conf=0.4),                         # planned, lower confidence
        b(2, ["T1555.004"], conf=0.9),                         # planned first
        b(3, ["T1555.004"], src="linux/process_creation", det=False),  # not detectable
        b(4, ["T1078"]),                                       # no rules directory for its tactics
        b(5, ["T1555.004"], src="windows/file_event", conf=0.8),
        b(6, ["T1555.004"], src="windows/image_load", conf=0.7),  # over the cap of 2
    ]}
    levels = {"T1003.001": (3, ["rule-a"])}
    supported = {"windows/process_creation", "windows/file_event", "windows/image_load"}
    p = pl.plan(ext, levels, TACTICS, supported, max_rules=2)
    assert [t["index"] for t in p["planned"]] == [2, 5]
    reasons = {s["index"]: s["reason"] for s in p["skipped"]}
    assert reasons == {0: "already_tested", 1: "duplicate", 3: "not_detectable", 4: "not_detectable", 6: "over_cap"}
    assert next(s for s in p["skipped"] if s["index"] == 0)["detail"] == "rule-a"
    assert p == pl.plan(ext, levels, TACTICS, supported, max_rules=2)  # deterministic
    assert p["planned"][0]["tactic_dir"] == "rules/windows/credential_access"


def test_nothing_planned_exits_1_without_model(repo, tmp_path):  # AC-3
    ext = tmp_path / "e.json"
    ext.write_text(json.dumps({"behaviors": [b(0, ["T1003.001"])]}))
    r = CliRunner().invoke(main, ["agent", "author", "--root", str(repo), "--extraction", str(ext),
                                  "--run-id", RUN, "--out", str(tmp_path / "a.json")])
    assert r.exit_code == 1, r.output
    doc = json.loads((tmp_path / "a.json").read_text())
    jsonschema.validate(doc, json.loads((REPO / "agent/schemas/authoring.schema.json").read_text()))
    assert doc["plan"]["skipped"][0]["reason"] == "already_tested" and doc["worktree"] is None


# --- loop (AC-4 to AC-6, AC-10, AC-13 to AC-15) ------------------------------------------

def test_first_try_pass_writes_allowlisted_files(repo):
    ws, stub, r, trace, spent = run_one(repo, resp())
    assert r.status == "passed" and r.iterations == 1, r.errors
    assert all(allowed(f) for f in r.files) and len(r.files) == 4
    rule = yaml.safe_load((ws.path / r.files[0]).read_text())
    assert rule["status"] == "experimental" and rule["author"] == "detection-forge"
    assert rule["tags"] == ["attack.credential-access", "attack.t1555.004"]
    side = yaml.safe_load((ws.path / "fixtures/synthetic/agent/t1555_004_1.provenance.yml").read_text())
    assert side["source"] == "synthetic" and side["origin"] == "agent"
    case = yaml.safe_load((ws.path / "tests/cases/agent_t1555_004_1.yml").read_text())
    benign = sorted(p.name for p in (repo / "tests/benign").glob("*.jsonl"))
    assert sorted(Path(c["fixture"]).name for c in case["cases"] if c["type"] == "true_negative") == benign
    req = stub.requests[0]
    assert req["max_tokens"] == 16000 and req["output_config"]["effort"] == "high"
    assert req["fallbacks"] == "default" and "tools" not in req
    assert "tests/benign" not in req["messages"][0]["content"]
    assert [t["step"] for t in trace] == ["plan", "author", "author-result"] and spent == pytest.approx(0.05 + 0.011)


def test_fail_then_fix_and_feedback_has_no_fixture_content(repo):
    noisy = GOOD_RULE.replace("    CommandLine|contains: '/listcreds'\n", "").replace(
        "Image|endswith: '\\vaultcmd.exe'", "Image|endswith: '.exe'")
    ws, stub, r, trace, _ = run_one(repo, resp(answer(rule=noisy)), resp())
    assert r.status == "passed" and r.iterations == 2
    fb = stub.requests[1]["messages"][-1]["content"]
    assert "expected at most 0 hit(s)" in fb and "tests/benign/" in fb
    benign_text = "".join(p.read_text() for p in (repo / "tests/benign").glob("*.jsonl"))
    for line in benign_text.splitlines()[:50]:
        ev = json.loads(line)
        assert str(ev.get("CommandLine", "zz-none")) not in fb  # case, file and counts only (AC-6)
    assert stub.requests[1]["messages"][1]["role"] == "assistant"


def test_stops_after_max_iterations(repo):
    bad = answer(rule=GOOD_RULE.replace("condition: selection", "condition: selection and not selection"))
    ws, stub, r, *_ = run_one(repo, *[resp(bad)] * 5)
    assert r.status == "failed" and r.iterations == 5 and "uses `not`" in r.errors[0]
    assert not list((ws.path / "rules").rglob("agent_*"))


def test_budget_stop_between_iterations(repo):
    bad = answer(rule=GOOD_RULE.replace("CommandLine|contains: '/listcreds'", "CommandLine|contains: '/nomatch'"))
    # worst case per call: sonnet 0.166 plus the priciest fallback candidate (opus 4.8) 0.415 = 0.581.
    # 0.585 left covers the first call (cost 0.011) but not a second.
    ws, stub, r, *_ = run_one(repo, resp(bad), resp(), budget=0.05 + 0.585)
    assert r.status == "budget" and r.iterations == 1 and len(stub.requests) == 1


def test_refusal(repo):
    ws, stub, r, trace, _ = run_one(repo, {**resp(), "stop_reason": "refusal", "stop_details": {"category": "cyber"}})
    assert r.status == "refused" and "cyber" in r.errors[0] and trace[-1]["errors"]


def test_max_tokens_counts_as_failed_iteration(repo):
    ws, stub, r, *_ = run_one(repo, resp(stop="max_tokens"), resp())
    assert r.status == "passed" and r.iterations == 2
    assert "max_tokens" in stub.requests[1]["messages"][-1]["content"]


def test_missing_extraction_trace_is_config_error(repo):
    (repo / f"agent/traces/{RUN}.jsonl").unlink()
    with pytest.raises(au.BudgetMissing):
        run_one(repo, resp())


# --- hostile answers (AC-7, AC-8, AC-12) ------------------------------------------------

@pytest.mark.parametrize("rule, why", [
    (GOOD_RULE.replace("condition: selection", "condition: selection and not filter_admin")
     + "", "uses `not`"),
    (GOOD_RULE.replace("condition: selection", "condition: selection and not selection_main"), "uses `not`"),
    (GOOD_RULE.replace("CommandLine|contains", "CommandLine|re"), "|re"),
    (GOOD_RULE.replace("category: process_creation", "category: file_event"), "logsource must be"),
    ("x" * 17000, "over 16384 bytes"),
], ids=["not-filter", "not-positive-name", "re", "logsource", "oversized"])
def test_rejected_answers(repo, rule, why):
    ws = Workspace.create(repo, RUN)
    cand = ws.candidate("T1555.004", TARGET["tactic_dir"])
    errors = ws.write(cand, answer(rule=rule), TARGET, ["T1555.004"])
    assert any(why in e for e in errors), errors
    assert cand.written == []


def test_oversized_event_rejected(repo):
    ws = Workspace.create(repo, RUN)
    cand = ws.candidate("T1555.004", TARGET["tactic_dir"])
    errors = ws.write(cand, answer(events=[json.dumps({"CommandLine": "a" * 9000})]), TARGET, ["T1555.004"])
    assert "over 8192 bytes" in errors[0]


def test_model_cannot_choose_status_id_or_path(repo):
    hostile = ("id: 00000000-0000-4000-8000-000000000000\nstatus: stable\nauthor: someone\n"
               "tags: [attack.t1003.001]\n" + GOOD_RULE.replace("title: Windows", "title: ../../.github/x Windows"))
    ws, stub, r, *_ = run_one(repo, resp(answer(rule=hostile, path="../../.github/workflows/x.yml")))
    assert r.status == "passed", r.errors
    rule = yaml.safe_load((ws.path / r.files[0]).read_text())
    assert rule["status"] == "experimental" and rule["author"] == "detection-forge"
    assert rule["id"] != "00000000-0000-4000-8000-000000000000"
    assert rule["tags"] == ["attack.credential-access", "attack.t1555.004"]
    assert not (ws.path / ".github/workflows/x.yml").exists() and all(allowed(f) for f in r.files)


def test_touching_an_existing_file_aborts(repo):
    ws = Workspace.create(repo, RUN)
    (ws.path / "pipelines/forge.yml").write_text("changed\n")
    with pytest.raises(WorkspaceAbort, match="existing file"):
        ws.check_add_only()
    with pytest.raises(WorkspaceAbort, match="allowlist"):
        ws._write(ws.candidate("T1555.004", TARGET["tactic_dir"]), ".github/x.yml", "x")


# --- coverage cap (AC-11, D-24) ----------------------------------------------------------

def test_agent_synthetic_only_rule_stays_tagged(repo):
    ws, stub, r, *_ = run_one(repo, resp())
    from forge.testing import load, run_cases, sqlite_queries

    cases_, _ = load(ws.path, None)
    rules = cov.load_rules(ws.path)
    from dataclasses import asdict
    results = [asdict(x) for x in run_cases(ws.path, sqlite_queries(ws.path), cases_)]
    techs = cov.compute(ws.path, rules, cases_, results)
    assert techs["T1555.004"].level == 1
    agent_rule = next(x for x in rules if x.file.endswith("agent_t1555_004_1.yml"))
    assert cov.agent_only(ws.path, agent_rule, cases_)

    # By origin even outside the agent directory, and by path even if the sidecar claims otherwise.
    assert cov.fixture_agent_written(ws.path, "fixtures/synthetic/agent/t1555_004_1.jsonl")
    side = ws.path / "fixtures/synthetic/agent/t1555_004_1.provenance.yml"
    side.write_text(side.read_text().replace("origin: agent", "origin: lab capture"))
    assert cov.fixture_agent_written(ws.path, "fixtures/synthetic/agent/t1555_004_1.jsonl")
    moved = ws.path / "fixtures/attack_data/moved.jsonl"
    moved.write_text("{}\n")
    moved.with_name("moved.provenance.yml").write_text("source: public-dataset\norigin: agent\n")
    assert cov.fixture_agent_written(ws.path, "fixtures/attack_data/moved.jsonl")
    assert not cov.fixture_agent_written(REPO, "fixtures/attack_data/t1003.002_art_reg_commands.jsonl")


def test_cli_end_to_end_with_stub(repo, tmp_path, monkeypatch):
    ext = tmp_path / "e.json"
    ext.write_text(json.dumps({"behaviors": [BEHAVIOR]}))
    import forge.agent.model as m
    monkeypatch.setattr(m, "AnthropicClient", lambda: Stub(resp()))
    r = CliRunner().invoke(main, ["agent", "author", "--root", str(repo), "--extraction", str(ext),
                                  "--run-id", RUN, "--out", str(tmp_path / "a.json")])
    assert r.exit_code == 0, r.output
    doc = json.loads((tmp_path / "a.json").read_text())
    jsonschema.validate(doc, json.loads((REPO / "agent/schemas/authoring.schema.json").read_text()))
    assert doc["results"][0]["status"] == "passed" and doc["branch"].startswith("agent/")
    lines = (repo / f"agent/traces/{RUN}.jsonl").read_text().splitlines()
    assert [json.loads(x)["step"] for x in lines] == ["extract", "plan", "author", "author-result"]
    r2 = CliRunner().invoke(main, ["agent", "author", "--root", str(repo), "--extraction", str(ext), "--record",
                                   "--run-id", RUN])
    assert r2.exit_code == 2 and "--record needs --cassettes" in r2.output


def test_billion_laughs_rejected(repo):
    bomb = "a: &a [x, x, x, x, x, x, x, x, x]\n" + "".join(
        f"{c}: &{c} [*{p}, *{p}, *{p}, *{p}, *{p}, *{p}, *{p}, *{p}, *{p}]\n" for p, c in zip("abcdefgh", "bcdefghi"))
    assert len(bomb) < 16384
    ws = Workspace.create(repo, RUN)
    cand = ws.candidate("T1555.004", TARGET["tactic_dir"])
    errors = ws.write(cand, answer(rule=bomb + GOOD_RULE), TARGET, ["T1555.004"])
    assert errors == ["rule_yaml may not use YAML anchors or aliases"] and cand.written == []


def test_trace_written_before_an_api_error(repo):
    from forge.agent.model import ModelError

    class Failing(Stub):
        def create(self, request):
            if self.requests:
                raise ModelError("down")
            return super().create(request)

    bad = answer(rule=GOOD_RULE.replace("CommandLine|contains: '/listcreds'", "CommandLine|contains: '/nomatch'"))
    emitted = []
    ws = Workspace.create(repo, RUN)
    with pytest.raises(ModelError):
        au.run({"behaviors": [BEHAVIOR]}, {"planned": [TARGET], "skipped": []}, ws, Failing(resp(bad), resp()),
               repo, ACTIVE, RUN, budget=1.0, emit=emitted.append)
    assert [r["step"] for r in emitted] == ["plan", "author", "author-result"]
    assert emitted[1]["cost_usd"] == pytest.approx(0.011)


def test_second_author_run_counts_earlier_spend(repo):
    traces = repo / f"agent/traces/{RUN}.jsonl"
    with traces.open("a") as f:
        f.write(json.dumps({"run_id": RUN, "step": "author", "cost_usd": 0.5}) + "\n")
    assert au.spent_on_extraction(repo, RUN) == pytest.approx(0.55)
    with traces.open("a") as f:
        f.write(json.dumps({"run_id": RUN, "step": "author", "cost_usd": None}) + "\n")
    with pytest.raises(au.BudgetMissing, match="unknown"):
        au.spent_on_extraction(repo, RUN)


def test_assistant_turn_replayed_as_returned(repo):
    bad = answer(rule=GOOD_RULE.replace("CommandLine|contains: '/listcreds'", "CommandLine|contains: '/nomatch'"))
    first = resp(bad)
    first["content"] = [{"type": "thinking", "thinking": "", "signature": "sig"}] + first["content"]
    _ws, stub, r, *_ = run_one(repo, first, resp())
    assert r.status == "passed" and stub.requests[1]["messages"][1]["content"] == first["content"]
