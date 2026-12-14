"""Spec 013: benchmark set, held-out fixtures, isolation, scoring and report (no network, no API)."""

import hashlib
import json
from pathlib import Path

import jsonschema
import pytest
import yaml
from click.testing import CliRunner
from test_agent_author import BEHAVIOR, Stub, repo, resp  # noqa: F401 (repo is a fixture)

from forge.agent import evalset, heldout
from forge.agent import evaluate as ev
from forge.agent.report import Report
from forge.cli import main

REPO = Path(__file__).resolve().parents[2]
CANARY = "CANARY-7f3a9e-heldout"


# --- AC-1: build-set -----------------------------------------------------------------

def _tech(i, tid):
    return {"type": "attack-pattern", "id": f"attack-pattern--{i}",
            "external_references": [{"source_name": "mitre-attack", "external_id": tid}]}


def _rel(i, src, tgt, url):
    return {"type": "relationship", "id": f"relationship--{i}", "relationship_type": "uses", "source_ref": src,
            "target_ref": tgt, "external_references": [{"source_name": "x", "url": url}]}


def test_build_set_selection_is_deterministic():
    objs = [_tech(1, "T1003.001"), _tech(2, "T1555.004"), _tech(3, "T1059"), _tech(4, "T1558.003"),
            {"type": "intrusion-set", "id": "intrusion-set--g"}, {"type": "tool", "id": "tool--t"},
            {"type": "campaign", "id": "campaign--c"},
            {"type": "intrusion-set", "id": "intrusion-set--old", "revoked": True}]
    rels = [
        ("intrusion-set--g", "attack-pattern--1", "https://Example.com/a/"),   # normalizes with the next
        ("intrusion-set--g", "attack-pattern--2", "https://example.com/a#frag"),
        ("campaign--c", "attack-pattern--1", "https://example.com/b"),
        ("campaign--c", "attack-pattern--2", "https://example.com/b"),
        ("campaign--c", "attack-pattern--3", "https://example.com/b"),          # out of scope label
        ("intrusion-set--g", "attack-pattern--1", "https://example.com/c"),     # only 1 in scope
        ("tool--t", "attack-pattern--1", "https://example.com/tool"),           # tool page: excluded
        ("tool--t", "attack-pattern--2", "https://example.com/tool"),
        ("intrusion-set--g", "attack-pattern--1", "https://example.com/r.pdf"),  # pdf
        ("intrusion-set--g", "attack-pattern--2", "https://example.com/r.pdf"),
        ("intrusion-set--g", "attack-pattern--1", "https://github.com/x/y"),
        ("intrusion-set--g", "attack-pattern--2", "https://github.com/x/y"),
        ("intrusion-set--old", "attack-pattern--1", "https://example.com/old"),
        ("intrusion-set--old", "attack-pattern--4", "https://example.com/old"),
        ("intrusion-set--g", "attack-pattern--4", "http://example.com/a"),      # http
    ]
    bundle = {"objects": objs + [_rel(i, *r) for i, r in enumerate(rels)]}
    data = evalset.build(bundle, "20.1", size=1)
    urls = [e["url"] for e in data["entries"]]
    # grouped by normalized URL, but the URL kept for fetching is one ATT&CK cites
    assert urls == ["https://Example.com/a/", "https://example.com/b"]  # same in-scope count; fewer labels first
    assert data["entries"][1]["labels"] == ["T1003.001", "T1059", "T1555.004"]
    assert data["entries"][1]["scope_labels"] == ["T1003.001", "T1555.004"]
    assert [e["rank"] for e in data["entries"]] == [1, 2]
    assert evalset.build(bundle, "20.1", size=1) == data
    schema = json.loads((REPO / "agent/schemas/eval_set.schema.json").read_text())
    jsonschema.validate(yaml.safe_load(evalset.dump(data)), schema)


def test_committed_set_matches_generator():
    committed = yaml.safe_load((REPO / "agent/eval/benchmarks/v1/set.yml").read_text())
    jsonschema.validate(committed, json.loads((REPO / "agent/schemas/eval_set.schema.json").read_text()))
    assert len(committed["entries"]) >= 20 and committed["attack_version"] == "20.1"
    assert all(len(e["scope_labels"]) >= 2 for e in committed["entries"])


# --- AC-2: pin walk ------------------------------------------------------------------

def test_pin_walks_down_to_size():
    data = {"selection": {"size": 2}, "entries": [
        {"rank": i, "url": f"https://example.com/{i}", "status": "unpinned", "sha256": None, "pinned_at": None}
        for i in range(1, 6)]}
    texts = {"https://example.com/2": "short", "https://example.com/3": "x" * 3000, "https://example.com/4": "y" * 3000}

    def loader(url):
        if url.endswith("/1"):
            raise OSError("HTTP 404")
        return Report("t", url, "2026-12-13", texts[url])

    out = evalset.pin(data, loader)
    st = [(e["rank"], e["status"]) for e in out["entries"]]
    assert st == [(1, "unavailable"), (2, "unavailable"), (3, "pinned"), (4, "pinned"), (5, "reserve")]
    assert "404" in out["entries"][0]["reason"] and "characters" in out["entries"][1]["reason"]
    assert out["entries"][2]["sha256"] == hashlib.sha256(("x" * 3000).encode()).hexdigest()


# --- AC-4, AC-5: held-out pointers ---------------------------------------------------

def test_heldout_pointers_valid_and_disjoint_from_fixtures():
    ptrs = heldout.load_pointers(REPO)
    assert len(ptrs) >= 10
    used = {yaml.safe_load(p.read_text())["origin"] for p in (REPO / "fixtures").rglob("*.provenance.yml")}
    assert not ({p.origin for p in ptrs} & used)
    assert {p.technique for p in ptrs} <= set(evalset.SCOPE)


def test_cache_inside_repo_refused(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "repo" / ".cache"))
    with pytest.raises(heldout.HeldoutError, match="inside the repository"):
        heldout.cache_dir(tmp_path / "repo")


def _xml(eid, channel, **fields):
    data = "".join(f"<Data Name='{k}'>{v}</Data>" for k, v in fields.items())
    return (f"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>{eid}</EventID>"
            f"<Channel>{channel}</Channel></System><EventData>{data}</EventData></Event>\n")


def test_fetch_verifies_hash_and_imports(monkeypatch, tmp_path):
    root = tmp_path / "r"
    (root / "agent/eval/heldout").mkdir(parents=True)
    raw = _xml(1, "Microsoft-Windows-Sysmon/Operational", Image="C:\\x\\vaultcmd.exe").encode()
    good = {"technique": "T1555.004", "origin": "splunk/attack_data T1555.004/x/a.log",
            "url": "https://media.githubusercontent.com/media/splunk/attack_data/master/a.log",
            "sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw), "license": "Apache-2.0",
            "format": "attack-data-xml"}
    (root / "agent/eval/heldout/a.yml").write_text(yaml.safe_dump(good))
    (root / "agent/eval/heldout/b.yml").write_text(yaml.safe_dump(dict(good, sha256="0" * 64)))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    errors = heldout.fetch(root, download=lambda url: raw)
    assert errors == ["b: hash mismatch"]
    with pytest.raises(heldout.HeldoutError, match="not in the cache"):
        heldout.events_by_technique(root)
    with pytest.raises(heldout.HeldoutError, match="b is not in the cache"):
        heldout.check_ready(root)
    (root / "agent/eval/heldout/b.yml").unlink()
    assert heldout.check_ready(root) == 1
    ev_ = heldout.events_by_technique(root)
    assert ev_["T1555.004"][0][1][0]["Image"].endswith("vaultcmd.exe")


# --- AC-8, D-33: scoring --------------------------------------------------------------

def test_wilson():
    assert ev.wilson(0, 0) == {"k": 0, "n": 0, "p": None, "lo": None, "hi": None}
    w = ev.wilson(8, 10)
    assert w["p"] == 0.8 and w["lo"] == pytest.approx(0.4902, abs=1e-3) and w["hi"] == pytest.approx(0.9433, abs=1e-3)
    assert ev.wilson(0, 5)["lo"] == 0.0 and ev.wilson(5, 5)["hi"] == 1.0


def test_split_extracted_exact_and_parents():
    scope = {"T1003.001", "T1555.004"}
    assert ev.split_extracted({"T1003.001", "T1003", "T1059", "T1555"}, scope) == (
        ["T1003.001"], ["T1059"], ["T1003", "T1555"])


def test_aggregate_with_and_without_extra_labels():
    a = ev.EntryScore("r-1", "u", "scored", labels=["T1003.001", "T1555.004"], extra_labels=["T1649"],
                      extracted=["T1003.001", "T1649"], cost_usd=0.2, latency_s=60)
    b = ev.EntryScore("r-2", "u", "scored", labels=["T1003.002"], extracted=[], cost_usd=0.1, latency_s=30,
                      rules=[ev.RuleScore("f", "T1003.002", "s", 2, applicable=1, hit_applicable=True, any_fixtures=2,
                                          hit_any=True)])
    c = ev.EntryScore("r-3", "u", "changed")
    m = ev.aggregate([a, b, c], with_extra=False)
    assert m["scored"] == 2 and (m["precision"]["k"], m["precision"]["n"]) == (1, 2)
    assert (m["recall"]["k"], m["recall"]["n"]) == (1, 3)
    assert ev.aggregate([a, b, c], with_extra=True)["precision"]["k"] == 2
    assert m["pr_rate"]["k"] == 1 and m["heldout_hit_rate"]["p"] == 1.0 and m["cost_usd"]["max"] == 0.2
    assert ev.targets(m)["cost <= USD 1.00 per report (max)"] is True
    empty = ev.aggregate([], with_extra=False)
    assert empty["precision"]["p"] is None and ev.targets(empty)["precision >= 0.8"] is None


def test_applicable_by_logsource():
    sysmon1 = {"Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": 1}
    assert ev.applicable([sysmon1], {"product": "windows", "category": "process_creation"})
    assert not ev.applicable([{"Channel": "Security", "EventID": 4688}],
                             {"product": "windows", "category": "process_creation"})
    assert ev.applicable([{"Channel": "Security", "EventID": 4662}], {"product": "windows", "service": "security"})


# --- AC-6, AC-7, AC-9: end to end -----------------------------------------------------

REPORT_TEXT = ("Example Corp incident report. " + BEHAVIOR["evidence_quote"] + ". " + "Filler sentence. " * 50)


def _ext_resp():
    ans = {"behaviors": [{"summary": BEHAVIOR["summary"], "attack": ["T1555.004", "T1003"],
                          "evidence_quote": BEHAVIOR["evidence_quote"], "log_sources": ["windows/process_creation"],
                          "confidence": 0.9}]}
    return {"model": "claude-sonnet-5-5", "stop_reason": "end_turn",
            "content": [{"type": "text", "text": json.dumps(ans)}], "usage": {"input_tokens": 3000, "output_tokens": 500}}


def _heldout_events():
    canary = {"Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": 1, "Image": f"C:\\{CANARY}.exe",
              "CommandLine": CANARY}
    hit = {"Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": 1,
           "Image": "C:\\Windows\\System32\\VaultCmd.exe", "CommandLine": "vaultcmd.exe /listcreds:x"}
    return {"T1555.004": [("canary", [canary, hit])]}


def _ctx(repo, stub, order, forbidden=()):
    from forge.agent.extract import supported_log_sources
    from forge.attack import AttackLock, load_technique_tactics, load_techniques

    lock = AttackLock.load()
    active = load_techniques(lock, repo)

    def held():
        order.append("heldout")
        return _heldout_events()

    return ev.Context(root=repo, client=stub, active=active, scope=set(evalset.SCOPE),
                      plan_inputs=({}, load_technique_tactics(lock, repo), supported_log_sources()),
                      heldout=held, load_report=lambda url: Report("Example Corp", url, "2026-12-13", REPORT_TEXT),
                      model="claude-sonnet-5-5", effort="high", budget=1.0, max_rules=3, max_iterations=5,
                      forbidden=forbidden)


def test_run_entry_scores_and_isolates(repo):
    class Recording(Stub):
        def create(self, request):
            order.append("model")
            return super().create(request)

    order: list[str] = []
    stub = Recording(_ext_resp(), resp())
    entry = {"id": "r-0000000001", "url": "https://example.com/report", "scope_labels": ["T1555.004", "T1003.001"],
             "extra_labels": [], "sha256": hashlib.sha256(REPORT_TEXT.encode()).hexdigest()}
    es = ev.run_entry(entry, _ctx(repo, stub, order, forbidden=(repo / "agent/eval",)))
    assert es.status == "scored" and es.extracted == ["T1555.004"] and es.unscored_parents == ["T1003"]
    assert len(es.rules) == 1 and es.rules[0].hit_applicable and es.rules[0].applicable == 1
    assert es.rules[0].benign_hits == 0 and es.cost_usd and es.served == ["claude-sonnet-5-5"]
    # AC-6: held-out loaded only after every model call; no canary in any request; worktree removed
    assert order.index("heldout") > max(i for i, x in enumerate(order) if x == "model")
    assert CANARY not in json.dumps(stub.requests)
    assert not (repo / "build/agent-worktrees").exists() or not any((repo / "build/agent-worktrees").iterdir())
    steps = [json.loads(x)["step"] for x in next((repo / "agent/traces").glob("*.jsonl")).read_text().splitlines()
             if json.loads(x).get("run_id") != "0123456789abcdef0123456789abcdef"]
    assert "pr" not in steps


def test_changed_report_excluded(repo):
    entry = {"id": "r-0000000002", "url": "https://example.com/x", "scope_labels": [], "extra_labels": [],
             "sha256": "0" * 64}
    assert ev.run_entry(entry, _ctx(repo, Stub(), [])).status == "changed"


def test_worktree_is_sparse_without_eval(repo):
    from forge.agent.workspace import Workspace

    assert (repo / "agent/eval").is_dir()
    ws = Workspace.create(repo, "abcdef0123456789")
    assert not (ws.path / "agent/eval").exists() and (ws.path / "rules").is_dir()


def test_audit_hook_catches_a_forbidden_open(tmp_path):
    secret = tmp_path / "heldout" / "x.jsonl"
    secret.parent.mkdir()
    secret.write_text("{}\n")
    with pytest.raises(ev.IsolationError):
        with ev.guard(tmp_path / "heldout"):
            secret.read_text()
    with ev.guard(tmp_path / "heldout"):
        (tmp_path / "ok.txt").write_text("fine")


def test_audit_hook_hit_wins_over_an_exception_in_flight(tmp_path):
    secret = tmp_path / "heldout" / "x.jsonl"
    secret.parent.mkdir()
    secret.write_text("{}\n")
    with pytest.raises(ev.IsolationError) as ei:
        with ev.guard(tmp_path / "heldout"):
            secret.read_text()
            raise ValueError("step failed afterwards")
    assert isinstance(ei.value.__cause__, ValueError)


def test_unconvertible_rule_still_counts_in_denominators(tmp_path, monkeypatch):
    from types import SimpleNamespace

    (tmp_path / "rules").mkdir()
    (tmp_path / "rules/r.yml").write_text(yaml.safe_dump({"logsource": {"product": "windows", "category": "process_creation"}}))
    monkeypatch.setattr(ev, "_rule_query", lambda wt, rel: None)
    r = SimpleNamespace(files=["rules/r.yml"], technique="T1003.001", log_source="process_creation", iterations=1)
    events = [{"EventID": 1, "Channel": "Microsoft-Windows-Sysmon/Operational", "Image": "C:\\x.exe"}]
    rs = ev.score_rule(tmp_path, r, {"T1003.001": [("a", events), ("b", events)]})
    assert rs.any_fixtures == 2 and not rs.hit_any
    assert rs.applicable == 2 and not rs.hit_applicable


def test_candidates_keep_an_original_url():
    def rel(i, url):
        return {"type": "relationship", "id": f"relationship--{i}", "relationship_type": "uses",
                "source_ref": "intrusion-set--1", "target_ref": "attack-pattern--1",
                "external_references": [{"url": url}]}
    bundle = {"objects": [{"type": "intrusion-set", "id": "intrusion-set--1"},
                          {"type": "attack-pattern", "id": "attack-pattern--1",
                           "external_references": [{"source_name": "mitre-attack", "external_id": "T1003.001"}]},
                          rel(1, "https://Example.com/report/"), rel(2, "https://example.com/report#x")]}
    out = evalset.candidates(bundle)
    assert list(out) == ["https://Example.com/report/"] and out["https://Example.com/report/"] == {"T1003.001"}


def test_report_schema_and_markdown(repo, tmp_path):
    order: list[str] = []
    ctx = _ctx(repo, Stub(_ext_resp(), resp()), order)
    entry = {"id": "r-0000000003", "url": "https://example.com/r", "scope_labels": ["T1555.004"], "extra_labels": [],
             "sha256": None}
    scores = [ev.run_entry(entry, ctx)]
    set_dir = tmp_path / "set"
    set_dir.mkdir()
    (set_dir / "set.yml").write_text("x: 1\n")
    rep = ev.build_report(set_dir, {"attack_version": "20.1"}, scores, ctx, served={"claude-sonnet-5-5"},
                          prompt_versions={"extract": "extract_v1", "author": "author_v1"}, commit="a" * 64,
                          incomplete=False, cassettes=True)
    jsonschema.validate(json.loads(json.dumps(rep)),
                        json.loads((REPO / "agent/schemas/eval_report.schema.json").read_text()))
    md = ev.render_md(rep)
    assert "Wilson 95%" in md and "| Extraction precision | 1.00 [" in md and "Limitations" in md


def test_cli_run_end_to_end(repo, tmp_path, monkeypatch):
    import forge.agent.model as m
    import forge.agent.report as rp

    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    cache = heldout.cache_dir(repo)
    cache.mkdir(parents=True)
    for p in heldout.load_pointers(repo):
        (cache / f"{p.name}.jsonl").write_text(json.dumps(_heldout_events()["T1555.004"][0][1][1]) + "\n")
        (cache / f"{p.name}.sha256").write_text(p.sha256 + "\n")
    set_dir = tmp_path / "set"
    set_dir.mkdir()
    entry = {"id": "r-0000000004", "rank": 1, "url": "https://example.com/r", "labels": ["T1555.004"],
             "scope_labels": ["T1555.004"], "label_source": "attack-20.1 relationship references", "extra_labels": [],
             "sha256": hashlib.sha256(REPORT_TEXT.encode()).hexdigest(), "pinned_at": "2026-12-13T00:00:00Z",
             "status": "pinned"}
    (set_dir / "set.yml").write_text(yaml.safe_dump({"version": 1, "attack_version": "20.1",
                                                     "scope": list(evalset.SCOPE), "selection": {"size": 1},
                                                     "entries": [entry]}))
    monkeypatch.setattr(m, "AnthropicClient", lambda: Stub(_ext_resp(), resp()))
    monkeypatch.setattr(rp, "load", lambda url: Report("Example Corp", url, "2026-12-13", REPORT_TEXT))
    out = tmp_path / "reports"
    r = CliRunner().invoke(main, ["agent", "eval", "run", "--root", str(repo), "--set", str(set_dir),
                                  "--out-dir", str(out)])
    assert r.exit_code == 0, r.output
    rep = json.loads(next(out.glob("*.json")).read_text())
    assert rep["metrics"]["recall"]["p"] == 1.0 and rep["metrics"]["heldout_hit_rate"]["k"] == 1
    assert rep["incomplete"] is False and next(out.glob("*.md")).read_text().startswith("# Agent eval")
