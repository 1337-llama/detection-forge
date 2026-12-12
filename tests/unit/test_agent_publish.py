"""Spec 012: agent PR and issue creation, traces (no network: an in-memory fake GitHub)."""

import json
import os
from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner
from test_agent_author import (  # noqa: F401 (repo is a fixture)
    ACTIVE,
    BEHAVIOR,
    GOOD_RULE,
    RUN,
    TARGET,
    Stub,
    answer,
    git,
    repo,
    resp,
)

from forge.agent import author as au
from forge.agent import publish as pub
from forge.agent.app_token import PERMISSIONS as PERMS
from forge.agent.github import GitHubError, Refused, identity, token_kind
from forge.agent.workspace import Workspace
from forge.cli import main
from forge.lint import LintContext, collect_rule_files, run_lint

REPO = Path(__file__).resolve().parents[2]
NAME = "example/detection-forge"
TOKEN = "github_pat_EXAMPLEEXAMPLEEXAMPLE0000"
APP_TOKEN = "ghs_EXAMPLEEXAMPLEEXAMPLE0000"
EXTRACTION = {"report": {"title": "Example Corp report", "url": "https://example.com/report",
                         "retrieved_at": "2026-12-12T00:00:00Z", "sha256": "ab" * 32},
              "prompt_version": "extract_v1", "behaviors": [BEHAVIOR]}


class FakeGitHub:
    """Enough of the REST API for spec 012, with a request log."""

    def __init__(self, base_sha, login="claude", main_sha=None, tree_paths=(), repos=(NAME,)):
        self.log, self.login, self.repos = [], login, list(repos)
        self.main = main_sha or base_sha
        self.tree_paths, self.refs, self.labels, self.n = set(tree_paths), set(), set(), 0

    def request(self, method, path, body=None):
        self.log.append((method, path, body))
        p = path.split("?")[0].removeprefix(f"repos/{NAME}/")
        if (method, p) == ("GET", "contents/.github/forge-bots.txt"):
            import base64
            return {"content": base64.b64encode(b"claude  # bot\n").decode()}
        if (method, p) == ("GET", "user"):
            return {"login": self.login}
        if (method, p) == ("GET", "installation/repositories"):
            return {"total_count": len(self.repos), "repositories": [{"full_name": r} for r in self.repos]}
        if (method, p) == ("GET", "git/ref/heads/main"):
            return {"object": {"sha": self.main}}
        if method == "GET" and p.startswith("git/commits/"):
            return {"tree": {"sha": "t" + p[-6:]}}
        if method == "GET" and p.startswith("git/trees/"):
            return {"truncated": False, "tree": [{"path": x} for x in self.tree_paths]}
        if (method, p) == ("POST", "git/blobs"):
            self.n += 1
            return {"sha": f"blob{self.n}"}
        if (method, p) == ("POST", "git/trees"):
            return {"sha": "newtree"}
        if (method, p) == ("POST", "git/commits"):
            return {"sha": "newcommit"}
        if (method, p) == ("POST", "git/refs"):
            if body["ref"] in self.refs:
                raise GitHubError("exists", 422)
            self.refs.add(body["ref"])
            return {}
        if method == "GET" and p.startswith("labels/"):
            if p.split("/")[1] not in self.labels:
                raise GitHubError("missing", 404)
            return {}
        if (method, p) == ("POST", "labels"):
            self.labels.add(body["name"])
            return {}
        if (method, p) == ("POST", "pulls"):
            return {"number": 7, "html_url": "https://github.com/example/detection-forge/pull/7"}
        if (method, p) == ("POST", "issues"):
            return {"number": 8, "html_url": "https://github.com/example/detection-forge/issues/8"}
        if method == "POST" and p.startswith("issues/") and p.endswith("/labels"):
            return {}
        raise AssertionError(f"unexpected call {method} {path}")

    def calls(self, method=None):
        return [(m, p) for m, p, _ in self.log if method in (None, m)]


def with_bots(repo):
    bots = repo / ".github/forge-bots.txt"
    if not bots.exists():
        bots.parent.mkdir(exist_ok=True)
        bots.write_text("claude\n")
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "-m", "bots")


def authored(repo, *answers_, extraction=EXTRACTION, targets=(TARGET,)):
    """Run spec 011 with a stub model; return (workspace, authoring doc) as `forge agent author` writes it."""
    from forge.agent.extract import write_trace

    with_bots(repo)
    ws = Workspace.create(repo, RUN)

    plan = {"planned": list(targets), "skipped": [{"index": 1, "reason": "duplicate", "detail": "same as 0"}]}
    res, _, spent = au.run(extraction, plan, ws, Stub(*answers_), repo, ACTIVE, RUN, budget=1.0,
                           emit=lambda r: write_trace(repo, r))
    doc = {"run_id": RUN, "model": "claude-sonnet-5-5", "prompt_version": au.PROMPT_VERSION,
           "worktree": str(ws.path), "branch": ws.branch, "plan": plan, "results": [r.__dict__ for r in res],
           "cost_usd": spent, "budget_usd": 1.0}
    return ws, doc


def go(repo, doc, api, token=TOKEN, extraction=EXTRACTION, dry_run=False):
    from forge.agent.extract import write_trace

    return pub.publish(repo, doc, extraction, repo=NAME, api=api, token=token, dry_run=dry_run,
                       emit=lambda r: write_trace(repo, r))


# --- AC-1, AC-2: identity --------------------------------------------------------------

def test_token_kinds():
    assert token_kind(TOKEN) == "fine-grained" and token_kind(APP_TOKEN) == "app"
    for bad in ("ghp_EXAMPLE", "gho_EXAMPLE", "ghu_EXAMPLE", "EXAMPLE"):
        with pytest.raises(Refused):
            token_kind(bad)


def test_non_bot_login_refused_before_any_write(repo):
    ws, doc = authored(repo, resp())
    api = FakeGitHub(ws.base_sha, login="the-maintainer")
    with pytest.raises(Refused, match="not listed"):
        go(repo, doc, api)
    assert api.calls("POST") == []
    assert not (ws.path / pub.trace_rel(RUN)).exists()


def test_app_token_must_reach_only_this_repo():
    with pytest.raises(Refused):
        identity(FakeGitHub("x", repos=(NAME, "example/other")), NAME, APP_TOKEN, set())
    assert identity(FakeGitHub("x"), NAME, APP_TOKEN, set()) == "github-app-installation"


# --- AC-5 to AC-7, AC-9: the PR ---------------------------------------------------------

def test_pr_with_two_rules(repo):
    t2 = dict(TARGET, index=0)
    ws, doc = authored(repo, resp(), resp(), targets=(TARGET, t2))
    assert [r["status"] for r in doc["results"]] == ["passed", "passed"]
    api = FakeGitHub(ws.base_sha)
    out = go(repo, doc, api)
    assert out.kind == "pr" and out.number == 7
    tree = next(b for m, p, b in api.log if p.endswith("git/trees"))
    paths = [e["path"] for e in tree["tree"]]
    assert pub.trace_rel(RUN) in paths and len(paths) == 9  # 2 x (rule, case, fixture, sidecar) + trace
    assert {e["mode"] for e in tree["tree"]} == {"100644"} and tree["base_tree"].startswith("t")
    commit = next(b for m, p, b in api.log if p.endswith("git/commits") and m == "POST")
    assert commit["parents"] == [ws.base_sha] and commit["message"].startswith("agent: 2 rule(s) for T1555.004")
    ref = next(b for m, p, b in api.log if p.endswith("git/refs"))
    assert ref["ref"] == f"refs/heads/agent/{RUN[:12]}"
    pr = next(b for m, p, b in api.log if p.endswith("/pulls"))
    assert pr["base"] == "main" and pr["draft"] is False
    # AC-7: no reviews, approvals, merges or other labels
    assert not any(("review" in p or "merge" in p) for _, p in api.calls())
    label_calls = [b for m, p, b in api.log if p.endswith("/labels") and m == "POST" and "labels" in (b or {})]
    assert label_calls == [{"labels": ["agent"]}]
    # AC-9: committed trace holds the run's records and a pr record, never the token
    trace = (ws.path / pub.trace_rel(RUN)).read_text()
    steps = [json.loads(x)["step"] for x in trace.splitlines()]
    assert steps[0] == "extract" and steps[-1] == "pr" and "author-result" in steps
    assert TOKEN not in trace
    local = (repo / f"agent/traces/{RUN}.jsonl").read_text().splitlines()
    assert json.loads(local[-1])["outputs"]["number"] == 7


def test_rule_references_come_from_code(repo):
    ws, doc = authored(repo, resp(answer(rule=GOOD_RULE.replace(
        "https://attack.mitre.org/techniques/T1555/004/", "https://evil.example.com/x"))))
    rule = yaml.safe_load((ws.path / doc["results"][0]["files"][0]).read_text())
    assert rule["references"] == ["https://example.com/report", "https://attack.mitre.org/techniques/T1555/004/"]


def test_hostile_text_is_inert(repo):
    hostile = ("````\n# heading\n@the-maintainer ![x](https://example.com/t.png) [click](https://example.com) "
               "‮gnp.exe​ `x`")
    ws, doc = authored(repo, resp(answer(rationale=hostile, false_positives=hostile)))
    body = pub.render_pr(repo, doc, EXTRACTION, pub.trace_rel(RUN))
    assert "‮" not in body and "​" not in body
    # Every hostile fragment sits inside a fence longer than the longest backtick run in it.
    for chunk in body.split("`````text\n")[1:]:
        inner, _, _ = chunk.partition("\n`````")
        assert "````" in inner or "@the-maintainer" not in inner
    outside = body
    for chunk in body.split("`````text\n")[1:]:
        outside = outside.replace(chunk.partition("\n`````")[0], "")
    assert "@the-maintainer" not in outside and "](https://example.com" not in outside


def test_fence_cannot_be_closed():
    for text in ("```", "a ```` b", "`" * 12, "plain"):
        f = pub.fence(text)
        opener = f.split("text\n", 1)[0]
        assert f.endswith("\n" + opener) and opener * 1 not in f[len(opener) + 5:-len(opener)]


def test_main_moved_without_clash_rebuilds_on_new_tip(repo):
    ws, doc = authored(repo, resp())
    api = FakeGitHub(ws.base_sha, main_sha="f" * 64, tree_paths=["README.md"])
    go(repo, doc, api)
    commit = next(b for m, p, b in api.log if p.endswith("git/commits") and m == "POST")
    assert commit["parents"] == ["f" * 64]


def test_main_moved_with_clash_refused(repo):
    ws, doc = authored(repo, resp())
    clash = doc["results"][0]["files"][0]
    api = FakeGitHub(ws.base_sha, main_sha="f" * 64, tree_paths=[clash])
    with pytest.raises(pub.PublishAbort, match="main moved"):
        go(repo, doc, api)
    assert not any(p.endswith("git/blobs") for _, p in api.calls())


def test_existing_branch_is_never_updated(repo):
    ws, doc = authored(repo, resp())
    api = FakeGitHub(ws.base_sha)
    api.refs.add(f"refs/heads/agent/{RUN[:12]}")
    with pytest.raises(pub.PublishAbort, match="already exists"):
        go(repo, doc, api)
    assert not any(p.endswith("/pulls") for _, p in api.calls())


# --- AC-3, AC-3a: path guard ------------------------------------------------------------

def _tamper(ws, doc, how):
    rule = ws.path / doc["results"][0]["files"][0]
    if how == "modified":
        existing = sorted(p for p in (ws.path / "rules").rglob("*.yml") if not p.name.startswith("agent_"))[0]
        existing.write_text(existing.read_text() + "\n")
    elif how == "outside":
        (ws.path / "forge_extra.py").write_text("x = 1\n")
    elif how == "leftover":
        (ws.path / "tests/cases/agent_t1555_004_9.yml").write_text("rule: x\n")
    elif how == "orphan":
        (ws.path / "fixtures/synthetic/agent/t1555_004_9.jsonl").write_text("{}\n")
    elif how == "symlink":
        rule.unlink()
        rule.symlink_to("/etc/hostname")
    elif how == "exec":
        os.chmod(rule, 0o755)
    elif how == "runid":
        doc["run_id"] = "../../x"


@pytest.mark.parametrize("how", ["modified", "outside", "leftover", "orphan", "symlink", "exec", "runid"])
def test_path_guard_refuses(repo, how):
    ws, doc = authored(repo, resp())
    _tamper(ws, doc, how)
    api = FakeGitHub(ws.base_sha)
    with pytest.raises(pub.PublishAbort):
        go(repo, doc, api)
    assert api.calls("POST") == []


# --- AC-8: issue ------------------------------------------------------------------------

def test_issue_when_nothing_passed(repo):
    bad = answer(rule=GOOD_RULE.replace("CommandLine|contains: '/listcreds'", "CommandLine|contains: '/nomatch'"))
    ws, doc = authored(repo, *[resp(bad)] * 5)
    assert doc["results"][0]["status"] == "failed"
    api = FakeGitHub(ws.base_sha)
    out = go(repo, doc, api)
    assert out.kind == "issue" and out.number == 8
    assert not any("git/" in p for _, p in api.calls())
    issue = next(b for m, p, b in api.log if p.endswith("/issues") and m == "POST")
    assert issue["labels"] == ["agent"] and "expected at least 1" in issue["body"]
    assert "vaultcmd.exe /listcreds:" not in issue["body"]  # errors carry counts, never fixture content


def test_issue_when_nothing_planned(repo):
    doc = {"run_id": RUN, "model": "m", "prompt_version": "author_v1", "worktree": None, "branch": None,
           "plan": {"planned": [], "skipped": [{"index": 0, "reason": "already_tested", "detail": "T1555.004"}]},
           "results": [], "cost_usd": 0.0, "budget_usd": 1.0}
    with_bots(repo)
    out = go(repo, doc, FakeGitHub("x"))
    assert out.kind == "issue" and "already_tested" in out.body


# --- AC-10: DF060 -----------------------------------------------------------------------

def _lint(root, files):
    schema = json.loads((REPO / "forge/data/sigma-detection-rule-schema.json").read_text())
    ctx = LintContext(root=root, schema=schema, techniques=ACTIVE)
    return [f.code for f in run_lint(collect_rule_files([root / f for f in files], root), ctx)]


def test_df060_with_and_without_trace(repo):
    ws, doc = authored(repo, resp())
    rule = doc["results"][0]["files"][0]
    assert "DF060" in _lint(ws.path, [rule])
    go(repo, doc, FakeGitHub(ws.base_sha))
    assert "DF060" not in _lint(ws.path, [rule])


# --- AC-11, AC-12: CLI ------------------------------------------------------------------

def test_dry_run_makes_no_calls_and_never_needs_a_token(repo, tmp_path, monkeypatch):
    ws, doc = authored(repo, resp())
    (tmp_path / "a.json").write_text(json.dumps(doc))
    (tmp_path / "e.json").write_text(json.dumps(EXTRACTION))
    import forge.agent.github as gh

    monkeypatch.delenv("FORGE_BOT_TOKEN", raising=False)
    monkeypatch.setattr(gh.GitHub, "request", lambda *a, **k: (_ for _ in ()).throw(AssertionError("network")))
    r = CliRunner().invoke(main, ["agent", "pr", "--root", str(repo), "--authoring", str(tmp_path / "a.json"),
                                  "--extraction", str(tmp_path / "e.json"), "--dry-run"])
    assert r.exit_code == 0, r.output
    assert (repo / "build/agent_pr.md").read_text().startswith("## Agent proposal: 1 rule(s)")
    assert not (ws.path / pub.trace_rel(RUN)).exists()


def test_cli_token_never_printed(repo, tmp_path, monkeypatch):
    ws, doc = authored(repo, resp())
    (tmp_path / "a.json").write_text(json.dumps(doc))
    (tmp_path / "e.json").write_text(json.dumps(EXTRACTION))
    import forge.agent.github as gh

    def boom(self, method, path, body=None):
        raise GitHubError(gh.redact(f"{method} {path}: token {self._token} rejected", self._token), 401)

    monkeypatch.setenv("FORGE_BOT_TOKEN", TOKEN)
    monkeypatch.setattr(gh.GitHub, "request", boom)
    r = CliRunner().invoke(main, ["agent", "pr", "--root", str(repo), "--authoring", str(tmp_path / "a.json"),
                                  "--extraction", str(tmp_path / "e.json"), "--repo", NAME])
    assert r.exit_code == 3 and TOKEN not in r.output and "[redacted]" in r.output
    monkeypatch.setenv("FORGE_BOT_TOKEN", "ghp_EXAMPLECLASSIC")
    r = CliRunner().invoke(main, ["agent", "pr", "--root", str(repo), "--authoring", str(tmp_path / "a.json"),
                                  "--extraction", str(tmp_path / "e.json"), "--repo", NAME])
    assert r.exit_code == 2 and "ghp_EXAMPLECLASSIC" not in r.output


def test_trace_with_token_refused():
    with pytest.raises(pub.PublishAbort, match="token"):
        pub.trace_text([{"run_id": RUN, "note": TOKEN}], TOKEN)
    with pytest.raises(pub.PublishAbort, match="trace line over"):
        pub.trace_text([{"run_id": RUN, "x": "a" * 70000}], TOKEN)


def test_agent_run_chains_to_dry_run(repo, tmp_path, monkeypatch):
    report = tmp_path / "r.txt"
    report.write_text("Example Corp incident. " + BEHAVIOR["evidence_quote"] + ". End of report.\n")
    import forge.agent.model as m

    extraction_answer = {"behaviors": [{"summary": BEHAVIOR["summary"], "attack": ["T1555.004"],
                                        "evidence_quote": BEHAVIOR["evidence_quote"],
                                        "log_sources": ["windows/process_creation"], "confidence": 0.9}]}
    ext_resp = {"model": "claude-sonnet-5-5", "stop_reason": "end_turn",
                "content": [{"type": "text", "text": json.dumps(extraction_answer)}],
                "usage": {"input_tokens": 3000, "output_tokens": 500}}
    stub = Stub(ext_resp, resp())
    monkeypatch.setattr(m, "AnthropicClient", lambda: stub)
    r = CliRunner().invoke(main, ["agent", "run", "--root", str(repo), "--report", str(report), "--dry-run"])
    assert r.exit_code == 0, r.output
    assert (repo / "build/agent_pr.md").exists()
    run_id = r.output.split("run id ")[1].split()[0]
    steps = [json.loads(x)["step"] for x in (repo / f"agent/traces/{run_id}.jsonl").read_text().splitlines()]
    assert steps == ["extract", "plan", "author", "author-result"]


def test_bot_list_comes_from_remote_main(repo):
    ws, doc = authored(repo, resp())
    (repo / ".github/forge-bots.txt").write_text("the-maintainer\n")  # local edits don't count
    api = FakeGitHub(ws.base_sha, login="the-maintainer")
    with pytest.raises(Refused):
        go(repo, doc, api)


def test_pr_number_recorded_even_if_labeling_fails(repo):
    ws, doc = authored(repo, resp())

    class NoLabels(FakeGitHub):
        def request(self, method, path, body=None):
            if path.endswith("/7/labels"):
                raise GitHubError("down", 502)
            return super().request(method, path, body)

    with pytest.raises(GitHubError):
        go(repo, doc, NoLabels(ws.base_sha))
    last = json.loads((repo / f"agent/traces/{RUN}.jsonl").read_text().splitlines()[-1])
    assert last["step"] == "pr" and last["outputs"]["number"] == 7


# --- AC-13: App token minting -----------------------------------------------------------

def _rsa_pem():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    return key, pem


def _key_file(tmp_path, pem, mode=0o600):
    d = tmp_path / "keys"
    d.mkdir(mode=0o700, exist_ok=True)
    os.chmod(d, 0o700)
    f = d / "app.pem"
    f.write_bytes(pem)
    os.chmod(f, mode)
    return f


def test_jwt_verifies_with_public_half():
    import base64 as b64

    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    from forge.agent.app_token import make_jwt

    key, pem = _rsa_pem()
    jwt = make_jwt("Iv1.example", pem, now=1_000_000)
    h, c, s = jwt.split(".")
    key.public_key().verify(b64.urlsafe_b64decode(s + "=="), f"{h}.{c}".encode(), padding.PKCS1v15(), hashes.SHA256())
    claims = json.loads(b64.urlsafe_b64decode(c + "=="))
    assert claims == {"iat": 999_940, "exp": 1_000_540, "iss": "Iv1.example"}


class FakeApp:
    def __init__(self, repo, token, base, perms=None, repos=None):
        self.token, self.log = token, []
        self.perms = perms if perms is not None else dict(PERMS)
        self.repos = repos if repos is not None else [NAME]

    def request(self, method, path, body=None):
        self.log.append((method, path, body))
        # A JWT is accepted only on App endpoints (GitHub returns 401 elsewhere).
        if not (path.startswith("app/") or path.endswith("/installation")):
            raise GitHubError(f"{method} {path}: HTTP 401", 401)
        if path == f"repos/{NAME}/installation":
            return {"id": 42}
        if path == "app/installations/42/access_tokens":
            assert body == {"repositories": ["detection-forge"], "permissions": PERMS}
            return {"token": APP_TOKEN, "permissions": self.perms,
                    "repositories": [{"full_name": r} for r in self.repos]}
        raise AssertionError(path)



def _mint(monkeypatch, tmp_path, root, **fake):
    from forge.agent import app_token

    _, pem = _rsa_pem()
    f = _key_file(tmp_path, pem, fake.pop("mode", 0o600))
    monkeypatch.setenv("FORGE_APP_ID", "Iv1.example")
    monkeypatch.setenv("FORGE_APP_KEY_FILE", str(fake.pop("path", f)))
    made = []

    def factory(repo, token, base):
        made.append(FakeApp(repo, token, base, **fake))
        return made[-1]

    return app_token.mint(NAME, root, api_factory=factory), made


def test_mint_narrows_and_checks(monkeypatch, tmp_path):
    token, made = _mint(monkeypatch, tmp_path, tmp_path / "repo-elsewhere")
    assert token == APP_TOKEN and made[0].token.count(".") == 2  # authenticated with the JWT


@pytest.mark.parametrize("fake", [{"perms": dict(PERMS, workflows="write")}, {"repos": [NAME, "example/other"]}])
def test_mint_refuses_wider_token(monkeypatch, tmp_path, fake):
    with pytest.raises(Refused, match="differ"):
        _mint(monkeypatch, tmp_path, tmp_path / "repo-elsewhere", **fake)


def test_mint_refuses_bad_key_files(monkeypatch, tmp_path):
    with pytest.raises(Refused, match="group or others"):
        _mint(monkeypatch, tmp_path, tmp_path / "repo-elsewhere", mode=0o644)
    with pytest.raises(Refused, match="outside the repository"):
        _mint(monkeypatch, tmp_path, tmp_path)  # key under the repo root
    link = tmp_path / "link.pem"
    link.symlink_to(tmp_path / "keys/app.pem")
    with pytest.raises(Refused, match="symlink"):
        _mint(monkeypatch, tmp_path, tmp_path / "repo-elsewhere", path=link)
    os.chmod(tmp_path / "keys", 0o777)
    from forge.agent.app_token import check_key_file
    with pytest.raises(Refused, match="directory"):
        check_key_file(tmp_path / "keys/app.pem", tmp_path / "repo-elsewhere")
    os.chmod(tmp_path / "keys", 0o700)
