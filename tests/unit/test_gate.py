"""Spec 009 AC-7 to AC-9: the sabotage gate on recorded and hand-built API responses."""

import copy
import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from forge import gate
from forge.cli import main

FX = Path(__file__).resolve().parents[1] / "gate/fixtures"
REC = json.loads((FX / "recorded_commits.json").read_text())
GPG_SIG = (FX / "example_maintainer_gpg.asc").read_text()
GPG_FPR = "62FBCC01027743339C13362BE40147A9EEC02069"
SSH_FPR = gate.signing_key(REC["ssh_signed_commit"]["commit"]["verification"]["signature"])[1]
REPO, PR, HEAD, PARENT, TREE = "example/forge", 7, "h" * 40, "p" * 40, "t" * 40
MAINT = {"login": "example-maintainer", "type": "User"}

CODEOWNERS = """# Protected paths
/.github/  @example-maintainer
/rules/    @example-maintainer @example-reviewer
"""


def trust(signers=f"example-maintainer {GPG_FPR}\n", bots="forge-agent\n", codeowners=CODEOWNERS):
    return gate.Trust(gate.rules_owners(codeowners), gate.bots(bots), gate.signers(signers))


def ack(**kw):
    """A hand-built acknowledgement commit: empty, signed with the example maintainer key."""
    c = {"sha": HEAD, "parents": [{"sha": PARENT}], "author": dict(MAINT), "committer": dict(MAINT),
         "commit": {"message": "sabotage-check: acknowledged\n\nReviewed the narrowed rule.",
                    "tree": {"sha": TREE},
                    "verification": {"verified": True, "reason": "valid", "signature": GPG_SIG}}}
    for k, v in kw.items():
        c[k] = v
    return c


def keys(gpg=(), ssh=(), login="example-maintainer"):
    return {f"users/{login}/gpg_keys": list(gpg), f"users/{login}/ssh_signing_keys": list(ssh)}


LISTED_ONLY = keys(gpg=[{"key_id": GPG_FPR[-16:], "subkeys": []}])


class FakeApi:
    def __init__(self, head=None, reviews=(), parent_tree=TREE, extra=None, registered=LISTED_ONLY):
        self.pages = [list(reviews)[i:i + 100] for i in range(0, max(len(reviews), 1), 100)] or [[]]
        if len(reviews) and len(reviews) % 100 == 0:
            self.pages.append([])
        self.routes = {f"repos/{REPO}/commits/{HEAD}": head or ack(),
                       f"repos/{REPO}/commits/{PARENT}": {"sha": PARENT, "commit": {"tree": {"sha": parent_tree}}},
                       **(registered or {}), **(extra or {})}
        self.calls = []

    def get(self, path):
        self.calls.append(path)
        if "/reviews?" in path:
            page = int(path.rsplit("page=", 1)[1])
            return self.pages[page - 1] if page <= len(self.pages) else []
        if path not in self.routes:
            raise gate.GateError(f"404 {path}")
        return self.routes[path]


def review(rid, login, state="APPROVED", sha=HEAD, typ="User"):
    return {"id": rid, "user": {"login": login, "type": typ}, "state": state, "commit_id": sha, "body": ""}


def not_ack(message="Add rule"):
    """A normal head commit (no acknowledgement) so only the approval path can pass."""
    c = ack()
    c["commit"]["message"] = message
    return c


def run(api, t=None, flagged=True):
    return gate.evaluate(flagged, api, REPO, PR, HEAD, t or trust())


# --- passes ----------------------------------------------------------------------------

def test_no_flags_passes_without_api_calls():
    api = FakeApi()
    r = run(api, flagged=False)
    assert r.passed and r.path == "no-flags" and api.calls == []


def test_codeowner_approval_on_head():
    r = run(FakeApi(not_ack(), [review(1, "example-reviewer")]))
    assert r.passed and r.path == "approval" and r.detail == {"login": "example-reviewer", "review_id": 1}


def test_approval_only_on_second_page():
    noise = [review(i, f"user{i}", "COMMENTED") for i in range(1, 101)]
    api = FakeApi(not_ack(), noise + [review(500, "example-reviewer")])
    r = run(api)
    assert r.passed and r.detail["review_id"] == 500
    assert any("page=2" in c for c in api.calls)


def test_valid_signed_acknowledgement():
    r = run(FakeApi(ack()))
    assert r.passed and r.path == "acknowledgement"
    assert r.detail == {"login": "example-maintainer", "sha": HEAD, "fingerprint": GPG_FPR,
                        "mode": "gpg, every registered key listed"}
    assert GPG_FPR in r.message() and HEAD in r.message()


def test_signer_file_accepts_spaced_gpg_fingerprints():
    spaced = " ".join(GPG_FPR[i:i + 4] for i in range(0, 40, 4))
    assert run(FakeApi(ack()), trust(signers=f"example-maintainer {spaced}\n")).passed


# --- approval path failures --------------------------------------------------------------

@pytest.mark.parametrize("revs", [
    [],                                                                   # no review
    [review(1, "example-reviewer", sha="o" * 40)],                        # older SHA
    [review(1, "someone-else")],                                          # not a CODEOWNER
    [review(1, "example-reviewer", typ="Bot")],                           # bot by type
    [review(1, "example-reviewer"), review(2, "example-reviewer", "CHANGES_REQUESTED")],  # superseded
    [review(1, "example-reviewer", "DISMISSED")],                         # dismissed
    [{**review(1, "example-maintainer", "COMMENTED"), "body": "sabotage-check: acknowledged"}],  # old path (b)
], ids=["none", "older-sha", "non-codeowner", "bot", "superseded", "dismissed", "comment-ack"])
def test_approval_failures(revs):
    r = run(FakeApi(not_ack(), revs))
    assert not r.passed and r.path == "none" and len(r.reasons) == 2


def test_bot_listed_in_forge_bots_cannot_approve():
    co = CODEOWNERS + "/rules/ @example-maintainer @forge-agent\n"
    r = run(FakeApi(not_ack(), [review(1, "forge-agent")]), trust(codeowners=co))
    assert not r.passed


# --- acknowledgement path failures -------------------------------------------------------

def unsigned():
    c = ack()
    c["commit"]["verification"] = {"verified": False, "reason": "unsigned", "signature": None}
    return c


def web_flow():
    c = copy.deepcopy(REC["web_flow_commit"])
    c.update(sha=HEAD, parents=[{"sha": PARENT}])
    c["commit"]["message"] = "sabotage-check: acknowledged"
    c["commit"]["tree"]["sha"] = TREE
    c["author"] = dict(MAINT)
    return c


def other_users_key():
    c = copy.deepcopy(REC["ssh_signed_commit"])
    c.update(sha=HEAD, parents=[{"sha": PARENT}], author=dict(MAINT), committer=dict(MAINT))
    c["commit"]["message"] = "sabotage-check: acknowledged"
    c["commit"]["tree"]["sha"] = TREE
    return c


def not_head():
    c = ack()
    c["commit"]["message"] = "Fix typo after the acknowledgement"  # a later push moved the head
    return c


CASES = {
    "unsigned": (unsigned, {}, "not verified"),
    "web-flow": (web_flow, {}, "web-flow"),
    "other-user-key": (other_users_key, {}, "not listed"),
    "wrong-message": (lambda: ack(commit={**ack()["commit"], "message": "acknowledged sabotage"}), {}, "does not start"),
    "not-empty": (ack, {"parent_tree": "x" * 40}, "must be empty"),
    "not-head": (not_head, {}, "does not start"),
    "merge-commit": (lambda: ack(parents=[{"sha": PARENT}, {"sha": "q" * 40}]), {}, "exactly one parent"),
    "email-not-linked": (lambda: ack(author=None, committer=None), {}, "commit email not linked"),
    "author-differs": (lambda: ack(committer={"login": "example-reviewer", "type": "User"}), {}, "differ"),
}


@pytest.mark.parametrize("name", CASES)
def test_acknowledgement_failures(name):
    build, kw, why = CASES[name]
    r = run(FakeApi(build(), **kw))
    assert not r.passed
    assert why in r.reasons[1], r.reasons


def test_listed_key_but_not_codeowner():
    t = trust(signers=f"example-outsider {GPG_FPR}\n")
    outsider = {"login": "example-outsider", "type": "User"}
    r = run(FakeApi(ack(author=outsider, committer=outsider)), t)
    assert not r.passed and "not a CODEOWNER" in r.reasons[1]


def test_listed_key_but_bot():
    co = "/rules/ @example-maintainer @forge-agent\n"
    agent = {"login": "forge-agent", "type": "User"}
    t = trust(signers=f"forge-agent {GPG_FPR}\n", codeowners=co)
    r = run(FakeApi(ack(author=agent, committer=agent)), t)
    assert not r.passed and "bot" in r.reasons[1]


def test_key_added_by_the_pr_itself_does_not_count(tmp_path):
    """The head copy of forge-signers.txt lists the key; the base copy (what the gate reads) doesn't."""
    base = tmp_path / "base"
    (base / ".github").mkdir(parents=True)
    (base / ".github/CODEOWNERS").write_text(CODEOWNERS)
    (base / ".github/forge-signers.txt").write_text("# no keys yet\n")
    head = tmp_path / "head/.github"
    head.mkdir(parents=True)
    (head / "forge-signers.txt").write_text(f"example-maintainer {GPG_FPR}\n")
    r = run(FakeApi(ack()), gate.Trust.from_base(base))
    assert not r.passed and "not listed" in r.reasons[1]


# --- fallback (signing key unreadable) ---------------------------------------------------

def unreadable():
    c = ack()
    c["commit"]["verification"]["signature"] = "-----BEGIN SIGNED MESSAGE-----\nopaque\n-----END SIGNED MESSAGE-----"
    return c


def test_fallback_passes_when_every_registered_key_is_listed():
    r = run(FakeApi(unreadable(), extra=keys(gpg=[{"key_id": GPG_FPR[-16:], "subkeys": []}])))
    assert r.passed and r.detail["mode"] == "fallback"


def test_fallback_fails_when_any_registered_key_is_unlisted():
    extra = keys(gpg=[{"key_id": GPG_FPR[-16:], "subkeys": []}, {"key_id": "0123456789ABCDEF", "subkeys": []}])
    r = run(FakeApi(unreadable(), extra=extra))
    assert not r.passed and "0123456789ABCDEF" in r.reasons[1]


def test_fallback_fails_when_an_ssh_key_is_unlisted():
    import base64
    blob = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + bytes(range(32))  # a well-formed unlisted key
    pub = "ssh-ed25519 " + base64.b64encode(blob).decode()
    extra = keys(gpg=[{"key_id": GPG_FPR[-16:], "subkeys": []}], ssh=[{"id": 1, "key": pub}])
    r = run(FakeApi(unreadable(), extra=extra))
    assert not r.passed and "registered SSH signing key SHA256:" in r.reasons[1]


def test_fallback_fails_closed_when_keys_cannot_be_listed():
    r = run(FakeApi(unreadable(), registered=None))
    assert not r.passed and "unavailable" in r.reasons[1]


# --- parsing --------------------------------------------------------------------------------

def test_signature_parsing_on_recorded_responses():  # T1 VERIFY evidence
    wf = REC["web_flow_commit"]
    assert wf["committer"]["login"] == "web-flow"
    kind, fpr = gate.signing_key(wf["commit"]["verification"]["signature"])
    assert kind == "gpg" and fpr is None  # GitHub's signature carries only an issuer key ID
    assert gate.pgp_issuer(wf["commit"]["verification"]["signature"])[1] == "B5690EEEBB952194"
    assert gate.signing_key(REC["ssh_signed_commit"]["commit"]["verification"]["signature"])[0] == "ssh"
    assert SSH_FPR.startswith("SHA256:") and "=" not in SSH_FPR
    assert gate.signing_key(GPG_SIG) == ("gpg", GPG_FPR)


def test_codeowners_last_match_wins_and_teams_ignored():
    co = "*  @everyone\n/rules/ @example-maintainer @example-org/detection\n"
    assert gate.rules_owners(co) == {"example-maintainer"}
    assert gate.rules_owners("/forge/ @x\n") == set()


def test_signers_file_rejects_malformed_lines():
    with pytest.raises(gate.GateError):
        gate.signers("example-maintainer\n")


# --- CLI ---------------------------------------------------------------------------------

def test_cli_exit_codes(tmp_path, monkeypatch):
    base = tmp_path / "base"
    (base / ".github").mkdir(parents=True)
    (base / ".github/CODEOWNERS").write_text(CODEOWNERS)
    rep = tmp_path / "sabotage.json"
    args = ["sabotage-gate", "--report", str(rep), "--base-dir", str(base), "--repo", REPO, "--pr", str(PR),
            "--head-sha", HEAD, "--out", str(tmp_path / "gate.json")]
    rep.write_text(json.dumps({"flagged": False}))
    r = CliRunner().invoke(main, args)
    assert r.exit_code == 0 and "nothing flagged" in r.output
    rep.write_text(json.dumps({"flagged": True}))
    monkeypatch.setattr(gate, "GitHubApi", lambda: FakeApi(not_ack()))
    r = CliRunner().invoke(main, args)
    assert r.exit_code == 1 and "FAIL" in r.output
    assert json.loads((tmp_path / "gate.json").read_text())["path"] == "none"
    rep.write_text("not json")
    assert CliRunner().invoke(main, args).exit_code == 2
    (base / ".github/CODEOWNERS").unlink()
    rep.write_text(json.dumps({"flagged": True}))
    assert CliRunner().invoke(main, args).exit_code == 2


def test_gpg_claimed_fingerprint_needs_every_registered_key_listed():
    """The issuer fingerprint is signer-chosen: an unlisted registered key could claim a listed one."""
    extra = keys(gpg=[{"key_id": GPG_FPR[-16:], "subkeys": []}, {"key_id": "FEDCBA9876543210", "subkeys": []}])
    r = run(FakeApi(ack(), extra=extra))
    assert not r.passed and "FEDCBA9876543210" in r.reasons[1]


def test_gpg_fails_closed_when_registered_keys_unavailable():
    r = run(FakeApi(ack(), registered=None))
    assert not r.passed and "unavailable" in r.reasons[1]


def test_ssh_signed_acknowledgement_with_listed_key():
    c = other_users_key()
    r = run(FakeApi(c, registered=None), trust(signers=f"example-maintainer {SSH_FPR}\n"))
    assert r.passed and r.detail["mode"] == "signature" and r.detail["fingerprint"] == SSH_FPR


def test_parent_not_an_object_is_gate_error():
    api = FakeApi(ack())
    api.routes[f"repos/{REPO}/commits/{PARENT}"] = ["not", "an", "object"]
    with pytest.raises(gate.GateError):
        run(api)
