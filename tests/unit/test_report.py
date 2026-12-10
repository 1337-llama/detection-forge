import json

from forge.report import (MARKER, MAX_COMMENT_CHARS, escape, find_comment, load_artifact,
                          render, resolve_pr, summarize)

SHA = "a" * 40


def good_summary(**over):
    d = {"version": 1, "commit": SHA,
         "lint": {"ok": False, "error": None, "findings": [
             {"file": "rules/a.yml", "code": "DF011", "path": "author", "message": "author must be x"}]},
         "convert": {"ok": True, "error": None, "results": [
             {"rule_id": "r1", "file": "rules/a.yml", "target": "esql", "ok": True, "query_sha256": "b" * 64}]}}
    d.update(over)
    return d


def write(tmp_path, data):
    p = tmp_path / "summary.json"
    p.write_text(data if isinstance(data, str) else json.dumps(data))
    return p


def test_summarize_roundtrip_matches_schema(tmp_path):  # AC-2
    (tmp_path / "lint.json").write_text("[]")
    (tmp_path / "m.json").write_text(json.dumps([{"rule_id": "r", "file": "f", "target": "esql", "ok": True}]))
    s = summarize(SHA, tmp_path / "lint.json", tmp_path / "m.json")
    data, problem = load_artifact(write(tmp_path, s))
    assert problem is None and data["lint"]["ok"] and data["convert"]["ok"]


def test_summarize_missing_inputs_still_valid(tmp_path):  # AC-2 (even on failure)
    s = summarize(SHA, tmp_path / "nope.json", None)
    data, problem = load_artifact(write(tmp_path, s))
    assert problem is None and not data["lint"]["ok"] and not data["convert"]["ok"]


def test_render_has_marker_and_tables(tmp_path):  # AC-3
    body = render(*load_artifact(write(tmp_path, good_summary())))
    assert body.startswith(MARKER) and "DF011" in body and "1/1 conversions" in body


def test_oversize_invalid_and_schema_failures_render_unavailable(tmp_path):  # AC-5
    big = write(tmp_path, "x" * 1_000_001)
    assert load_artifact(big)[1] == "artifact too large"
    assert load_artifact(write(tmp_path, "{not json"))[1] == "artifact is not valid JSON"
    assert load_artifact(write(tmp_path, good_summary(version=2)))[1].startswith("artifact does not match")
    assert load_artifact(tmp_path / "absent.json")[1] == "artifact not found"
    assert "Results unavailable" in render(None, "artifact too large")


def test_escape_neutralizes_markdown_html_mentions():  # AC-6
    s = escape("<img src=x onerror=alert(1)> @maintainer [link](http://evil) | x\ny")
    assert "<" not in s and "@maintainer" not in s and "\\[" in s and "\\|" in s and "\n" not in s


def test_comment_length_capped(tmp_path):  # AC-6
    findings = [{"file": f"rules/{i}.yml", "code": "DF011", "path": "author", "message": "m" * 1900}
                for i in range(100)]
    body = render(*load_artifact(write(tmp_path, good_summary(lint={"ok": False, "error": None, "findings": findings}))))
    assert len(body) <= MAX_COMMENT_CHARS and "Truncated" in body


def event(sha=SHA, repo="fork-owner/detection-forge", branch="feature"):
    return {"workflow_run": {"head_sha": sha, "head_branch": branch, "pull_requests": [],
                             "head_repository": {"full_name": repo}}}


def pull(n, sha=SHA, repo="fork-owner/detection-forge", branch="feature", state="open"):
    return {"number": n, "state": state, "head": {"sha": sha, "ref": branch, "repo": {"full_name": repo}}}


def test_resolve_pr_for_fork_with_empty_pull_requests():  # AC-4
    assert resolve_pr(event(), [pull(7)], {"commit": SHA}) == 7


def test_resolve_pr_no_match_posts_nothing():  # AC-4
    assert resolve_pr(event(), [pull(7, sha="c" * 40)], None) is None
    assert resolve_pr(event(), [pull(7, repo="other/detection-forge")], None) is None
    assert resolve_pr(event(), [pull(7, state="closed")], None) is None
    assert resolve_pr(event(), [], None) is None


def test_resolve_pr_commit_mismatch_posts_nothing():  # AC-4a
    assert resolve_pr(event(), [pull(7)], {"commit": "d" * 40}) is None


def test_find_comment_requires_marker_and_bot():  # AC-4b
    comments = [
        {"id": 1, "user": {"login": "someone"}, "body": MARKER + " spoof"},
        {"id": 2, "user": {"login": "github-actions[bot]"}, "body": "other bot comment"},
        {"id": 3, "user": {"login": "github-actions[bot]"}, "body": MARKER + "\nreal"},
    ]
    assert find_comment(comments) == 3
    assert find_comment(comments[:2]) is None


def write_tests(tmp_path, results, errors=()):
    p = tmp_path / "tests.json"
    p.write_text(json.dumps({"results": results, "errors": list(errors)}))
    return p


def case(name, status="pass", known_fp=False, hits=0, message=""):
    return {"rule_id": "r1", "case": name, "kind": "true_negative", "status": status,
            "hits": hits, "known_fp": known_fp, "message": message}


def test_summary_tests_section_counts_failures_and_known_fps(tmp_path):  # spec 005 AC-7
    t = write_tests(tmp_path, [case("tp"), case("fp", known_fp=True, hits=2),
                              case("bad", status="fail", hits=0, message="expected >= 1 hits")])
    s = summarize(SHA, None, None, t)
    data, problem = load_artifact(write(tmp_path, s))
    assert problem is None
    tests = data["tests"]
    assert (tests["passed"], tests["total"], tests["known_fp"], tests["ok"]) == (2, 3, 1, False)
    assert [f["case"] for f in tests["failures"]] == ["fp", "bad"]
    body = render(data)
    assert "| Tests | ❌ fail | 2/3 cases, 1 known FP(s) |" in body
    assert "r1::fp | known FP | 2 |" in body and "r1::bad | fail | 0 |" in body


def test_summary_tests_missing_or_errors_not_ok(tmp_path):  # spec 005 AC-7
    assert not summarize(SHA, None, None, tmp_path / "absent.json")["tests"]["ok"]
    s = summarize(SHA, None, None, write_tests(tmp_path, [case("tp")], ["coverage gap: r2"]))
    assert not s["tests"]["ok"] and "coverage gap" in render(load_artifact(write(tmp_path, s))[0])


def test_render_without_tests_section_says_not_run(tmp_path):
    assert "| Tests | ➖ not run |" in render(*load_artifact(write(tmp_path, good_summary())))


def test_truncation_cuts_on_row_boundary(tmp_path):  # spec 005 AC-7
    findings = [{"file": f"rules/{i}.yml", "code": "DF011", "path": "author", "message": "m" * 1900}
                for i in range(100)]
    body = render(*load_artifact(write(tmp_path, good_summary(lint={"ok": False, "error": None, "findings": findings}))))
    rows = [ln for ln in body.splitlines() if ln.startswith("| rules/")]
    assert rows and all(ln.endswith("|") and len(ln) > 1900 for ln in rows)
    assert body.endswith("_Truncated: see the CI artifact for the full results._\n")
    assert len(body) <= MAX_COMMENT_CHARS


# --- spec 008 AC-8: coverage section and comment row ---

def _cov_dir(tmp_path, changes=None):
    d = tmp_path / "cov"
    d.mkdir()
    (d / "layer.json").write_text(json.dumps({"techniques": [
        {"techniqueID": "T1003", "showSubtechniques": True},
        {"techniqueID": "T1003.001", "score": 3}, {"techniqueID": "T1649", "score": 1}]}))
    if changes is not None:
        lost = sum(c["new"] == "none" for c in changes)
        (d / "diff.json").write_text(json.dumps({"base": "main", "gained": len(changes) - lost, "lost": lost,
                                                 "changes": changes}))
    return d


def test_summary_coverage_section_and_row(tmp_path):
    ch = [{"technique": "T1649", "name": "Steal or Forge <b>Certs</b>", "old": "validated", "new": "none"}]
    s = summarize(SHA, None, None, None, _cov_dir(tmp_path, ch))
    assert s["coverage"]["counts"] == {"tagged": 1, "tested": 0, "validated": 1}
    data, problem = load_artifact(write(tmp_path, s))
    assert problem is None
    body = render(data)
    assert "| Coverage | ✅ built | 1 validated, 0 tested, 1 tagged; 0 gained, 1 lost ⚠️ |" in body
    assert "### Coverage changes" in body and "<b>" not in body


def test_coverage_missing_dir_is_reported(tmp_path):
    s = summarize(SHA, None, None, None, tmp_path / "nope")
    assert not s["coverage"]["ok"] and "missing" in s["coverage"]["error"]
    assert load_artifact(write(tmp_path, s))[1] is None
    assert "Coverage error" in render(s)


def test_coverage_changes_capped_in_comment(tmp_path):
    ch = [{"technique": f"T{1000 + i}", "name": "n", "old": "none", "new": "tagged"} for i in range(30)]
    body = render(summarize(SHA, None, None, None, _cov_dir(tmp_path, ch)))
    assert body.count("| none | tagged |") == 20 and "10 more change(s)" in body


def test_coverage_bad_technique_id_fails_schema(tmp_path):
    s = summarize(SHA, None, None, None, _cov_dir(tmp_path, []))
    s["coverage"]["changes"] = [{"technique": "x; rm", "old": "none", "new": "tagged"}]
    assert load_artifact(write(tmp_path, s))[1] == "artifact does not match the summary schema"


# --- spec 009 AC-8: sabotage section and comment row ---

def test_sabotage_section_renders_flags_and_tp_cases(tmp_path):
    rep = {"base": "main", "flagged": True,
           "rules": [{"rule_id": "r1", "file": "rules/a.yml", "tp_cases": ["tp_one"],
                      "flags": [{"code": "SB002", "message": "filter <script> changed"}]}],
           "repo_flags": [{"code": "SB030", "message": "pipeline change", "paths": ["pipelines/forge.yml"]}]}
    (tmp_path / "s.json").write_text(json.dumps(rep))
    s = summarize(SHA, None, None, None, None, tmp_path / "s.json")
    data, problem = load_artifact(write(tmp_path, s))
    assert problem is None
    body = render(data)
    assert "| Sabotage check | ⚠️ flagged | 1 rule(s), 1 repository flag(s)" in body
    assert "tp\\_one" in body and "SB030" in body and "<script>" not in body


def test_sabotage_clean_and_missing(tmp_path):
    (tmp_path / "s.json").write_text(json.dumps({"base": "m", "flagged": False, "rules": [], "repo_flags": []}))
    assert "✅ clean" in render(summarize(SHA, None, None, None, None, tmp_path / "s.json"))
    s = summarize(SHA, None, None, None, None, tmp_path / "missing.json")
    assert s["sabotage"]["flagged"] and load_artifact(write(tmp_path, s))[1] is None
    assert "report unavailable" in render(s)
