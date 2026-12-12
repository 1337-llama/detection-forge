"""CI summary (`forge summarize`), PR comment rendering (`forge report`) and
helpers for the `workflow_run` comment job (spec 003).

The artifact read by `forge report` was written by PR code, which may come
from a fork, so it is untrusted: size-capped, schema-validated, and every
string is escaped before it reaches Markdown (DESIGN.md T-13).
"""

from __future__ import annotations

import html
import json
import re
from pathlib import Path

import jsonschema

SCHEMA_PATH = Path(__file__).parent / "schemas" / "summary.schema.json"
MARKER = "<!-- detection-forge-summary -->"
BOT_LOGIN = "github-actions[bot]"
MAX_ARTIFACT_BYTES = 1_000_000
MAX_COMMENT_CHARS = 60_000
MAX_COVERAGE_ROWS = 20
_MD_SPECIAL = re.compile(r"([\\`*_{}\[\]()#+\-.!|~>])")


# ---------- summarize (runs in the PR job) ----------

def _read_json(path: Path | None):
    if path is None or not path.is_file():
        return None, f"missing: {path}"
    try:
        return json.loads(path.read_text(encoding="utf-8")), None
    except ValueError as e:
        return None, f"invalid JSON in {path}: {e}"


def _tests_section(tests_json: Path | None) -> dict:
    data, err = _read_json(tests_json)
    if err is None and not (isinstance(data, dict) and isinstance(data.get("results"), list)):
        data, err = None, f"unexpected format in {tests_json}"
    results = data["results"] if data else []
    errors = [str(e)[:2000] for e in data.get("errors", [])][:5000] if data else []
    limits = {"rule_id": 64, "case": 200, "kind": 40, "message": 2000}
    keep = ("rule_id", "case", "kind", "status", "hits", "known_fp", "message")
    failures = [{k: (r[k][:limits[k]] if k in limits else r[k]) for k in keep if k in r}
                for r in results if r.get("status") != "pass" or r.get("known_fp")][:5000]
    passed = sum(r.get("status") == "pass" for r in results)
    return {"ok": err is None and not errors and passed == len(results), "error": err,
            "passed": passed, "total": len(results),
            "known_fp": sum(bool(r.get("known_fp")) for r in results),
            "errors": errors, "failures": failures}


def _coverage_section(cov_dir: Path) -> dict:
    """Counts per level from layer.json and changes from diff.json (spec 008 AC-8)."""
    empty = {"tagged": 0, "tested": 0, "validated": 0}
    layer, err = _read_json(cov_dir / "layer.json")
    techs = layer.get("techniques") if isinstance(layer, dict) else None
    if err is None and not isinstance(techs, list):
        err = f"unexpected format in {cov_dir / 'layer.json'}"
    if err is not None:
        return {"ok": False, "error": err[:2000], "counts": empty, "gained": 0, "lost": 0, "changes": []}
    names = {1: "tagged", 2: "tested", 3: "validated"}
    counts = dict(empty)
    for t in techs:
        if isinstance(t, dict) and t.get("score") in names:
            counts[names[t["score"]]] += 1
    diff, derr = _read_json(cov_dir / "diff.json")
    if derr is not None or not isinstance(diff, dict):
        diff = {}
    keep = ("technique", "name", "old", "new")
    changes = [{k: (str(c[k])[:200]) for k in keep if k in c} for c in diff.get("changes", [])
               if isinstance(c, dict)][:1000]
    agent, aerr = _read_json(cov_dir / "agent_only.json")
    agent_rules = agent.get("rules") if aerr is None and isinstance(agent, dict) else None
    return {"ok": True, "error": None, "counts": counts, "gained": int(diff.get("gained", 0)),
            "lost": int(diff.get("lost", 0)), "changes": changes,
            "agent_only": len(agent_rules) if isinstance(agent_rules, list) else 0}


def _sabotage_section(path: Path) -> dict:
    """Flags from forge sabotage-check (spec 009 AC-8), clipped to the schema limits."""
    data, err = _read_json(path)
    if err is None and not (isinstance(data, dict) and isinstance(data.get("rules"), list)
                            and isinstance(data.get("repo_flags"), list)):
        err = f"unexpected format in {path}"
    if err is not None:
        return {"ok": False, "error": err[:2000], "flagged": True, "rules": [], "repo_flags": []}
    rules = [{"rule_id": str(r.get("rule_id", ""))[:300], "file": str(r.get("file", ""))[:300],
              "flags": [{"code": str(f.get("code", "")), "message": str(f.get("message", ""))[:2000]}
                        for f in r.get("flags", []) if isinstance(f, dict)] or [{"code": "SB011", "message": "?"}],
              "tp_cases": [str(t)[:200] for t in r.get("tp_cases", [])][:200]}
             for r in data["rules"] if isinstance(r, dict)][:2000]
    repo = [{"code": str(f.get("code", "")), "message": str(f.get("message", ""))[:2000],
             "paths": [str(p)[:300] for p in f.get("paths", [])][:500]}
            for f in data["repo_flags"] if isinstance(f, dict)][:50]
    flagged = bool(rules or repo)
    return {"ok": not flagged, "error": None, "flagged": flagged, "rules": rules, "repo_flags": repo}


def summarize(commit: str, lint_json: Path | None, manifest: Path | None,
              tests_json: Path | None = None, coverage_dir: Path | None = None,
              sabotage_json: Path | None = None) -> dict:
    lint, lint_err = _read_json(lint_json)
    conv, conv_err = _read_json(manifest)
    findings = lint if isinstance(lint, list) else []
    results = [
        {k: r[k] for k in ("rule_id", "file", "target", "ok", "query_sha256", "error") if k in r}
        for r in (conv if isinstance(conv, list) else [])
    ]
    return {
        "version": 1,
        "commit": commit,
        "lint": {"ok": lint_err is None and not findings, "error": lint_err, "findings": findings},
        "convert": {"ok": conv_err is None and all(r["ok"] for r in results),
                    "error": conv_err, "results": results},
        "tests": _tests_section(tests_json),
        **({"coverage": _coverage_section(coverage_dir)} if coverage_dir is not None else {}),
        **({"sabotage": _sabotage_section(sabotage_json)} if sabotage_json is not None else {}),
    }


# ---------- report (runs in the privileged comment job) ----------

def escape(text: object) -> str:
    """Escape HTML and Markdown and neutralize @mentions in untrusted text."""
    s = html.escape(str(text), quote=True)
    s = _MD_SPECIAL.sub(r"\\\1", s)
    s = s.replace("@", "@‍")
    return " ".join(s.split())  # no newlines: keeps table rows intact


def load_artifact(path: Path) -> tuple[dict | None, str | None]:
    try:
        size = path.stat().st_size
    except OSError:
        return None, "artifact not found"
    if size > MAX_ARTIFACT_BYTES:
        return None, "artifact too large"
    try:
        data = json.loads(path.read_bytes())
    except ValueError:
        return None, "artifact is not valid JSON"
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    try:
        jsonschema.Draft202012Validator(schema).validate(data)
    except jsonschema.ValidationError:
        return None, "artifact does not match the summary schema"
    return data, None


def _status(ok: bool) -> str:
    return "✅ pass" if ok else "❌ fail"


def render(data: dict | None, problem: str | None = None) -> str:
    lines = [MARKER, "## Detection Forge CI summary", ""]
    if data is None:
        lines.append(f"Results unavailable ({escape(problem or 'unknown error')}). See the CI logs.")
        return "\n".join(lines) + "\n"
    lint, conv = data["lint"], data["convert"]
    lines += [f"Commit `{escape(data['commit'][:12])}`", "",
              "| Check | Result | Details |", "|---|---|---|",
              f"| Lint | {_status(lint['ok'])} | {len(lint['findings'])} finding(s) |",
              f"| Convert | {_status(conv['ok'])} | "
              f"{sum(r['ok'] for r in conv['results'])}/{len(conv['results'])} conversions |"]
    tests = data.get("tests")
    if tests is None:
        lines.append("| Tests | ➖ not run | |")
    else:
        fp = f", {tests['known_fp']} known FP(s)" if tests["known_fp"] else ""
        lines.append(f"| Tests | {_status(tests['ok'])} | {tests['passed']}/{tests['total']} cases{fp} |")
    cov = data.get("coverage")
    if cov is not None:
        c = cov["counts"]
        delta = f"; {cov['gained']} gained, {cov['lost']} lost" if cov["changes"] else ""
        warn = " ⚠️" if cov["lost"] else ""
        agent = (f"; {cov['agent_only']} agent rule(s) on synthetic evidence only, kept at tagged"
                 if cov.get("agent_only") else "")
        lines.append(f"| Coverage | {'✅ built' if cov['ok'] else '❌ fail'} | {c['validated']} validated, "
                     f"{c['tested']} tested, {c['tagged']} tagged{delta}{agent}{warn} |")
    sab = data.get("sabotage")
    if sab is not None:
        if sab.get("error"):
            lines.append("| Sabotage check | ❌ fail | report unavailable |")
        elif sab["flagged"]:
            lines.append(f"| Sabotage check | ⚠️ flagged | {len(sab['rules'])} rule(s), "
                         f"{len(sab['repo_flags'])} repository flag(s); needs maintainer review |")
        else:
            lines.append("| Sabotage check | ✅ clean | no narrowing or evidence changes |")
    lines.append("")
    if lint.get("error"):
        lines.append(f"Lint error: {escape(lint['error'])}\n")
    if conv.get("error"):
        lines.append(f"Convert error: {escape(conv['error'])}\n")
    if lint["findings"]:
        lines += ["### Lint findings", "", "| File | Code | Where | Message |", "|---|---|---|---|"]
        lines += [f"| {escape(f['file'])} | {escape(f['code'])} | {escape(f['path'])} | {escape(f['message'])} |"
                  for f in lint["findings"]]
        lines.append("")
    if tests and tests.get("error"):
        lines.append(f"Tests error: {escape(tests['error'])}\n")
    if tests and tests.get("errors"):
        lines += ["### Test errors", ""] + [f"- {escape(e)}" for e in tests["errors"]] + [""]
    if tests and tests["failures"]:
        lines += ["### Test results needing attention", "", "| Case | Status | Hits | Message |", "|---|---|---|---|"]
        for t in tests["failures"]:
            status = "known FP" if t.get("known_fp") and t["status"] == "pass" else t["status"]
            hits = "" if t.get("hits") is None else t["hits"]
            lines.append(f"| {escape(t['rule_id'])}::{escape(t['case'])} | {escape(status)} | {hits} "
                         f"| {escape(t['message'])} |")
        lines.append("")
    if cov and cov.get("error"):
        lines.append(f"Coverage error: {escape(cov['error'])}\n")
    if cov and cov["changes"]:
        lines += ["### Coverage changes", "", "| Technique | Name | Before | After |", "|---|---|---|---|"]
        lines += [f"| {escape(ch['technique'])} | {escape(ch.get('name', ''))} | {escape(ch['old'])} "
                  f"| {escape(ch['new'])} |" for ch in cov["changes"][:MAX_COVERAGE_ROWS]]
        if len(cov["changes"]) > MAX_COVERAGE_ROWS:
            lines.append(f"\n_{len(cov['changes']) - MAX_COVERAGE_ROWS} more change(s) in the coverage artifact._")
        lines.append("")
    if sab and sab.get("error"):
        lines.append(f"Sabotage check error: {escape(sab['error'])}\n")
    if sab and sab["flagged"]:
        lines += ["### Sabotage check flags", "", "| Rule | Flags | TP cases to recheck |", "|---|---|---|"]
        for r in sab["rules"][:MAX_COVERAGE_ROWS]:
            flags = "; ".join(f"{escape(f['code'])} {escape(f['message'])}" for f in r["flags"])
            lines.append(f"| {escape(r['file'])} | {flags} | {escape(', '.join(r['tp_cases']) or 'none')} |")
        if len(sab["rules"]) > MAX_COVERAGE_ROWS:
            lines.append(f"\n_{len(sab['rules']) - MAX_COVERAGE_ROWS} more flagged rule(s) in the CI artifact._")
        for f in sab["repo_flags"]:
            shown = ", ".join(escape(p) for p in f["paths"][:10])
            more = f" and {len(f['paths']) - 10} more" if len(f["paths"]) > 10 else ""
            lines.append(f"\n- {escape(f['code'])} {escape(f['message'])}: {shown}{more}")
        lines.append("")
    failed = [r for r in conv["results"] if not r["ok"]]
    if failed:
        lines += ["### Conversion failures", "", "| File | Target | Error |", "|---|---|---|"]
        lines += [f"| {escape(r['file'])} | {escape(r['target'])} | {escape(r.get('error', ''))} |" for r in failed]
        lines.append("")
    return _cap("\n".join(lines) + "\n")


def _cap(body: str) -> str:
    """Keep the comment under MAX_COMMENT_CHARS, cutting only between lines.

    Every rendered line is a whole table row or paragraph (escape() removes
    newlines), so a line boundary is a row boundary.
    """
    if len(body) <= MAX_COMMENT_CHARS:
        return body
    note = "\n_Truncated: see the CI artifact for the full results._\n"
    kept, size = [], 0
    for line in body.split("\n"):
        if size + len(line) + 1 + len(note) > MAX_COMMENT_CHARS:
            break
        kept.append(line)
        size += len(line) + 1
    return "\n".join(kept) + "\n" + note


# ---------- comment job helpers ----------

def resolve_pr(event: dict, pulls: list, summary: dict | None) -> int | None:
    """PR number for a workflow_run event, matched on head repo, branch and SHA.

    `workflow_run.pull_requests` is empty for fork PRs, so it is not used.
    Returns None (post nothing) when no open PR matches, or when the summary
    was produced for a different commit.
    """
    run = event.get("workflow_run") or {}
    head_sha = run.get("head_sha")
    head_repo = (run.get("head_repository") or {}).get("full_name")
    head_branch = run.get("head_branch")
    if not (head_sha and head_repo and head_branch):
        return None
    if summary is not None and summary.get("commit") != head_sha:
        return None
    matches = [
        p for p in pulls
        if p.get("state") == "open"
        and (p.get("head") or {}).get("sha") == head_sha
        and (p.get("head") or {}).get("ref") == head_branch
        and ((p.get("head") or {}).get("repo") or {}).get("full_name") == head_repo
    ]
    return int(matches[0]["number"]) if len(matches) == 1 else None


def find_comment(comments: list) -> int | None:
    """Id of our earlier summary comment: has the marker and was written by the bot."""
    for c in comments:
        if (c.get("user") or {}).get("login") == BOT_LOGIN and MARKER in (c.get("body") or ""):
            return int(c["id"])
    return None
