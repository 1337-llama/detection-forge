"""Turn a finished authoring run into one PR or one issue (spec 012, D-26 to D-28).

Order of operations, each step failing closed:
  1. vet the worktree: only added regular files on the allowlist, all owned by passed results (AC-3);
  2. write and check the trace that travels with the PR (AC-9);
  3. render the body with every model- or report-derived value fenced (AC-6, AC-8);
  4. identity check (AC-1), base check (AC-4), then blobs -> tree -> commit -> new ref -> PR (AC-5, AC-7).
"""

from __future__ import annotations

import base64
import json
import os
import re
import stat
import subprocess
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from string import Template

from .github import Api, GitHubError, Refused, identity, token_kind
from .workspace import allowed

RUN_ID = re.compile(r"[0-9a-f]{8,64}")
MAX_BODY = 60_000
MAX_FIELD = 4_000
MAX_TRACE_LINE = 64 * 1024
LABEL = "agent"
_MODEL_NAME = re.compile(r"[^A-Za-z0-9._-]")


class PublishAbort(Exception):
    """A guard tripped (exit 2)."""


# --- safe rendering (AC-6) -------------------------------------------------------------

def clean(text: str) -> str:
    """Drop control and format characters (bidi overrides, zero-width) except newline and tab."""
    return "".join(c for c in str(text) if c in "\n\t" or unicodedata.category(c) not in ("Cc", "Cf"))


def fence(text: str, limit: int = MAX_FIELD) -> str:
    """A fenced block that nothing inside can close, so no markdown, link, image or mention renders."""
    t = clean(text)
    if len(t) > limit:
        t = t[:limit] + " [truncated]"
    longest = max((len(m) for m in re.findall(r"`+", t)), default=0)
    f = "`" * max(3, longest + 1)
    return f"{f}text\n{t}\n{f}"


def _template(root: Path, name: str) -> Template:
    raw = (root / "agent" / "templates" / name).read_text(encoding="utf-8")
    raw = re.sub(r"\A<!--.*?-->\n", "", raw, flags=re.DOTALL)
    return Template(raw)


def _model(name: object) -> str:
    return _MODEL_NAME.sub("", str(name or "unknown"))[:80]


def _report(extraction: dict) -> str:
    r = extraction.get("report") or {}
    sha = re.sub(r"[^0-9a-f]", "", str(r.get("sha256", "")))[:64]
    when = re.sub(r"[^0-9TZ:.+-]", "", str(r.get("retrieved_at") or ""))[:40] or "unknown"
    parts = ["Title and URL as given by the report (untrusted):",
             fence(f"{r.get('title', '')}\n{r.get('url') or '(local file)'}"),
             f"SHA-256 `{sha or 'unknown'}`, retrieved {when}."]
    return "\n\n".join(parts)


def _skipped(doc: dict) -> str:
    rows = doc.get("plan", {}).get("skipped") or []
    if not rows:
        return "Nothing skipped."
    return fence("\n".join(f"behavior {int(s['index'])}: {s['reason']} ({s.get('detail', '')})" for s in rows))


def _techniques(results: list[dict]) -> str:
    ids = sorted({r["technique"] for r in results if re.fullmatch(r"T\d{4}(\.\d{3})?", str(r["technique"]))})
    return ", ".join(ids) or "none"


def render_pr(root: Path, doc: dict, extraction: dict, trace_rel: str) -> str:
    passed = [r for r in doc["results"] if r["status"] == "passed"]
    behaviors = extraction.get("behaviors") or []
    blocks = []
    for r in passed:
        if not all(allowed(f) for f in r["files"]):
            raise PublishAbort("a passed result lists a file outside the allowlist")
        rule = next(f for f in r["files"] if f.startswith("rules/"))
        b = behaviors[r["index"]] if 0 <= r["index"] < len(behaviors) else {}
        cost = "unknown" if r.get("cost_usd") is None else f"USD {r['cost_usd']:.4f}"
        tech = re.sub(r"[^A-Z0-9.]", "", str(r["technique"]))
        src = re.sub(r"[^a-z0-9_/]", "", str(r["log_source"]))
        blocks.append("\n\n".join([
            f"#### `{rule}`",
            f"ATT&CK `{tech}` · log source `{src}` · {int(r['iterations'])} iteration(s) · {cost}",
            "Files: " + ", ".join(f"`{f}`" for f in r["files"]),
            "Fixture provenance: `source: synthetic`, `origin: agent`, CC0-1.0. Stays `tagged` (D-24).",
            "Evidence quote from the report (untrusted):", fence(b.get("evidence_quote", ""), 600),
            "Model rationale (untrusted):", fence(r.get("rationale", "")),
            "Model false-positive notes (untrusted):", fence(r.get("false_positives", "")),
        ]))
    body = _template(root, "pr.md").substitute(
        count=len(passed), techniques=_techniques(passed), run_id=doc["run_id"], report=_report(extraction),
        rules="\n\n".join(blocks), skipped=_skipped(doc), model=_model(doc.get("model")),
        prompts=f"`{_model(extraction.get('prompt_version'))}`, `{_model(doc.get('prompt_version'))}`",
        cost="unknown" if doc.get("cost_usd") is None else f"{doc['cost_usd']:.4f}",
        budget=f"{float(doc.get('budget_usd') or 0):.2f}", trace=trace_rel)
    if len(body) > MAX_BODY:
        raise PublishAbort(f"PR body is {len(body)} characters; the cap is {MAX_BODY}")
    return body


def render_issue(root: Path, doc: dict, extraction: dict) -> str:
    behaviors = extraction.get("behaviors") or []
    def ids(b: dict) -> str:
        return ", ".join(f"`{t}`" for t in b.get("attack") or [] if re.fullmatch(r"T\d{4}(\.\d{3})?", str(t)))

    blist = "\n\n".join(
        f"{i}. ATT&CK {ids(b)}\n\n"
        + fence(f"{b.get('summary', '')}\n\nQuote: {b.get('evidence_quote', '')}", 1200)
        for i, b in enumerate(behaviors)) or "None kept."
    failed = [r for r in doc.get("results") or [] if r["status"] != "passed"]
    flist = "\n\n".join(f"Behavior {int(r['index'])} (`{re.sub(r'[^A-Z0-9.]', '', str(r['technique']))}`): {_model(r['status'])} after "
                        f"{int(r['iterations'])} iteration(s)\n\n" + fence("\n".join(r.get("errors") or []), 2000)
                        for r in failed) or "None attempted."
    body = _template(root, "issue.md").substitute(
        run_id=doc["run_id"], report=_report(extraction), behaviors=blist, skipped=_skipped(doc), failed=flist,
        model=_model(doc.get("model")),
        cost="unknown" if doc.get("cost_usd") is None else f"{doc['cost_usd']:.4f}",
        budget=f"{float(doc.get('budget_usd') or 0):.2f}")
    if len(body) > MAX_BODY:
        raise PublishAbort(f"issue body is {len(body)} characters; the cap is {MAX_BODY}")
    return body


# --- worktree vetting (AC-3, AC-3a) ----------------------------------------------------

def _git(cwd: Path, *args: str) -> str:
    r = subprocess.run(["git", "-C", str(cwd), *args], capture_output=True, text=True, check=False)
    if r.returncode != 0:
        raise PublishAbort(f"git {args[0]} failed: {r.stderr.strip()}")
    return r.stdout


def trace_rel(run_id: str) -> str:
    return f"agent/runs/{run_id}.jsonl"


@dataclass
class Vetted:
    base_sha: str
    files: dict[str, bytes] = field(default_factory=dict)   # rel -> bytes read by code


def _regular(wt: Path, rel: str) -> bytes:
    cur = wt
    for part in rel.split("/"):
        cur = cur / part
        st = os.lstat(cur)
        if stat.S_ISLNK(st.st_mode):
            raise PublishAbort(f"refusing a symlink: {rel}")
    if not stat.S_ISREG(st.st_mode):
        raise PublishAbort(f"refusing a non-regular file: {rel}")
    if st.st_mode & 0o111:
        raise PublishAbort(f"refusing an executable file: {rel}")
    fd = os.open(cur, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as f:
        return f.read()


def vet(wt: Path, doc: dict, require_trace: bool = True) -> Vetted:
    run_id = str(doc.get("run_id", ""))
    if not RUN_ID.fullmatch(run_id):
        raise PublishAbort("run id must be lowercase hex")
    passed = [r for r in doc.get("results") or [] if r.get("status") == "passed"]
    owned = {f for r in passed for f in r.get("files") or []}
    rules = {f for f in owned if f.startswith("rules/")}
    if any(sum(f.startswith("rules/") for f in r.get("files") or []) != 1 for r in passed):
        raise PublishAbort("every passed result must own exactly one rule file")
    base = _git(wt, "rev-parse", "HEAD").strip()
    out = _git(wt, "status", "--porcelain=v1", "-z", "--untracked-files=all", "--ignore-submodules=none")
    entries = [e for e in out.split("\0") if e]
    files: dict[str, bytes] = {}
    for e in entries:
        code, rel = e[:2], e[3:]
        if code != "??":
            raise PublishAbort(f"the worktree changed an existing file: {rel}")
        if rel.endswith("/"):
            raise PublishAbort(f"refusing a nested repository or directory: {rel}")
        is_trace = rel == trace_rel(run_id)
        if not (allowed(rel) or is_trace):
            raise PublishAbort(f"file outside the allowlist: {rel}")
        if not is_trace and rel not in owned:
            raise PublishAbort(f"file not owned by a passed rule (failed leftover or orphan): {rel}")
        files[rel] = _regular(wt, rel)
    missing = sorted(owned - set(files))
    if missing:
        raise PublishAbort(f"passed files missing from the worktree: {', '.join(missing)}")
    if require_trace and passed and trace_rel(run_id) not in files:
        raise PublishAbort("the run trace is missing from the worktree")
    if not rules and passed:
        raise PublishAbort("no rule files")
    return Vetted(base, files)


# --- trace (AC-9) ----------------------------------------------------------------------

def run_trace(root: Path, run_id: str) -> list[dict]:
    p = root / "agent" / "traces" / f"{run_id}.jsonl"
    try:
        lines = p.read_text(encoding="utf-8").splitlines()
    except OSError as e:
        raise PublishAbort(f"no local trace for run {run_id} ({e})") from e
    records = []
    for line in lines:
        if not line.strip():
            continue
        rec = json.loads(line)
        if isinstance(rec, dict) and rec.get("run_id") == run_id:
            records.append(rec)
    if not any(r.get("step") == "author-result" for r in records):
        raise PublishAbort(f"the local trace for run {run_id} has no author-result record")
    return records


def trace_text(records: list[dict], token: str) -> str:
    lines = [json.dumps(r, sort_keys=True) for r in records]
    text = "".join(line + "\n" for line in lines)
    if token and token in text:
        raise PublishAbort("refusing to commit a trace that contains the token")
    if any(len(line.encode()) > MAX_TRACE_LINE for line in lines):
        raise PublishAbort(f"refusing to commit a trace line over {MAX_TRACE_LINE} bytes")
    return text


def pr_record(run_id: str, **outputs) -> dict:
    return {"run_id": run_id, "step": "pr", "model": None, "input_tokens": 0, "output_tokens": 0,
            "cost_usd": 0.0, "tool_calls": [], "errors": [], "outputs": outputs}


# --- GitHub writes (AC-4, AC-5, AC-7, AC-8) --------------------------------------------

def _ensure_label(api: Api, repo: str) -> None:
    try:
        api.request("GET", f"repos/{repo}/labels/{LABEL}")
    except GitHubError as e:
        if e.status != 404:
            raise
        api.request("POST", f"repos/{repo}/labels",
                    {"name": LABEL, "color": "5319e7", "description": "Proposed by forge agent; review required"})


def _base(api: Api, repo: str, local_base: str, paths: list[str]) -> tuple[str, str]:
    """AC-4: (parent commit, base tree) on the current tip of main."""
    tip = api.request("GET", f"repos/{repo}/git/ref/heads/main")["object"]["sha"]
    commit = api.request("GET", f"repos/{repo}/git/commits/{tip}")
    if tip != local_base:
        tree = api.request("GET", f"repos/{repo}/git/trees/{commit['tree']['sha']}?recursive=1")
        if tree.get("truncated"):
            raise PublishAbort("main moved and its tree is too large to check for path clashes")
        existing = {t["path"] for t in tree.get("tree") or []}
        clash = sorted(set(paths) & existing)
        if clash:
            raise PublishAbort(f"main moved and now has {', '.join(clash)}; rerun the agent")
    return tip, commit["tree"]["sha"]


def open_pr(api: Api, repo: str, vetted: Vetted, run_id: str, title: str, body: str, message: str,
            emit=None) -> dict:
    branch = f"agent/{run_id[:12]}"
    parent, base_tree = _base(api, repo, vetted.base_sha, list(vetted.files))
    entries = []
    for rel, data in sorted(vetted.files.items()):
        blob = api.request("POST", f"repos/{repo}/git/blobs",
                           {"content": base64.b64encode(data).decode(), "encoding": "base64"})
        entries.append({"path": rel, "mode": "100644", "type": "blob", "sha": blob["sha"]})
    tree = api.request("POST", f"repos/{repo}/git/trees", {"base_tree": base_tree, "tree": entries})
    commit = api.request("POST", f"repos/{repo}/git/commits",
                         {"message": message, "tree": tree["sha"], "parents": [parent]})
    try:
        api.request("POST", f"repos/{repo}/git/refs", {"ref": f"refs/heads/{branch}", "sha": commit["sha"]})
    except GitHubError as e:
        if e.status == 422:
            raise PublishAbort(f"branch {branch} already exists; the agent never updates a branch") from e
        raise
    _ensure_label(api, repo)
    pr = api.request("POST", f"repos/{repo}/pulls",
                     {"title": title, "head": branch, "base": "main", "body": body, "draft": False})
    res = {"number": pr["number"], "url": pr.get("html_url"), "branch": branch, "commit": commit["sha"]}
    if emit:
        # Recorded before labeling, so a failure below can't hide that the PR exists.
        emit(pr_record(run_id, kind="pr", branch=branch, number=res["number"], commit=res["commit"]))
    api.request("POST", f"repos/{repo}/issues/{pr['number']}/labels", {"labels": [LABEL]})
    return res


def open_issue(api: Api, repo: str, title: str, body: str) -> dict:
    _ensure_label(api, repo)
    issue = api.request("POST", f"repos/{repo}/issues", {"title": title, "body": body, "labels": [LABEL]})
    return {"number": issue["number"], "url": issue.get("html_url")}


# --- the command -----------------------------------------------------------------------

@dataclass
class Outcome:
    kind: str           # pr | issue | dry-run-pr | dry-run-issue
    body: str
    number: int | None = None
    url: str | None = None


def main_bots(api: Api, repo: str) -> set[str]:
    """The bot list on remote main, not on a local checkout the run could have edited."""
    from ..gate import bots

    try:
        data = api.request("GET", f"repos/{repo}/contents/.github/forge-bots.txt?ref=main")
    except GitHubError as e:
        if e.status == 404:
            return set()
        raise
    content = data.get("content", "") if isinstance(data, dict) else ""
    return bots(base64.b64decode(content).decode("utf-8", errors="replace"))


def publish(root: Path, doc: dict, extraction: dict, *, repo: str, api: Api | None, token: str,
            dry_run: bool, emit=None) -> Outcome:
    run_id = str(doc.get("run_id", ""))
    if not RUN_ID.fullmatch(run_id):
        raise PublishAbort("run id must be lowercase hex")
    if not dry_run:
        token_kind(token)  # refuse classic tokens before any call
    passed = [r for r in doc.get("results") or [] if r.get("status") == "passed"]
    techniques = _techniques(passed)
    if not passed:
        body = render_issue(root, doc, extraction)
        if dry_run:
            return Outcome("dry-run-issue", body)
        assert api is not None
        identity(api, repo, token, main_bots(api, repo))
        res = open_issue(api, repo, f"agent: no rule passed for run {run_id[:12]}", body)
        if emit:
            emit(pr_record(run_id, kind="issue", number=res["number"]))
        return Outcome("issue", body, res["number"], res["url"])
    wt = Path(doc.get("worktree") or "")
    if not doc.get("worktree") or not wt.is_dir():
        raise PublishAbort("authoring.json names no worktree")
    rel = trace_rel(run_id)
    body = render_pr(root, doc, extraction, rel)
    if dry_run:
        vet(wt, doc, require_trace=False)
        return Outcome("dry-run-pr", body)
    assert api is not None
    pre = vet(wt, doc, require_trace=False)  # nothing is written to the worktree before it passes
    identity(api, repo, token, main_bots(api, repo))
    branch = f"agent/{run_id[:12]}"
    records = run_trace(root, run_id) + [pr_record(run_id, kind="pr", branch=branch, files=len(set(pre.files) | {rel}))]
    path = wt / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(trace_text(records, token), encoding="utf-8")
    vetted = vet(wt, doc)
    message = f"agent: {len(passed)} rule(s) for {techniques}\n\nRun {run_id}. Proposal only; CI and review decide.\n"
    res = open_pr(api, repo, vetted, run_id, f"agent: {len(passed)} rule(s) for {techniques}", body, message,
                  emit=emit)
    return Outcome("pr", body, res["number"], res["url"])


__all__ = ["GitHubError", "Outcome", "PublishAbort", "Refused", "clean", "fence", "publish", "vet"]
