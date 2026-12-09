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
_MD_SPECIAL = re.compile(r"([\\`*_{}\[\]()#+\-.!|~>])")


# ---------- summarize (runs in the PR job) ----------

def _read_json(path: Path | None):
    if path is None or not path.is_file():
        return None, f"missing: {path}"
    try:
        return json.loads(path.read_text(encoding="utf-8")), None
    except ValueError as e:
        return None, f"invalid JSON in {path}: {e}"


def summarize(commit: str, lint_json: Path | None, manifest: Path | None) -> dict:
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
              f"{sum(r['ok'] for r in conv['results'])}/{len(conv['results'])} conversions |", ""]
    if lint.get("error"):
        lines.append(f"Lint error: {escape(lint['error'])}\n")
    if conv.get("error"):
        lines.append(f"Convert error: {escape(conv['error'])}\n")
    if lint["findings"]:
        lines += ["### Lint findings", "", "| File | Code | Where | Message |", "|---|---|---|---|"]
        lines += [f"| {escape(f['file'])} | {escape(f['code'])} | {escape(f['path'])} | {escape(f['message'])} |"
                  for f in lint["findings"]]
        lines.append("")
    failed = [r for r in conv["results"] if not r["ok"]]
    if failed:
        lines += ["### Conversion failures", "", "| File | Target | Error |", "|---|---|---|"]
        lines += [f"| {escape(r['file'])} | {escape(r['target'])} | {escape(r.get('error', ''))} |" for r in failed]
        lines.append("")
    body = "\n".join(lines) + "\n"
    if len(body) > MAX_COMMENT_CHARS:
        cut = body[: MAX_COMMENT_CHARS - 200].rsplit("\n", 1)[0]
        body = cut + "\n\n_Truncated: see the CI artifact for the full results._\n"
    return body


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
