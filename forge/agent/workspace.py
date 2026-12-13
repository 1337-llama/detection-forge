"""Scratch worktree and code-side writes for authoring (spec 011 AC-7 to AC-9, AC-12, D-23).

The model never names a path. Code derives every path, overwrites the fields FR-012 depends
on, generates the test case (TN cases on the whole benign baseline) and the sidecar, and
checks that the worktree only gained files under the allowlist.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

import yaml

from ..cases import BENIGN_DIR

AGENT_FIXTURES = "fixtures/synthetic/agent"
MAX_RULE_YAML = 16 * 1024
MAX_EVENT_BYTES = 8 * 1024
MAX_SELECTIONS = 3
SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
_ALLOWED = (
    re.compile(r"^rules/[a-z0-9_/]+/agent_[a-z0-9_]+\.yml$"),
    re.compile(r"^tests/cases/agent_[a-z0-9_]+\.yml$"),
    re.compile(r"^fixtures/synthetic/agent/[a-z0-9_]+\.(jsonl|provenance\.yml)$"),
)
_NOT = re.compile(r"\bnot\b", re.IGNORECASE)


class WorkspaceAbort(Exception):
    """A guard tripped (path outside the allowlist, an existing file touched): exit 2."""


def allowed(rel: str) -> bool:
    return any(p.match(rel) for p in _ALLOWED)


def _git(cwd: Path, *args: str) -> str:
    r = subprocess.run(["git", "-C", str(cwd), *args], capture_output=True, text=True, check=False)
    if r.returncode != 0:
        raise WorkspaceAbort(f"git {' '.join(args[:2])} failed: {r.stderr.strip()}")
    return r.stdout


def logsource(name: str) -> dict:
    """windows/process_creation -> {product: windows, category: process_creation}; services likewise."""
    from sigma.pipelines.sysmon.sysmon import sysmon_generic_logsource_eventid_mapping
    from sigma.pipelines.windows import windows_logsource_pipeline

    product, _, rest = name.partition("/")
    categories = set(sysmon_generic_logsource_eventid_mapping)
    for item in windows_logsource_pipeline().items:
        for cond in item.rule_conditions:
            if type(cond).__name__ == "LogsourceCondition" and getattr(cond, "category", None):
                categories.add(cond.category)
    return {"product": product, ("category" if rest in categories else "service"): rest}


def _sysmon_event_id(category: str) -> int | None:
    from sigma.pipelines.sysmon.sysmon import sysmon_generic_logsource_eventid_mapping

    eid = sysmon_generic_logsource_eventid_mapping.get(category)
    return eid if isinstance(eid, int) else None


@dataclass
class Candidate:
    slug: str
    rule_rel: str
    case_rel: str
    fixture_rel: str
    rule_id: str = ""
    written: list[str] = field(default_factory=list)


@dataclass
class Workspace:
    root: Path          # the repository the run starts from
    path: Path          # the scratch worktree
    branch: str
    base_sha: str
    references: list[str] = field(default_factory=list)

    @classmethod
    def create(cls, root: Path, run_id: str) -> Workspace:
        if not re.fullmatch(r"[0-9a-f]{8,64}", run_id):
            raise WorkspaceAbort("run id must be hex")
        base = _git(root, "rev-parse", "HEAD").strip()
        path = (root / "build" / "agent-worktrees" / run_id).resolve()
        branch = f"agent/{run_id[:12]}"
        _git(root, "worktree", "add", "-q", "--no-checkout", "-b", branch, str(path), base)
        # spec 013 AC-6, D-32: the eval's held-out pointers and labels are never in the agent's tree.
        # Side effect: sparse-checkout in a linked worktree turns on `extensions.worktreeConfig` in the
        # repository's shared config, and it stays on after the worktree is removed. It is harmless for
        # git versions that support it. VERIFY: the minimum git version for per-worktree sparse checkout
        # (tested here on git 2.43).
        _git(path, "sparse-checkout", "set", "--no-cone", "/*", "!/agent/eval/")
        _git(path, "checkout", "-q", branch)
        if (path / "agent" / "eval").exists():
            raise WorkspaceAbort("sparse checkout did not exclude agent/eval/")
        return cls(root, path, branch, base)

    def benign_files(self) -> list[str]:
        return sorted(p.relative_to(self.path).as_posix() for p in (self.path / BENIGN_DIR).glob("*.jsonl"))

    def candidate(self, technique: str, tactic_dir: str) -> Candidate:
        base = re.sub(r"[^a-z0-9_]", "_", technique.lower())
        n = 1
        while True:
            slug = f"{base}_{n}"
            rule_rel = f"{tactic_dir}/agent_{slug}.yml"
            if not (self.path / rule_rel).exists():
                break
            n += 1
        return Candidate(slug, rule_rel, f"tests/cases/agent_{slug}.yml", f"{AGENT_FIXTURES}/{slug}.jsonl")

    def _write(self, cand: Candidate, rel: str, text: str) -> None:
        if not allowed(rel):
            raise WorkspaceAbort(f"refusing to write outside the allowlist: {rel}")
        target = (self.path / rel).resolve()
        if not target.is_relative_to(self.path):
            raise WorkspaceAbort(f"refusing to write outside the worktree: {rel}")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
        if rel not in cand.written:
            cand.written.append(rel)

    def remove(self, cand: Candidate) -> None:
        for rel in cand.written:
            (self.path / rel).unlink(missing_ok=True)
        cand.written.clear()

    def write(self, cand: Candidate, answer: dict, target: dict, attack_ids: list[str]) -> list[str]:
        """Check and write one answer. Returns validation errors for the next iteration (nothing
        written when there are any)."""
        rule_yaml = answer.get("rule_yaml")
        events = answer.get("tp_events")
        if not isinstance(rule_yaml, str) or not isinstance(events, list) or not 1 <= len(events) <= 20:
            return ["answer must have rule_yaml (string) and tp_events (1 to 20 objects)"]
        if len(rule_yaml.encode()) > MAX_RULE_YAML:
            return [f"rule_yaml is over {MAX_RULE_YAML} bytes"]
        parsed = []
        for i, e in enumerate(events):
            raw = e if isinstance(e, str) else json.dumps(e)
            if len(raw.encode()) > MAX_EVENT_BYTES:
                return [f"tp_events[{i}] is over {MAX_EVENT_BYTES} bytes"]
            try:
                obj = json.loads(raw)
            except ValueError:
                return [f"tp_events[{i}] is not valid JSON"]
            if not isinstance(obj, dict) or not all(isinstance(v, (str, int, float, bool)) or v is None
                                                    for v in obj.values()):
                return [f"tp_events[{i}] must be a flat JSON object (string, number or boolean values)"]
            parsed.append(obj)
        events = parsed
        try:
            # No anchors or aliases: a billion-laughs document fits in 16 KB but expands exponentially
            # in safe_load, safe_dump, reject() and pySigma.
            if any(isinstance(t, (yaml.AnchorToken, yaml.AliasToken)) for t in yaml.scan(rule_yaml)):
                return ["rule_yaml may not use YAML anchors or aliases"]
            rule = yaml.safe_load(rule_yaml)
        except yaml.YAMLError as e:
            return [f"rule_yaml is not valid YAML: {str(e)[:300]}"]
        if not isinstance(rule, dict):
            return ["rule_yaml must be a mapping"]
        errors = self.reject(rule, target)
        if errors:
            return errors
        ls = logsource(target["log_source"])
        today = datetime.now(UTC).date().isoformat()
        cand.rule_id = str(uuid.uuid4())
        tactic_tag = "attack." + target["tactic"]
        technique_urls = [f"https://attack.mitre.org/techniques/{t.replace('.', '/')}/" for t in attack_ids]
        rule["references"] = list(self.references) + technique_urls
        rule.update({"id": cand.rule_id, "status": "experimental", "author": "detection-forge", "date": today,
                     "tags": [tactic_tag] + [f"attack.{t.lower()}" for t in attack_ids], "logsource": ls})
        order = ["title", "id", "status", "description", "references", "author", "date", "tags", "logsource",
                 "detection", "falsepositives", "level"]
        rule = {k: rule[k] for k in order if k in rule} | {k: v for k, v in rule.items() if k not in order}
        fixed = []
        for e in events:
            e = dict(e)
            if "category" in ls and (eid := _sysmon_event_id(ls["category"])) is not None:
                e.setdefault("Channel", SYSMON_CHANNEL)
                e.setdefault("EventID", eid)
            elif ls.get("service") == "security":
                e.setdefault("Channel", "Security")
            fixed.append(e)
        jsonl = "".join(json.dumps(e, sort_keys=True) + "\n" for e in fixed)
        sidecar = {"source": "synthetic", "origin": "agent", "license": "CC0-1.0", "retrieved_at": today,
                   "sha256": hashlib.sha256(jsonl.encode()).hexdigest()}
        cases = [{"name": "tp-agent-synthetic", "type": "true_positive", "fixture": cand.fixture_rel,
                  "expect": {"min_hits": 1}}]
        for b in self.benign_files():
            cases.append({"name": f"tn-{Path(b).stem}", "type": "true_negative", "fixture": b,
                          "expect": {"max_hits": 0}})
        self._write(cand, cand.rule_rel, yaml.safe_dump(rule, sort_keys=False, allow_unicode=True))
        self._write(cand, cand.fixture_rel, jsonl)
        self._write(cand, cand.fixture_rel[: -len(".jsonl")] + ".provenance.yml", yaml.safe_dump(sidecar, sort_keys=False))
        self._write(cand, cand.case_rel, yaml.safe_dump({"rule": cand.rule_id, "cases": cases}, sort_keys=False))
        return []

    @staticmethod
    def reject(rule: dict, target: dict) -> list[str]:
        """AC-8 content rules: no `not` at all, at most 3 selections, no |re, matching logsource."""
        errors = []
        det = rule.get("detection")
        if not isinstance(det, dict) or "condition" not in det:
            return ["detection must be a mapping with a condition"]
        cond = det["condition"]
        conds = cond if isinstance(cond, list) else [cond]
        if any(_NOT.search(str(c)) for c in conds):
            errors.append("the condition uses `not`; agent rules may not exclude anything (sabotage guard)")
        selections = [k for k in det if k not in ("condition", "timeframe")]
        if len(selections) > MAX_SELECTIONS:
            errors.append(f"{len(selections)} selections; at most {MAX_SELECTIONS}")

        def keys(x):
            if isinstance(x, dict):
                for k, v in x.items():
                    yield str(k)
                    yield from keys(v)
            elif isinstance(x, list):
                for v in x:
                    yield from keys(v)

        if any("re" in k.split("|")[1:] for k in keys({k: det[k] for k in selections})):
            errors.append("the |re modifier is not allowed in agent rules (model-written regexes need a "
                          "ReDoS-safe evaluator first)")
        want = logsource(target["log_source"])
        got = rule.get("logsource")
        if got is not None and (not isinstance(got, dict) or {k: v for k, v in got.items()
                                                               if k in ("product", "category", "service")} != want):
            errors.append(f"logsource must be {want}")
        return errors

    def check_add_only(self) -> None:
        """AC-12: the worktree may only gain files under the allowlist."""
        out = _git(self.path, "status", "--porcelain", "--untracked-files=all")
        for line in out.splitlines():
            status, rel = line[:2], line[3:]
            if status != "??":
                raise WorkspaceAbort(f"agent run changed an existing file: {rel}")
            if not allowed(rel):
                raise WorkspaceAbort(f"agent run created a file outside the allowlist: {rel}")
