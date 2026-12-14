"""`forge agent eval run`: run the pipeline on a benchmark set and score it (spec 013 AC-6 to AC-10).

Extract and author run exactly as in specs 010 and 011, never `pr`. Held-out data is loaded only
after both have finished for an entry, and an audit hook fails the run if anything under
`agent/eval/` or the held-out cache is opened while they run (AC-6).
"""

from __future__ import annotations

import json
import math
import statistics
import subprocess
import sys
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from . import evalset

TARGETS = {"precision": 0.8, "recall": 0.7, "heldout_hit_rate": 0.6, "cost_usd_max": 1.00, "latency_s_max": 900}


class IsolationError(Exception):
    """An agent step opened held-out data (AC-6). Never expected; fails the run (exit 2)."""


# --- isolation (AC-6) -----------------------------------------------------------------

_GUARD: dict = {"active": False, "forbidden": (), "hits": []}


def _audit(event: str, args: tuple) -> None:
    if not _GUARD["active"] or event != "open" or not args:
        return
    p = args[0]
    if isinstance(p, bytes):
        p = p.decode(errors="replace")
    if not isinstance(p, str):
        return
    try:
        rp = str(Path(p).resolve())
    except (OSError, RuntimeError):
        return
    if any(rp == f or rp.startswith(f + "/") for f in _GUARD["forbidden"]):
        _GUARD["hits"].append(rp)


_HOOKED = False


class guard:
    """Record opens of forbidden paths while active; raise on exit if any happened."""

    def __init__(self, *forbidden: Path):
        self.forbidden = tuple(str(Path(f).resolve()) for f in forbidden)

    def __enter__(self):
        global _HOOKED
        if not _HOOKED:
            sys.addaudithook(_audit)
            _HOOKED = True
        _GUARD.update(active=True, forbidden=self.forbidden, hits=[])
        return self

    def __exit__(self, *exc):
        hits = list(_GUARD["hits"])
        _GUARD.update(active=False, forbidden=(), hits=[])
        if hits:  # an isolation breach outranks whatever else went wrong in the step
            raise IsolationError(f"an agent step opened held-out data: {hits[0]}") from exc[1]
        return False


# --- scoring (AC-8, D-33) -------------------------------------------------------------

def wilson(k: int, n: int, z: float = 1.959964) -> dict:
    """Proportion with a Wilson 95% interval; n == 0 is n/a (never 0 or 1)."""
    if n == 0:
        return {"k": k, "n": n, "p": None, "lo": None, "hi": None}
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return {"k": k, "n": n, "p": round(p, 4), "lo": round(max(0.0, c - h), 4), "hi": round(min(1.0, c + h), 4)}


def _macro(values: list[float]) -> float | None:
    return round(statistics.fmean(values), 4) if values else None


@dataclass
class RuleScore:
    file: str
    technique: str
    log_source: str
    iterations: int
    applicable: int = 0          # applicable held-out fixtures for its technique
    hit_applicable: bool = False
    any_fixtures: int = 0        # all held-out fixtures for its technique
    hit_any: bool = False
    benign_hits: int = 0


@dataclass
class EntryScore:
    id: str
    url: str
    status: str                  # scored | changed | unavailable | failed
    labels: list[str] = field(default_factory=list)
    extra_labels: list[str] = field(default_factory=list)
    extracted: list[str] = field(default_factory=list)       # in scope, exact IDs
    out_of_scope: list[str] = field(default_factory=list)
    unscored_parents: list[str] = field(default_factory=list)
    rules: list[RuleScore] = field(default_factory=list)
    cost_usd: float | None = 0.0
    latency_s: float = 0.0
    served: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def split_extracted(ids: set[str], scope: set[str]) -> tuple[list[str], list[str], list[str]]:
    """(in scope, out of scope, parent-level IDs of in-scope techniques: unscored)."""
    parents = {s.split(".")[0] for s in scope}
    ins = sorted(ids & scope)
    par = sorted(i for i in ids - scope if i in parents)
    out = sorted(ids - scope - set(par))
    return ins, out, par


def applicable(events: list[dict], logsource: dict) -> bool:
    from .workspace import SYSMON_CHANNEL, _sysmon_event_id

    if "category" in logsource:
        eid = _sysmon_event_id(logsource["category"])
        return any(e.get("Channel") == SYSMON_CHANNEL and str(e.get("EventID")) == str(eid) for e in events)
    svc = str(logsource.get("service", "")).lower()
    return bool(svc) and any(svc in str(e.get("Channel", "")).lower() for e in events)


def aggregate(entries: list[EntryScore], with_extra: bool) -> dict:
    scored = [e for e in entries if e.status in ("scored", "failed")]
    tp = ext = lab = 0
    mp, mr = [], []
    for e in scored:
        labels = set(e.labels) | (set(e.extra_labels) if with_extra else set())
        got = set(e.extracted)
        k = len(got & labels)
        tp, ext, lab = tp + k, ext + len(got), lab + len(labels)
        if got:
            mp.append(k / len(got))
        if labels:
            mr.append(k / len(labels))
    rules = [r for e in scored for r in e.rules]
    app = [r for r in rules if r.applicable]
    anyf = [r for r in rules if r.any_fixtures]
    mh = [sum(r.hit_applicable for r in e.rules if r.applicable) / n
          for e in scored if (n := sum(1 for r in e.rules if r.applicable))]
    costs = [e.cost_usd for e in scored if e.cost_usd is not None]
    lat = [e.latency_s for e in scored]
    return {
        "scored": len(scored),
        "precision": wilson(tp, ext), "recall": wilson(tp, lab),
        "precision_macro": _macro(mp), "recall_macro": _macro(mr),
        "pr_rate": wilson(sum(1 for e in scored if e.rules), len(scored)),
        "heldout_hit_rate": wilson(sum(r.hit_applicable for r in app), len(app)),
        "heldout_hit_rate_macro": _macro(mh),
        "heldout_hit_rate_unconditional": wilson(sum(r.hit_any for r in anyf), len(anyf)),
        "benign_hits": sum(r.benign_hits for r in rules),
        "iterations_per_passed_rule": _macro([float(r.iterations) for r in rules]),
        "cost_usd": {"mean": _macro(costs), "max": round(max(costs), 4) if costs else None,
                     "unknown": sum(1 for e in scored if e.cost_usd is None)},
        "latency_s": {"median": round(statistics.median(lat), 1) if lat else None,
                      "max": round(max(lat), 1) if lat else None},
    }


def targets(m: dict) -> dict:
    def ok(v, t, ge=True):
        return None if v is None else (v >= t if ge else v <= t)
    return {
        "precision >= 0.8": ok(m["precision"]["p"], TARGETS["precision"]),
        "recall >= 0.7": ok(m["recall"]["p"], TARGETS["recall"]),
        "held-out hit rate >= 0.6": ok(m["heldout_hit_rate"]["p"], TARGETS["heldout_hit_rate"]),
        "cost <= USD 1.00 per report (max)": ok(m["cost_usd"]["max"], TARGETS["cost_usd_max"], ge=False),
        "report to PR < 15 min (max)": ok(m["latency_s"]["max"], TARGETS["latency_s_max"], ge=False),
    }


# --- running one entry (AC-7) ---------------------------------------------------------

def _rule_query(wt: Path, rule_rel: str) -> str | None:
    from ..convert import CONFIG_PATH, convert_all, load_config

    conv = convert_all([wt / rule_rel], load_config(wt / CONFIG_PATH), wt)
    q = [c.query for c in conv if c.target == "sqlite" and c.query and not c.error]
    return q[0].strip() if q else None


def _remove_worktree(root: Path, ws) -> None:
    subprocess.run(["git", "-C", str(root), "worktree", "remove", "--force", str(ws.path)], capture_output=True,
                   check=False)
    subprocess.run(["git", "-C", str(root), "branch", "-D", ws.branch], capture_output=True, check=False)


def _run_trace(root: Path, run_id: str) -> tuple[float | None, list[str]]:
    """(total cost, served models) from the run's trace records; unknown cost is None."""
    from .extract import agent_dir

    p = agent_dir(root) / "traces" / f"{run_id}.jsonl"
    try:
        recs = [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines() if x.strip()]
    except (OSError, ValueError):
        return None, []
    mine = [r for r in recs if isinstance(r, dict) and r.get("run_id") == run_id]
    served = sorted({str((r.get("model") or {}).get("served")) for r in mine
                     if isinstance(r.get("model"), dict) and (r.get("model") or {}).get("served")})
    costs = [r.get("cost_usd") for r in mine]
    if any(not isinstance(c, (int, float)) or isinstance(c, bool) for c in costs):
        return None, served
    return round(float(sum(costs)), 6), served


@dataclass
class Context:
    root: Path
    client: object
    active: frozenset[str]
    scope: set[str]
    plan_inputs: tuple          # (levels, tactics, supported)
    heldout: callable           # () -> {technique: [(name, events)]}
    load_report: callable       # url -> Report
    model: str
    effort: str
    budget: float
    max_rules: int
    max_iterations: int
    forbidden: tuple = ()


def run_entry(entry: dict, ctx: Context) -> EntryScore:
    from . import author as au
    from . import extract as ex
    from . import plan as pl
    from .workspace import Workspace

    es = EntryScore(entry["id"], entry["url"], "scored",
                    labels=sorted(evalset.labels(entry, ctx.scope, False)),
                    extra_labels=sorted(evalset.labels(entry, ctx.scope, True) - evalset.labels(entry, ctx.scope, False)))
    try:
        report = ctx.load_report(entry["url"])
    except Exception as e:  # noqa: BLE001 (any load failure excludes the entry, reported)
        es.status, es.errors = "unavailable", [str(e)[:200]]
        return es
    if entry.get("sha256") and report.sha256 != entry["sha256"]:
        es.status, es.errors = "changed", ["report text changed since it was pinned"]
        return es
    run_id = uuid.uuid4().hex
    t0 = time.monotonic()
    ws = None
    try:
        with guard(*ctx.forbidden):
            try:
                outcome = ex.run(report, ctx.client, ctx.root, ctx.active, model=ctx.model, effort=ctx.effort,
                                 budget=ctx.budget, run_id=run_id)
            except ex.RunFailed as e:
                ex.write_trace(ctx.root, e.trace)
                es.status, es.errors = "failed", [str(e)[:200]]
                es.latency_s = round(time.monotonic() - t0, 2)
                es.cost_usd, es.served = _run_trace(ctx.root, run_id)
                return es
            ex.write_trace(ctx.root, outcome.trace)
            extraction = outcome.extraction
            ids = {t for b in extraction.get("behaviors") or [] for t in b.get("attack") or []}
            es.extracted, es.out_of_scope, es.unscored_parents = split_extracted(ids, ctx.scope)
            levels, tactics, supported = ctx.plan_inputs
            planned = pl.plan(extraction, levels, tactics, supported, ctx.max_rules)
            results = []
            if planned["planned"]:
                ws = Workspace.create(ctx.root, run_id)
                results, _, _ = au.run(extraction, planned, ws, ctx.client, ctx.root, ctx.active, run_id,
                                       budget=ctx.budget, model=ctx.model, effort=ctx.effort,
                                       max_iterations=ctx.max_iterations,
                                       emit=lambda rec: ex.write_trace(ctx.root, rec))
        es.latency_s = round(time.monotonic() - t0, 2)
        es.cost_usd, es.served = _run_trace(ctx.root, run_id)
        passed = [r for r in results if r.status == "passed"]
        if passed:
            # AC-6: held-out data is loaded only now, after extract and author are done.
            heldout = ctx.heldout()
            es.rules = [score_rule(ws.path, r, heldout) for r in passed]
        es.errors = [f"{r.technique}: {r.status}" for r in results if r.status != "passed"]
    finally:
        if ws is not None:
            _remove_worktree(ctx.root, ws)
    return es


def score_rule(wt: Path, r, heldout: dict) -> RuleScore:
    import yaml

    from ..cases import BENIGN_DIR
    from ..fixtures import load_jsonl
    from ..testing import run_query

    rule_rel = next(f for f in r.files if f.startswith("rules/"))
    rule = yaml.safe_load((wt / rule_rel).read_text(encoding="utf-8"))
    ls = {k: v for k, v in (rule.get("logsource") or {}).items() if k in ("product", "category", "service")}
    rs = RuleScore(rule_rel, r.technique, r.log_source, r.iterations)
    q = _rule_query(wt, rule_rel)
    # A rule that does not convert still counts in both denominators, with 0 hits.
    for _name, events in heldout.get(r.technique, []):
        rs.any_fixtures += 1
        hits = run_query(q, events) if q is not None else 0
        rs.hit_any = rs.hit_any or hits > 0
        if applicable(events, ls):
            rs.applicable += 1
            rs.hit_applicable = rs.hit_applicable or hits > 0
    for b in sorted((wt / BENIGN_DIR).glob("*.jsonl")) if q is not None else []:
        rs.benign_hits += run_query(q, load_jsonl(b))
    return rs


# --- report (AC-9) ---------------------------------------------------------------------

def build_report(set_dir: Path, data: dict, entries: list[EntryScore], ctx: Context, *, served: set[str],
                 prompt_versions: dict, commit: str, incomplete: bool, cassettes: bool) -> dict:
    by_status: dict[str, int] = {}
    for e in entries:
        by_status[e.status] = by_status.get(e.status, 0) + 1
    m = aggregate(entries, with_extra=False)
    mx = aggregate(entries, with_extra=True)
    return {
        "schema": 1, "generated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "incomplete": incomplete, "cassettes": cassettes, "set": {"path": set_dir.as_posix(), "sha256": evalset.set_hash(set_dir),
                                          "attack_version": data["attack_version"], "entries": len(entries),
                                          "by_status": by_status},
        "model": {"requested": ctx.model, "served": sorted(served)}, "prompt_versions": prompt_versions,
        "commit": commit, "scope": sorted(ctx.scope), "budget_per_report_usd": ctx.budget,
        "metrics": m, "metrics_with_maintainer_labels": mx, "targets": targets(m),
        "entries": [asdict(e) for e in entries],
        "limitations": ["ATT&CK labels are incomplete: precision is a lower bound.",
                        "Small sample: see n and intervals.",
                        "Training contamination: public reports may be in the model's training data.",
                        ("Correlated trials: labels within a report are not independent; micro intervals are "
                         "optimistic, so the macro average is shown too."),
                        "Selection bias: ATT&CK-cited reports skew toward well-known groups.",
                        "Held-out hit rate is a proxy for generalization, not for false positives in production.",
                        ("Held-out files whose events do not match a rule's logsource (for example 4688 data against a "
                         "process_creation category rule) count only toward the unconditional hit rate.")],
    }


def _fmt(w: dict) -> str:
    if w["p"] is None:
        return f"n/a (0 of {w['n']})"
    return f"{w['p']:.2f} [{w['lo']:.2f}, {w['hi']:.2f}] ({w['k']}/{w['n']})"


def render_md(rep: dict) -> str:
    from .publish import fence

    m, mx = rep["metrics"], rep["metrics_with_maintainer_labels"]
    lines = [f"# Agent eval: {rep['set']['path']}", "",
             (f"{'**Incomplete run.** ' if rep['incomplete'] else ''}Generated {rep['generated_at']}, commit "
              f"`{rep['commit'][:12]}`, model `{rep['model']['requested']}` (served: "
              f"{', '.join(f'`{s}`' for s in rep['model']['served']) or 'none'}), "
              f"ATT&CK {rep['set']['attack_version']}."),
             (f"Set hash `{rep['set']['sha256'][:16]}`; entries by status: "
              + ", ".join(f"{k} {v}" for k, v in sorted(rep["set"]["by_status"].items())) + "."), "",
             "Proportions are point estimate [Wilson 95% interval] (k/n).", "",
             "| Metric | ATT&CK labels | With maintainer labels | Macro (per report) |", "|---|---|---|---|",
             f"| Extraction precision | {_fmt(m['precision'])} | {_fmt(mx['precision'])} | {m['precision_macro']} |",
             f"| Extraction recall | {_fmt(m['recall'])} | {_fmt(mx['recall'])} | {m['recall_macro']} |",
             f"| PR rate | {_fmt(m['pr_rate'])} | | |",
             f"| Held-out TP hit rate (applicable) | {_fmt(m['heldout_hit_rate'])} | | {m['heldout_hit_rate_macro']} |",
             f"| Held-out TP hit rate (unconditional) | {_fmt(m['heldout_hit_rate_unconditional'])} | | |",
             f"| Benign-baseline hits | {m['benign_hits']} | | |",
             f"| Iterations per passed rule | {m['iterations_per_passed_rule']} | | |",
             f"| Cost per report (USD) | mean {m['cost_usd']['mean']}, max {m['cost_usd']['max']} | | |",
             f"| Latency per report (s) | median {m['latency_s']['median']}, max {m['latency_s']['max']} | | |",
             "", "## Targets (DESIGN.md §8.4)", "", "| Target | Met |", "|---|---|"]
    lines += [f"| {k} | {'n/a' if v is None else ('yes' if v else 'no')} |" for k, v in rep["targets"].items()]
    lines += ["", "## Entries", "", "| Entry | Status | Labels | Extracted (in scope) | Rules passed | Cost |",
              "|---|---|---|---|---|---|"]
    for e in rep["entries"]:
        lines.append(f"| `{e['id']}` | {e['status']} | {', '.join(e['labels'])} | {', '.join(e['extracted'])} | "
                     f"{len(e['rules'])} | {e['cost_usd']} |")
    oos = sorted({t for e in rep["entries"] for t in e["out_of_scope"]})
    if oos:
        lines += ["", "Out-of-scope technique IDs extracted (not scored):", "", fence(", ".join(oos))]
    lines += ["", "## Limitations", ""] + [f"- {x}" for x in rep["limitations"]]
    return "\n".join(lines) + "\n"
