"""Code-only planning (spec 011 AC-1 to AC-3, D-22).

A behavior is planned when its log source is supported, one of its techniques is below
`tested`, a supported tactic directory exists for it, and no earlier planned behavior
targets the same (technique, log source). No model is called here.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..lint import TACTIC_DIRS

TESTED = 2


@dataclass(frozen=True)
class Target:
    index: int           # position in the extraction's behaviors list
    technique: str
    log_source: str      # vocabulary form, for example windows/process_creation
    tactic: str          # ATT&CK shortname, for example credential-access
    tactic_dir: str      # rules/... directory lint maps to that tactic
    confidence: float


def tactic_dir(tactics: list[str]) -> tuple[str, str] | None:
    """First tactic, in kill-chain order, that has a rules directory (AC-7)."""
    by_tag = {tag.removeprefix("attack."): d for d, tag in TACTIC_DIRS.items()}
    for t in tactics:
        if t in by_tag:
            return t, by_tag[t]
    return None


def plan(extraction: dict, levels: dict[str, tuple[int, list[str]]], tactics: dict[str, list[str]],
         supported: set[str], max_rules: int = 3) -> dict:
    """Return {"planned": [Target as dict], "skipped": [{"index", "reason", "detail"}]}, deterministic."""
    candidates: list[Target] = []
    skipped: list[dict] = []
    behaviors = extraction.get("behaviors") or []
    for i, b in enumerate(behaviors):
        sources = [s for s in b.get("log_sources") or [] if s in supported]
        if not b.get("detectable_with_current_sources") or not sources:
            skipped.append({"index": i, "reason": "not_detectable", "detail": "no supported log source"})
            continue
        gaps = [t for t in b.get("attack") or [] if levels.get(t, (0, []))[0] < TESTED]
        if not gaps:
            rules = sorted({r for t in b.get("attack") or [] for r in levels.get(t, (0, []))[1]})
            skipped.append({"index": i, "reason": "already_tested", "detail": ", ".join(rules)})
            continue
        target = None
        for t in gaps:
            td = tactic_dir(tactics.get(t, []))
            if td is not None:
                target = Target(i, t, sources[0], td[0], td[1], float(b.get("confidence", 0)))
                break
        if target is None:
            skipped.append({"index": i, "reason": "not_detectable",
                            "detail": "no rules directory for the technique's tactics"})
            continue
        candidates.append(target)
    candidates.sort(key=lambda t: (-t.confidence, t.technique, t.index))
    planned: list[Target] = []
    seen: set[tuple[str, str]] = set()
    for t in candidates:
        key = (t.technique, t.log_source)
        if key in seen:
            skipped.append({"index": t.index, "reason": "duplicate", "detail": f"{t.technique} {t.log_source}"})
        elif len(planned) >= max_rules:
            skipped.append({"index": t.index, "reason": "over_cap", "detail": f"--max-rules {max_rules}"})
        else:
            seen.add(key)
            planned.append(t)
    skipped.sort(key=lambda s: s["index"])
    return {"planned": [t.__dict__ for t in planned], "skipped": skipped}
