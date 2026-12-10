"""DF050 promotion check (spec 009 AC-10, FR-018, D-17).

A rule at status `test` or `stable` must be at spec 008 coverage level
`validated`, computed from the fast-tier results in the same job's report.
Stateless: it runs on every lint, so a promoted rule that later loses its
evidence fails too. A missing or invalid report fails closed.
"""

from __future__ import annotations

from pathlib import Path

from . import Finding, RuleFile

PROMOTED = frozenset({"test", "stable"})


def _reason(root: Path, rule_id: str, cases, status: dict) -> str:
    from ..coverage import case_fixtures, fixture_validates

    mine = [c for c in cases if c.rule_id == rule_id]
    bad = [c.name for c in mine if status.get((c.rule_id, c.name)) != "pass"]
    if bad:
        return f"case(s) not passing in the report: {', '.join(sorted(bad))}"
    tps = [c for c in mine if c.kind == "true_positive"]
    if not tps:
        return "no true_positive case"
    if not any(all(fixture_validates(root, fx) for fx in case_fixtures(c)) for c in tps):
        return "true_positive cases use only synthetic or pointer fixtures"
    return "rule has no ATT&CK technique tag"


def promotion_findings(rule_files: list[RuleFile], root: Path, report: Path) -> list[Finding]:
    from ..cases import load_cases
    from ..coverage import TAG_RE, CoverageError, Rule, load_results, rule_level

    promoted = [rf for rf in rule_files if isinstance(rf.data, dict) and str(rf.data.get("status")) in PROMOTED]
    if not promoted:
        return []
    try:
        results = load_results(report)
    except CoverageError as e:
        return [Finding(rf.rel, "DF050", "status", f"promotion needs a valid test report ({e})") for rf in promoted]
    status = {(r["rule_id"], r["case"]): r["status"] for r in results if r.get("tier", "sqlite") == "sqlite"}
    cases, _ = load_cases(root)
    out = []
    for rf in promoted:
        d = rf.data
        techs = tuple(sorted({m.group(1).upper() for t in d.get("tags") or [] if (m := TAG_RE.match(str(t)))}))
        rule = Rule(str(d.get("id")), rf.rel, str(d.get("title", "")), str(d.get("status")), techs)
        if rule_level(root, rule, cases, status) < 3:
            out.append(Finding(rf.rel, "DF050", "status",
                               f"status {rule.status} needs coverage level validated: "
                               f"{_reason(root, rule.rule_id, cases, status)}"))
    return out
