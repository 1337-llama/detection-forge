"""`forge` command line. Exit codes: 0 ok, 1 check failures, 2 usage/config error."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import click

from .attack import DEFAULT_LOCK, AttackDataError, AttackLock, load_techniques
from .lint import LintContext, collect_rule_files, format_findings, run_lint

SCHEMA_PATH = Path(__file__).parent / "data" / "sigma-detection-rule-schema.json"


@click.group()
@click.version_option(package_name="detection-forge")
def main() -> None:
    """Detection Forge: detection-as-code tooling."""


@main.command()
@click.argument("paths", nargs=-1, type=click.Path(exists=True, path_type=Path))
@click.option("--format", "fmt", type=click.Choice(["text", "json"]), default="text")
@click.option("--root", type=click.Path(file_okay=False, path_type=Path), default=Path("."),
              help="Repository root (for relative paths and the ATT&CK cache).")
@click.option("--attack-lock", type=click.Path(dir_okay=False, path_type=Path),
              default=DEFAULT_LOCK, help="ATT&CK lock file.")
@click.option("--promotion-report", type=click.Path(dir_okay=False, path_type=Path), default=None,
              help="forge test --json-out file from the same commit; enables the DF050 promotion check.")
def lint(paths: tuple[Path, ...], fmt: str, root: Path, attack_lock: Path, promotion_report: Path | None) -> None:
    """Validate Sigma rules (default: rules/)."""
    try:
        techniques = load_techniques(AttackLock.load(attack_lock), root)
    except (AttackDataError, OSError, KeyError, ValueError) as e:
        click.echo(f"error: {e}", err=True)
        sys.exit(2)
    ctx = LintContext(
        root=root,
        schema=json.loads(SCHEMA_PATH.read_text(encoding="utf-8")),
        techniques=techniques,
    )
    targets = list(paths) or [root / "rules"]
    rule_files = collect_rule_files(targets, root)
    findings = run_lint(rule_files, ctx)
    if promotion_report is not None:
        from .lint.promotion import promotion_findings

        findings = sorted(set(findings) | set(promotion_findings(rule_files, root, promotion_report)))
    out = format_findings(findings, fmt)
    if fmt == "json" or findings:
        click.echo(out, nl=False)
    sys.exit(1 if findings else 0)


@main.command()
@click.argument("paths", nargs=-1, type=click.Path(exists=True, path_type=Path))
@click.option("--backend", "target", default=None, help="Convert only this target.")
@click.option("--rule", "rule_id", default=None, help="Convert only the rule with this id.")
@click.option("--root", type=click.Path(file_okay=False, path_type=Path), default=Path("."))
@click.option("--config", type=click.Path(dir_okay=False, path_type=Path), default=None,
              help="Conversion config (default: pipelines/forge.yml under --root).")
@click.option("--no-cache", is_flag=True, help="Ignore cached conversions.")
def convert(paths, target, rule_id, root, config, no_cache) -> None:
    """Convert rules with every configured backend (default: rules/)."""
    from .convert import (
        CONFIG_PATH,
        ConfigError,
        convert_all,
        load_config,
        write_outputs,
    )

    try:
        targets = load_config(config or root / CONFIG_PATH)
    except ConfigError as e:
        click.echo(f"error: {e}", err=True)
        sys.exit(2)
    if target and target not in {t.name for t in targets}:
        click.echo(f"error: unknown target '{target}'", err=True)
        sys.exit(2)
    results = convert_all(list(paths) or [root / "rules"], targets, root, target, rule_id,
                          use_cache=not no_cache)
    manifest = write_outputs(results, root, clean=not (paths or target or rule_id))
    failed = [c for c in results if c.error]
    for c in failed:
        click.echo(f"{c.file}: [{c.target}] {c.error}", err=True)
    hits = sum(c.cached for c in results)
    click.echo(f"converted {len(results) - len(failed)}/{len(results)} "
               f"({hits} from cache); manifest: {manifest.relative_to(root) if manifest.is_relative_to(root) else manifest}")
    sys.exit(1 if failed else 0)


@main.command("test")
@click.option("--root", type=click.Path(file_okay=False, path_type=Path), default=Path("."))
@click.option("--rule", "rule_id", default=None)
@click.option("--junit", "junit_path", type=click.Path(dir_okay=False, path_type=Path), default=None)
@click.option("--json-out", type=click.Path(dir_okay=False, path_type=Path), default=None,
              help="Write results as JSON (used by forge summarize).")
@click.option("--require-coverage", is_flag=True, help="Also fail on FR-005 coverage gaps.")
@click.option("--backend", type=click.Choice(["sqlite", "elastic"]), default="sqlite",
              help="Tier to run: sqlite (fast, default) or elastic (spec 007).")
@click.option("--differential", is_flag=True, help="Run both tiers and fail on any disagreement (FR-019).")
@click.option("--es-url", envvar="FORGE_ES_URL", default="http://localhost:9200", show_default=True)
@click.option("--es-timeout", type=float, default=120.0, show_default=True,
              help="Seconds to wait for cluster health.")
def test_cmd(root, rule_id, junit_path, json_out, require_coverage, backend, differential, es_url,
             es_timeout) -> None:
    """Run TP/TN cases. Exit 0 pass, 1 failures, 2 configuration error, 3 backend unavailable."""
    from dataclasses import asdict

    from .backend_es import (
        BackendError,
        BackendUnavailable,
        ESClient,
        NotDedicated,
        load_template,
    )
    from .cases import check_integrity, coverage_gaps
    from .convert import ConfigError
    from .junit import to_junit
    from .testing import differential as diff_results
    from .testing import load, run_cases, target_queries

    cases_, errors = load(root, rule_id)
    errors += check_integrity(root, cases_)
    tiers = ["sqlite", "elastic"] if differential else [backend]
    results = []
    try:
        per_tier = {}
        for tier in tiers:
            target = "sqlite" if tier == "sqlite" else "esql"
            queries = target_queries(root, target, rule_id)
            if tier == "sqlite":
                per_tier[tier] = run_cases(root, queries, cases_)
            else:
                client = ESClient(es_url)
                client.wait_healthy(es_timeout)
                client.check_dedicated()  # refuse a shared cluster before deleting anything
                client.cleanup_own()
                client.put_template(load_template(root))
                try:
                    per_tier[tier] = run_cases(root, queries, cases_, runner=client.count_hits, tier="elastic")
                finally:
                    client.delete_template()
            results += per_tier[tier]
        if differential:
            results += diff_results(per_tier["sqlite"], per_tier["elastic"])
    except (ConfigError, NotDedicated, BackendError, OSError, ValueError) as e:
        click.echo(f"error: {e}", err=True)
        sys.exit(2)
    except BackendUnavailable as e:
        click.echo(f"backend unavailable: {e}", err=True)
        sys.exit(3)
    gaps = coverage_gaps(root, cases_) if require_coverage and not rule_id else []
    for r in results:
        if r.status != "pass" or r.known_fp:
            tag = r.status.upper() + (" (known FP)" if r.known_fp else "")
            where = "" if r.tier == "sqlite" else f" [{r.tier}]"
            click.echo(f"{tag}{where}: {r.rule_id}::{r.case}: {r.message}")
    for e in errors + gaps:
        click.echo(f"ERROR: {e}")
    if junit_path:
        junit_path.parent.mkdir(parents=True, exist_ok=True)
        junit_path.write_text(to_junit(results), encoding="utf-8")
    if json_out:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        payload = {"results": [{k: v for k, v in asdict(r).items() if k != "seconds"} for r in results],
                   "errors": errors + gaps}
        json_out.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    passed = sum(r.status == "pass" for r in results)
    click.echo(f"{passed}/{len(results)} cases passed")
    sys.exit(1 if passed != len(results) or errors or gaps else 0)


def _fast_results(root: Path) -> tuple[list, list[dict]]:
    from dataclasses import asdict

    from .testing import load, run_cases, sqlite_queries

    cases_, _ = load(root, None)
    return cases_, [asdict(r) for r in run_cases(root, sqlite_queries(root), cases_)]


@main.command()
@click.option("--root", type=click.Path(file_okay=False, path_type=Path), default=Path("."))
@click.option("--out", type=click.Path(file_okay=False, path_type=Path), default=Path("coverage"))
@click.option("--results", "results_path", type=click.Path(dir_okay=False, path_type=Path), default=None,
              help="forge test --json-out file; without it the fast tier runs here.")
@click.option("--diff", "diff_ref", default=None, help="Git ref to compare levels against.")
@click.option("--attack-lock", type=click.Path(dir_okay=False, path_type=Path), default=DEFAULT_LOCK)
def coverage(root, out, results_path, diff_ref, attack_lock) -> None:
    """Write the ATT&CK layer, summary and diff (spec 008). Exit 0 ok, 2 configuration error."""
    import tempfile

    from . import coverage as cov
    from .attack import load_technique_names
    from .convert import ConfigError
    from .testing import load

    try:
        names = load_technique_names(AttackLock.load(attack_lock), root)
        rules = cov.load_rules(root)
        cov.check_tags(rules, set(names))
        if results_path:
            cases_, _ = load(root, None)
            results = cov.load_results(results_path)
        else:
            cases_, results = _fast_results(root)
        techs = cov.compute(root, rules, cases_, results)
        change = None
        if diff_ref:
            with tempfile.TemporaryDirectory(prefix="forge-base-") as tmp:
                base = Path(tmp)
                cov.extract_base(root, diff_ref, base)
                cov.seed_pointer_cache(root, base)
                base_rules = cov.load_rules(base)
                cov.check_tags(base_rules, set(names))
                base_cases, base_results = _fast_results(base)
                old = cov.compute(base, base_rules, base_cases, base_results)
            change = cov.diff(old, techs, names, diff_ref)
    except (cov.CoverageError, AttackDataError, ConfigError, OSError, ValueError) as e:
        click.echo(f"error: {e}", err=True)
        sys.exit(2)
    titles = {r.rule_id: r.title for r in rules}
    out.mkdir(parents=True, exist_ok=True)
    (out / "layer.json").write_text(cov.dump_json(cov.layer(techs, titles)), encoding="utf-8")
    agent_rules = [r for r in rules if r.status not in cov.UNTESTED_STATUSES and cov.agent_only(root, r, cases_)]
    (out / "agent_only.json").write_text(
        cov.dump_json({"rules": [{"rule_id": r.rule_id, "file": r.file} for r in agent_rules]}), encoding="utf-8")
    (out / "summary.md").write_text(
        cov.summary_md(techs, names, rules, change, {r.rule_id for r in agent_rules}), encoding="utf-8")
    if change is not None:
        (out / "diff.json").write_text(cov.dump_json(change), encoding="utf-8")
    counts = {lvl: sum(t.level == i for t in techs.values()) for i, lvl in enumerate(cov.LEVELS) if i}
    click.echo("coverage: " + ", ".join(f"{n} {lvl}" for lvl, n in counts.items())
               + (f"; {change['gained']} gained, {change['lost']} lost vs {diff_ref}" if change else ""))


@main.command("sabotage-check")
@click.option("--root", type=click.Path(file_okay=False, path_type=Path), default=Path("."),
              help="Tree to check (a git checkout that contains the base commit).")
@click.option("--base", "base_ref", required=True, help="Base ref or SHA to compare against.")
@click.option("--out", type=click.Path(dir_okay=False, path_type=Path), default=Path("build/sabotage.json"))
def sabotage_check(root, base_ref, out) -> None:
    """Flag narrowing rule changes and weaker evidence (spec 009). Exit 0 clean, 1 flagged, 2 error."""
    import tempfile

    from . import sabotage as sb
    from .coverage import CoverageError, extract_base

    try:
        with tempfile.TemporaryDirectory(prefix="forge-sabotage-base-") as tmp:
            sha = extract_base(root, base_ref, Path(tmp))
            report = sb.check(root, Path(tmp), sha, base_ref)
    except (sb.SabotageError, CoverageError, OSError) as e:
        click.echo(f"error: {e}", err=True)
        sys.exit(2)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    for r in report["rules"]:
        for f in r["flags"]:
            click.echo(f"FLAG {f['code']}: {r['file']}: {f['message']}")
    for f in report["repo_flags"]:
        click.echo(f"FLAG {f['code']}: {f['message']}: {', '.join(f['paths'])}")
    click.echo(f"sabotage-check: {'flagged' if report['flagged'] else 'clean'} vs {base_ref}")
    sys.exit(1 if report["flagged"] else 0)


@main.command("sabotage-gate")
@click.option("--report", "report_path", type=click.Path(dir_okay=False, path_type=Path), required=True,
              help="forge sabotage-check report, produced by the base commit's tooling (D-16).")
@click.option("--base-dir", type=click.Path(file_okay=False, path_type=Path), required=True,
              help="Checkout of the base commit; CODEOWNERS, forge-bots.txt and forge-signers.txt are read here.")
@click.option("--repo", required=True, help="owner/name")
@click.option("--pr", "pr_number", type=int, required=True)
@click.option("--head-sha", required=True)
@click.option("--out", type=click.Path(dir_okay=False, path_type=Path), default=None,
              help="Optional JSON result (path taken, signer or reviewer, reasons).")
def sabotage_gate(report_path, base_dir, repo, pr_number, head_sha, out) -> None:
    """Block flagged PRs until a CODEOWNER approval or a signed acknowledgement commit
    on the head (spec 009 AC-7, D-15). Exit 0 pass, 1 blocked, 2 error (fails closed)."""
    from . import gate

    try:
        report = json.loads(report_path.read_text(encoding="utf-8"))
        if not isinstance(report, dict) or not isinstance(report.get("flagged"), bool):
            raise gate.GateError(f"{report_path} is not a sabotage-check report")
        trust = gate.Trust.from_base(base_dir)
        result = gate.evaluate(report["flagged"], gate.GitHubApi(), repo, pr_number, head_sha, trust)
    except (gate.GateError, OSError, ValueError) as e:
        click.echo(f"sabotage-gate: error: {e}", err=True)
        sys.exit(2)
    click.echo(result.message())
    if out is not None:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps({"passed": result.passed, "path": result.path, "detail": result.detail,
                                   "reasons": result.reasons}, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    sys.exit(0 if result.passed else 1)


@main.command()
@click.option("--commit", required=True, help="Commit SHA the results belong to.")
@click.option("--lint-json", type=click.Path(path_type=Path), default=Path("build/lint.json"))
@click.option("--manifest", type=click.Path(path_type=Path), default=Path("build/queries/manifest.json"))
@click.option("--tests-json", type=click.Path(path_type=Path), default=Path("build/tests.json"))
@click.option("--coverage-dir", type=click.Path(path_type=Path), default=None,
              help="forge coverage output directory (spec 008).")
@click.option("--sabotage-json", type=click.Path(path_type=Path), default=None,
              help="forge sabotage-check report (spec 009).")
@click.option("--out", type=click.Path(path_type=Path), default=Path("build/summary.json"))
def summarize(commit, lint_json, manifest, tests_json, coverage_dir, sabotage_json, out) -> None:
    """Write build/summary.json from lint and convert results (spec 003)."""
    from .report import summarize as build

    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(build(commit, lint_json, manifest, tests_json, coverage_dir, sabotage_json), indent=2, sort_keys=True) + "\n")
    click.echo(f"wrote {out}")


@main.command()
@click.argument("artifact", type=click.Path(path_type=Path))
@click.option("--out", type=click.Path(path_type=Path), required=True)
def report(artifact, out) -> None:
    """Render an (untrusted) summary.json artifact as a PR comment. Always exits 0."""
    from .report import load_artifact, render

    data, problem = load_artifact(artifact)
    out.write_text(render(data, problem), encoding="utf-8")


@main.group()
def ci() -> None:
    """Helpers for the workflow_run comment job."""


@ci.command("resolve-pr")
@click.option("--event", "event_path", type=click.Path(exists=True, path_type=Path), required=True)
@click.option("--pulls", type=click.Path(exists=True, path_type=Path), required=True)
@click.option("--summary", type=click.Path(path_type=Path), default=None)
def resolve_pr_cmd(event_path, pulls, summary) -> None:
    """Print the PR number to comment on, or nothing."""
    from .report import load_artifact, resolve_pr

    # Check the commit only when the artifact is valid; an invalid artifact
    # still gets a "results unavailable" comment on the matching PR.
    data = load_artifact(summary)[0] if summary is not None else None
    event = json.loads(event_path.read_text(encoding="utf-8"))
    number = resolve_pr(event, json.loads(pulls.read_text(encoding="utf-8")), data)
    if number is not None:
        click.echo(number)


@ci.command("find-comment")
@click.option("--comments", type=click.Path(exists=True, path_type=Path), required=True)
def find_comment_cmd(comments) -> None:
    """Print the id of our earlier summary comment, or nothing."""
    from .report import find_comment

    cid = find_comment(json.loads(comments.read_text(encoding="utf-8")))
    if cid is not None:
        click.echo(cid)


@main.group()
def fixtures() -> None:
    """Import and fetch fixtures (spec 004)."""


@fixtures.command("import")
@click.option("--source", type=click.Choice(["attack-data-xml"]), required=True)
@click.argument("src", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--out", type=click.Path(dir_okay=False, path_type=Path), required=True)
@click.option("--where", "wheres", multiple=True, help="Field=value or Field~substring (case-insensitive).")
@click.option("--exclude", "excludes", multiple=True,
              help="Drop events matching Field=value or Field~substring (repeatable, any match drops).")
@click.option("--every", type=int, default=1, help="Keep every Nth event after filtering (sampling).")
@click.option("--limit", type=int, default=None)
@click.option("--origin", required=True, help="Dataset and file the events come from.")
@click.option("--url", default=None)
@click.option("--license", "license_id", required=True, help="SPDX license id of the source dataset.")
@click.option("--benign-reason", default=None, help="Why these events are benign (baseline fixtures).")
def fixtures_import(source, src, out, wheres, excludes, every, limit, origin, url, license_id,
                    benign_reason) -> None:
    """Import events from a public dataset file into a JSONL fixture plus sidecar."""
    from .fixtures import FixtureError, Where, import_attack_data

    if not out.name.endswith(".jsonl"):
        click.echo("error: --out must end in .jsonl", err=True)
        sys.exit(2)
    try:
        n = import_attack_data(src, out, [Where.parse(w) for w in wheres], limit, origin, url,
                               license_id, benign_reason=benign_reason,
                               exclude=[Where.parse(x) for x in excludes], every=every)
    except FixtureError as e:
        click.echo(f"error: {e}", err=True)
        sys.exit(1)
    click.echo(f"wrote {n} events to {out}")


@fixtures.command("fetch")
@click.option("--root", type=click.Path(file_okay=False, path_type=Path), default=Path("."))
def fixtures_fetch(root) -> None:
    """Download fetch-on-demand pointers into .cache/fixtures and verify hashes."""
    from .fixtures import fetch_pointers

    errors = fetch_pointers(root)
    for e in errors:
        click.echo(f"error: {e}", err=True)
    sys.exit(1 if errors else 0)


@main.group()
def cases() -> None:
    """Check test cases and fixtures (spec 004)."""


@cases.command("check")
@click.option("--root", type=click.Path(file_okay=False, path_type=Path), default=Path("."))
@click.option("--require-coverage", is_flag=True, help="Fail on FR-005 coverage gaps.")
def cases_check(root, require_coverage) -> None:
    """Validate case files, fixtures, sidecars and FR-005 coverage."""
    from .cases import check_integrity, coverage_gaps, load_cases

    loaded, errors = load_cases(root)
    errors += check_integrity(root, loaded)
    gaps = coverage_gaps(root, loaded)
    for e in errors:
        click.echo(f"error: {e}")
    for g in gaps:
        click.echo(f"{'error' if require_coverage else 'warning'}: {g}")
    click.echo(f"{len(loaded)} cases, {len(errors)} errors, {len(gaps)} coverage gaps")
    sys.exit(1 if errors or (require_coverage and gaps) else 0)


@main.group()
def agent() -> None:
    """Agent pipeline (ADR-0004). Model output is a proposal; CI decides pass/fail."""


@agent.command("extract")
@click.option("--report", "report_spec", required=True, help="Report file, or an https:// URL.")
@click.option("--out", type=click.Path(dir_okay=False, path_type=Path), default=Path("build/extraction.json"))
@click.option("--root", type=click.Path(file_okay=False, path_type=Path), default=Path("."))
@click.option("--model", default="claude-sonnet-5-5", show_default=True)
@click.option("--effort", type=click.Choice(["low", "medium", "high", "xhigh", "max"]), default="high",
              show_default=True)
@click.option("--budget", type=float, default=1.0, show_default=True, help="USD; worst case checked before the call.")
@click.option("--cassettes", type=click.Path(file_okay=False, path_type=Path), default=None,
              help="Replay recorded responses from this directory (no API calls).")
@click.option("--record", is_flag=True, help="With --cassettes: call the API for missing cassettes and save them.")
@click.option("--attack-lock", type=click.Path(dir_okay=False, path_type=Path), default=DEFAULT_LOCK)
@click.option("--run-id", default=None, hidden=True, help="Use this run id (set by `forge agent run`).")
def agent_extract(report_spec, out, root, model, effort, budget, cassettes, record, attack_lock, run_id) -> None:
    """Extract behaviors from a threat report (spec 010). Exit 0 kept >= 1, 1 none or failed run,
    2 refused input or configuration, 3 API unavailable."""
    from .agent import extract as ex
    from .agent.model import (
        AnthropicClient,
        CassetteClient,
        CassetteMissing,
        ModelError,
    )
    from .agent.report import ReportError, load

    if record and cassettes is None:
        raise click.UsageError("--record needs --cassettes")
    try:
        active = load_techniques(AttackLock.load(attack_lock), root)
        report = load(report_spec)
        if cassettes is not None:
            client = CassetteClient(cassettes, AnthropicClient() if record else None)
        else:
            client = AnthropicClient()
        if run_id is not None and not re.fullmatch(r"[0-9a-f]{8,64}", run_id):
            raise ex.ExtractError("run id must be lowercase hex")
        outcome = ex.run(report, client, root, active, model=model, effort=effort, budget=budget, run_id=run_id)
    except ex.RunFailed as e:
        ex.write_trace(root, e.trace)
        click.echo(f"run failed: {e}", err=True)
        sys.exit(1)
    except (ReportError, ex.ExtractError, AttackDataError, CassetteMissing, OSError, UnicodeDecodeError) as e:
        click.echo(f"error: {e}", err=True)
        sys.exit(2)
    except ModelError as e:
        click.echo(f"model unavailable: {e}", err=True)
        sys.exit(3)
    ex.write_trace(root, outcome.trace)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(outcome.extraction, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    e = outcome.extraction
    click.echo(f"extract: {e['kept']} kept, {len(e['dropped'])} dropped ({e['model']}); wrote {out}; "
               f"run id {outcome.trace['run_id']}")
    sys.exit(0 if e["kept"] else 1)


@agent.command("author")
@click.option("--extraction", type=click.Path(dir_okay=False, path_type=Path), default=Path("build/extraction.json"),
              show_default=True)
@click.option("--run-id", required=True, help="Run id printed by `forge agent extract` (joins the budget).")
@click.option("--out", type=click.Path(dir_okay=False, path_type=Path), default=Path("build/authoring.json"))
@click.option("--root", type=click.Path(file_okay=False, path_type=Path), default=Path("."))
@click.option("--model", default="claude-sonnet-5-5", show_default=True)
@click.option("--effort", type=click.Choice(["low", "medium", "high", "xhigh", "max"]), default="high",
              show_default=True)
@click.option("--budget", type=float, default=1.0, show_default=True, help="USD for the whole run, extraction included.")
@click.option("--max-rules", type=click.IntRange(1, 10), default=3, show_default=True)
@click.option("--max-iterations", type=click.IntRange(1, 10), default=5, show_default=True)
@click.option("--cassettes", type=click.Path(file_okay=False, path_type=Path), default=None,
              help="Replay recorded responses from this directory (no API calls).")
@click.option("--record", is_flag=True, help="With --cassettes: call the API for missing cassettes and save them.")
@click.option("--attack-lock", type=click.Path(dir_okay=False, path_type=Path), default=DEFAULT_LOCK)
def agent_author(extraction, run_id, out, root, model, effort, budget, max_rules, max_iterations, cassettes, record,
                 attack_lock) -> None:
    """Plan gaps in code and draft rules for them (spec 011). Exit 0 at least one rule passed,
    1 none, 2 configuration or guard error, 3 API unavailable."""
    from .agent import author as au
    from .agent import plan as pl
    from .agent.extract import ExtractError, supported_log_sources, write_trace
    from .agent.model import AnthropicClient, CassetteClient, CassetteMissing, ModelError
    from .agent.workspace import Workspace, WorkspaceAbort
    from .attack import load_technique_tactics
    from . import coverage as cov

    if record and cassettes is None:
        raise click.UsageError("--record needs --cassettes")
    try:
        data = json.loads(extraction.read_text(encoding="utf-8"))
        lock = AttackLock.load(attack_lock)
        active = load_techniques(lock, root)
        tactics = load_technique_tactics(lock, root)
        rules = cov.load_rules(root)
        cases_, results = _fast_results(root)
        techs = cov.compute(root, rules, cases_, results)
        levels = {t: (v.level, [r for r, _, _ in v.rules]) for t, v in techs.items()}
        planned = pl.plan(data, levels, tactics, supported_log_sources(), max_rules)
        doc = {"run_id": run_id, "model": model, "prompt_version": au.PROMPT_VERSION, "worktree": None,
               "branch": None, "plan": planned, "results": [], "cost_usd": 0.0, "budget_usd": budget}
        if planned["planned"]:
            au.spent_on_extraction(root, run_id)  # AC-13: fail closed before creating anything
            if cassettes is not None:
                client = CassetteClient(cassettes, AnthropicClient() if record else None)
            else:
                client = AnthropicClient()
            ws = Workspace.create(root, run_id)
            doc["worktree"], doc["branch"] = str(ws.path), ws.branch
            res, _trace, spent = au.run(data, planned, ws, client, root, active, run_id, budget=budget,
                                        model=model, effort=effort, max_iterations=max_iterations,
                                        emit=lambda rec: write_trace(root, rec))
            doc["results"] = [r.__dict__ | {"cost_usd": None if r.cost_usd == float("inf") else r.cost_usd}
                              for r in res]
            doc["cost_usd"] = None if any(r.cost_usd == float("inf") for r in res) else spent
        else:
            write_trace(root, {"run_id": run_id, "step": "plan", "model": None, "input_tokens": 0,
                               "output_tokens": 0, "cost_usd": 0.0, "tool_calls": [], "errors": [],
                               "outputs": {"planned": 0, "skipped": len(planned["skipped"])}})
    except (WorkspaceAbort, ExtractError, AttackDataError, CassetteMissing, cov.CoverageError, OSError,
            ValueError) as e:
        click.echo(f"error: {e}", err=True)
        sys.exit(2)
    except ModelError as e:
        click.echo(f"model unavailable: {e}", err=True)
        sys.exit(3)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    passed = [r for r in doc["results"] if r["status"] == "passed"]
    click.echo(f"author: {len(planned['planned'])} planned, {len(planned['skipped'])} skipped, "
               f"{len(passed)} passed; wrote {out}" + (f"; worktree {doc['worktree']}" if doc["worktree"] else ""))
    sys.exit(0 if passed else 1)



def _origin_repo(root: Path) -> str | None:
    import subprocess

    r = subprocess.run(["git", "-C", str(root), "remote", "get-url", "origin"], capture_output=True, text=True,
                       check=False)
    m = re.search(r"github\.com[:/]([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?$", r.stdout.strip())
    return m.group(1) if m else None


@agent.command("pr")
@click.option("--authoring", type=click.Path(dir_okay=False, path_type=Path), default=Path("build/authoring.json"),
              show_default=True)
@click.option("--extraction", type=click.Path(dir_okay=False, path_type=Path), default=Path("build/extraction.json"),
              show_default=True)
@click.option("--root", type=click.Path(file_okay=False, path_type=Path), default=Path("."))
@click.option("--repo", default=None, help="owner/name; default: the origin remote.")
@click.option("--dry-run", is_flag=True, help="Write the body to build/agent_pr.md; make no GitHub calls.")
def agent_pr(authoring, extraction, root, repo, dry_run) -> None:
    """Open one PR with the passed rules, or one issue if none passed (spec 012). Token from
    FORGE_BOT_TOKEN only. Exit 0 PR opened, 1 issue opened, 2 refused, 3 GitHub unavailable."""
    from .agent import publish as pub
    from .agent.extract import write_trace
    from .agent.github import GitHub, GitHubError, Refused, read_token, redact

    token = ""
    try:
        doc = json.loads(authoring.read_text(encoding="utf-8"))
        ext = json.loads(extraction.read_text(encoding="utf-8"))
        api = None
        repo = repo or _origin_repo(root)
        if not dry_run:
            if not repo or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
                raise Refused("cannot tell the repository; pass --repo owner/name")
            import os

            from .agent.app_token import mint

            # AC-13: with no FORGE_BOT_TOKEN, mint the App's installation token in memory.
            token = read_token() if os.environ.get("FORGE_BOT_TOKEN", "").strip() else mint(repo, root)
            api = GitHub(repo, token)
        out = pub.publish(root, doc, ext, repo=repo or "", api=api, token=token, dry_run=dry_run,
                          emit=lambda rec: write_trace(root, rec))
    except (pub.PublishAbort, Refused, OSError, ValueError, KeyError, TypeError) as e:
        click.echo(f"error: {redact(str(e), token)}", err=True)
        sys.exit(2)
    except GitHubError as e:
        click.echo(f"GitHub unavailable: {redact(str(e), token)}", err=True)
        sys.exit(3)
    if dry_run:
        target = root / "build" / "agent_pr.md"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(out.body, encoding="utf-8")
        click.echo(f"dry run ({out.kind.removeprefix('dry-run-')}): wrote {target}; no GitHub calls")
        sys.exit(0 if out.kind == "dry-run-pr" else 1)
    click.echo(f"{out.kind} #{out.number} opened: {out.url}")
    sys.exit(0 if out.kind == "pr" else 1)


@agent.command("run")
@click.option("--report", "report_spec", required=True, help="Report file, or an https:// URL.")
@click.option("--root", type=click.Path(file_okay=False, path_type=Path), default=Path("."))
@click.option("--model", default="claude-sonnet-5-5", show_default=True)
@click.option("--effort", type=click.Choice(["low", "medium", "high", "xhigh", "max"]), default="high",
              show_default=True)
@click.option("--budget", type=float, default=1.0, show_default=True, help="USD for the whole run.")
@click.option("--max-rules", type=click.IntRange(1, 10), default=3, show_default=True)
@click.option("--repo", default=None, help="owner/name; default: the origin remote.")
@click.option("--dry-run", is_flag=True, help="Stop before GitHub: write build/agent_pr.md instead.")
@click.option("--cassettes", type=click.Path(file_okay=False, path_type=Path), default=None)
def agent_run(report_spec, root, model, effort, budget, max_rules, repo, dry_run, cassettes) -> None:
    """Extract, author and open the PR or issue with one run id and one budget (spec 012 AC-11)."""
    import uuid

    run_id = uuid.uuid4().hex
    work = root / "build" / "agent" / run_id
    ext, auth = work / "extraction.json", work / "authoring.json"
    common = ["--root", str(root), "--model", model, "--effort", effort, "--budget", str(budget)]
    if cassettes is not None:
        common += ["--cassettes", str(cassettes)]

    def step(args: list[str]) -> int:
        try:
            main.main(args, standalone_mode=False)
        except SystemExit as e:
            return int(e.code or 0)
        except click.ClickException as e:
            e.show()
            return 2
        return 0

    click.echo(f"run id {run_id}")
    code = step(["agent", "extract", "--report", report_spec, "--out", str(ext), "--run-id", run_id, *common])
    if code not in (0, 1) or not ext.exists():
        sys.exit(code or 1)  # a failed extraction run stops here; "nothing kept" goes on to the issue
    code = step(["agent", "author", "--extraction", str(ext), "--run-id", run_id, "--out", str(auth),
                 "--max-rules", str(max_rules), *common])
    if code not in (0, 1) or not auth.exists():
        sys.exit(code or 1)
    args = ["agent", "pr", "--authoring", str(auth), "--extraction", str(ext), "--root", str(root)]
    if repo:
        args += ["--repo", repo]
    if dry_run:
        args.append("--dry-run")
    sys.exit(step(args))



@agent.group("eval")
def agent_eval() -> None:
    """Benchmark the agent (spec 013): build-set, pin, fetch-heldout, run."""


@agent_eval.command("build-set")
@click.option("--out", type=click.Path(dir_okay=False, path_type=Path),
              default=Path("agent/eval/benchmarks/v1/set.yml"), show_default=True)
@click.option("--root", type=click.Path(file_okay=False, path_type=Path), default=Path("."))
@click.option("--attack-lock", type=click.Path(dir_okay=False, path_type=Path), default=DEFAULT_LOCK)
def agent_eval_build_set(out, root, attack_lock) -> None:
    """Generate the benchmark set from the pinned ATT&CK bundle (AC-1)."""
    from .agent import evalset
    from .attack import bundle_path

    try:
        lock = AttackLock.load(attack_lock)
        bundle = json.loads(bundle_path(lock, root).read_text(encoding="utf-8"))
    except (AttackDataError, OSError, ValueError) as e:
        click.echo(f"error: {e}", err=True)
        sys.exit(2)
    data = evalset.build(bundle, lock.version)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(evalset.dump(data), encoding="utf-8")
    click.echo(f"build-set: {len(data['entries'])} candidates ranked; pin takes the first "
               f"{data['selection']['size']} that load; wrote {out}")


@agent_eval.command("pin")
@click.option("--set", "set_dir", type=click.Path(file_okay=False, path_type=Path),
              default=Path("agent/eval/benchmarks/v1"), show_default=True)
def agent_eval_pin(set_dir) -> None:
    """Fetch entries in rank order and pin 20 by SHA-256 (AC-2). No report text is stored."""
    from .agent import evalset
    from .agent.report import load

    try:
        data = evalset.pin(evalset.load(set_dir), load)
    except evalset.EvalSetError as e:
        click.echo(f"error: {e}", err=True)
        sys.exit(2)
    (set_dir / "set.yml").write_text(evalset.dump(data), encoding="utf-8")
    counts: dict[str, int] = {}
    for e in data["entries"]:
        counts[e["status"]] = counts.get(e["status"], 0) + 1
    click.echo("pin: " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())))
    sys.exit(0 if counts.get("pinned", 0) >= data["selection"]["size"] else 1)


@agent_eval.command("fetch-heldout")
@click.option("--root", type=click.Path(file_okay=False, path_type=Path), default=Path("."))
def agent_eval_fetch_heldout(root) -> None:
    """Download, verify and import held-out fixtures into the user cache (AC-5)."""
    from .agent import heldout

    try:
        errors = heldout.fetch(root)
    except heldout.HeldoutError as e:
        click.echo(f"error: {e}", err=True)
        sys.exit(2)
    for e in errors:
        click.echo(f"error: {e}", err=True)
    click.echo(f"fetch-heldout: {len(heldout.load_pointers(root)) - len(errors)} ready in {heldout.cache_dir(root)}")
    sys.exit(1 if errors else 0)


@agent_eval.command("run")
@click.option("--set", "set_dir", type=click.Path(file_okay=False, path_type=Path),
              default=Path("agent/eval/benchmarks/v1"), show_default=True)
@click.option("--root", type=click.Path(file_okay=False, path_type=Path), default=Path("."))
@click.option("--model", default="claude-sonnet-5-5", show_default=True)
@click.option("--effort", type=click.Choice(["low", "medium", "high", "xhigh", "max"]), default="high",
              show_default=True)
@click.option("--budget-per-report", type=float, default=1.0, show_default=True)
@click.option("--max-rules", type=click.IntRange(1, 10), default=3, show_default=True)
@click.option("--max-iterations", type=click.IntRange(1, 10), default=5, show_default=True)
@click.option("--limit", type=click.IntRange(1, 1000), default=None)
@click.option("--allow-unpinned", is_flag=True, help="Score entries that have no pinned hash.")
@click.option("--cassettes", type=click.Path(file_okay=False, path_type=Path), default=None)
@click.option("--record", is_flag=True)
@click.option("--out-dir", type=click.Path(file_okay=False, path_type=Path), default=Path("agent/eval/reports"))
@click.option("--attack-lock", type=click.Path(dir_okay=False, path_type=Path), default=DEFAULT_LOCK)
def agent_eval_run(set_dir, root, model, effort, budget_per_report, max_rules, max_iterations, limit, allow_unpinned,
                   cassettes, record, out_dir, attack_lock) -> None:
    """Run extract and author on every entry and write the scored report (AC-7 to AC-10).
    Exit 0 run complete, 2 configuration error, 3 API unavailable (partial report written)."""
    import subprocess

    from . import coverage as cov
    from .agent import author as au
    from .agent import evalset, heldout
    from .agent import evaluate as ev
    from .agent import extract as ex
    from .agent.extract import supported_log_sources
    from .agent.model import AnthropicClient, CassetteClient, CassetteMissing, ModelError
    from .agent.report import load
    from .attack import load_technique_tactics

    if record and cassettes is None:
        raise click.UsageError("--record needs --cassettes")
    try:
        data = evalset.load(set_dir)
        entries = [e for e in data["entries"] if e["status"] == "pinned" or (allow_unpinned and e["status"] == "unpinned")]
        if not entries:
            raise evalset.EvalSetError("no pinned entries; run `forge agent eval pin` or pass --allow-unpinned")
        entries = sorted(entries, key=lambda e: e["rank"])[: limit or None]
        heldout.check_ready(root)  # fail before spending anything; reads stamps only
        lock = AttackLock.load(attack_lock)
        active = load_techniques(lock, root)
        tactics = load_technique_tactics(lock, root)
        rules = cov.load_rules(root)
        cases_, results = _fast_results(root)
        techs = cov.compute(root, rules, cases_, results)
        levels = {t: (v.level, [r for r, _, _ in v.rules]) for t, v in techs.items()}
        client = (CassetteClient(cassettes, AnthropicClient() if record else None) if cassettes is not None
                  else AnthropicClient())
        ctx = ev.Context(root=root, client=client, active=active, scope=set(data["scope"]) & set(active),
                         plan_inputs=(levels, tactics, supported_log_sources()),
                         heldout=lambda: heldout.events_by_technique(root), load_report=load, model=model,
                         effort=effort, budget=budget_per_report, max_rules=max_rules, max_iterations=max_iterations,
                         forbidden=(root / "agent" / "eval", heldout.cache_dir(root)))
    except (evalset.EvalSetError, heldout.HeldoutError, AttackDataError, cov.CoverageError, OSError,
            ValueError) as e:
        click.echo(f"error: {e}", err=True)
        sys.exit(2)
    scored, code = [], 0
    for e in entries:
        try:
            scored.append(ev.run_entry(e, ctx))
            click.echo(f"eval: {e['id']} {scored[-1].status}")
        except ModelError as err:
            click.echo(f"model unavailable: {err}", err=True)
            code = 3
            break
        except (ev.IsolationError, ex.ExtractError, CassetteMissing, OSError) as err:
            click.echo(f"error: {err}", err=True)
            sys.exit(2)
    served = {m for e in scored for m in e.served}
    commit = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], capture_output=True, text=True,
                            check=False).stdout.strip()
    rep = ev.build_report(set_dir, data, scored, ctx, served=served,
                          prompt_versions={"extract": ex.PROMPT_VERSION, "author": au.PROMPT_VERSION},
                          commit=commit, incomplete=code == 3,
                          cassettes=cassettes is not None)  # spec 017 AC-4: replayed runs are not release evidence
    out_dir.mkdir(parents=True, exist_ok=True)
    stem = f"{set_dir.name}_{re.sub(r'[^a-z0-9.-]', '', model.lower())}_{rep['generated_at'][:10]}"
    (out_dir / f"{stem}.json").write_text(json.dumps(rep, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (out_dir / f"{stem}.md").write_text(ev.render_md(rep), encoding="utf-8")
    click.echo(f"eval: {len(scored)} entries; wrote {out_dir / stem}.json and .md")
    sys.exit(code)


if __name__ == "__main__":
    main()
