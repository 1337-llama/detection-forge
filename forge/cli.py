"""`forge` command line. Exit codes: 0 ok, 1 check failures, 2 usage/config error."""

from __future__ import annotations

import json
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
def lint(paths: tuple[Path, ...], fmt: str, root: Path, attack_lock: Path) -> None:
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
    findings = run_lint(collect_rule_files(targets, root), ctx)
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
    from .convert import CONFIG_PATH, ConfigError, convert_all, load_config, write_outputs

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


@main.command()
@click.option("--commit", required=True, help="Commit SHA the results belong to.")
@click.option("--lint-json", type=click.Path(path_type=Path), default=Path("build/lint.json"))
@click.option("--manifest", type=click.Path(path_type=Path), default=Path("build/queries/manifest.json"))
@click.option("--out", type=click.Path(path_type=Path), default=Path("build/summary.json"))
def summarize(commit, lint_json, manifest, out) -> None:
    """Write build/summary.json from lint and convert results (spec 003)."""
    from .report import summarize as build

    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(build(commit, lint_json, manifest), indent=2, sort_keys=True) + "\n")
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


if __name__ == "__main__":
    main()
