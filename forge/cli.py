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
    manifest = write_outputs(results, root)
    failed = [c for c in results if c.error]
    for c in failed:
        click.echo(f"{c.file}: [{c.target}] {c.error}", err=True)
    hits = sum(c.cached for c in results)
    click.echo(f"converted {len(results) - len(failed)}/{len(results)} "
               f"({hits} from cache); manifest: {manifest.relative_to(root) if manifest.is_relative_to(root) else manifest}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
