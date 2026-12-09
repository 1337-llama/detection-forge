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


if __name__ == "__main__":
    main()
