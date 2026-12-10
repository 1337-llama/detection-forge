"""Deterministic JUnit XML (spec 005 AC-4, AC-8)."""

from __future__ import annotations

from xml.sax.saxutils import quoteattr, escape

from .testing import CaseResult


def to_junit(results: list[CaseResult], suite: str = "forge") -> str:
    results = sorted(results)
    fails = sum(r.status == "fail" for r in results)
    errs = sum(r.status == "error" for r in results)
    out = ['<?xml version="1.0" encoding="utf-8"?>',
           f'<testsuite name={quoteattr(suite)} tests="{len(results)}" failures="{fails}" errors="{errs}">']
    for r in results:
        suffix = "" if r.tier == "sqlite" else f"@{r.tier}"
        name = quoteattr(f"{r.rule_id}::{r.case}{suffix}")
        out.append(f'  <testcase classname={quoteattr(r.kind)} name={name} time="{r.seconds}">')
        out.append(f'    <properties><property name="tier" value={quoteattr(r.tier)}/></properties>')
        if r.status == "fail":
            out.append(f"    <failure message={quoteattr(r.message)}/>")
        elif r.status == "error":
            out.append(f"    <error message={quoteattr(r.message)}/>")
        if r.known_fp:
            out.append(f"    <system-out>{escape('known false positive (reviewed max_hits)')}</system-out>")
        out.append("  </testcase>")
    out.append("</testsuite>")
    return "\n".join(out) + "\n"
