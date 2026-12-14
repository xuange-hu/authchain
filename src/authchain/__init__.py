"""authchain - delegated authorization-chain integrity detector.

Zero dependency. Distinct detector; shared evidence-first report core.
Every finding carries source, line, rule id and a truncated raw evidence line.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from ._core import (SEVERITIES, SEV_ORDER, Finding, Report, Rule, build_report,
                    make, passes, render_json, render_text)

RULES: tuple[Rule, ...] = (
    Rule("AC001", 'scope widened along delegation', "critical", 'a delegated hop grants more scope than its parent'),
    Rule("AC002", 'delegation chain too deep', "high", 'chain depth exceeds a safe ceiling'),
    Rule("AC003", 'cycle in delegation graph', "high", 'authorization chain contains a cycle'),
    Rule("AC004", 'delegation without expiry', "medium", 'delegated grant has no expiry'),
)
RULE_BY_ID = {r.id: r for r in RULES}


MAX_DEPTH = 8


def audit_text(text: str, source: str = "chain.json") -> Report:
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        report = build_report([])
        report.errors.append("input is not valid JSON")
        return report
    edges = data.get("edges", [])
    if not isinstance(edges, list):
        report = build_report([])
        report.errors.append("edges must be a JSON array")
        return report
    parent_scope = {}
    findings = []
    graph: dict[str, list[str]] = {}
    for idx, e in enumerate(edges, 1):
        if not isinstance(e, dict):
            continue
        frm, to = str(e.get("from", "")), str(e.get("to", ""))
        scope = e.get("scope", [])
        scope = set(str(s) for s in scope) if isinstance(scope, list) else set()
        graph.setdefault(frm, []).append(to)
        pscope = parent_scope.get(frm)
        if pscope is not None:
            added = scope - pscope
            if added:
                findings.append(make(RULE_BY_ID, source, idx, "AC001", f"{frm}->{to} added={sorted(added)}"))
        if e.get("expiry") is None:
            findings.append(make(RULE_BY_ID, source, idx, "AC004", f"{frm}->{to} expiry=null"))
        parent_scope[to] = scope
    # bounded DFS for cycles and longest depth
    def walk(node, seen):
        if node in seen:
            return True, len(seen)
        deepest = len(seen)
        for nxt in graph.get(node, []):
            cyc, d = walk(nxt, seen | {node})
            if cyc:
                return True, deepest
            deepest = max(deepest, d)
        return False, deepest
    cyclic = False
    max_depth = 0
    for root in list(graph):
        cyc, d = walk(root, set())
        cyclic = cyclic or cyc
        max_depth = max(max_depth, d)
    if cyclic:
        findings.append(make(RULE_BY_ID, source, 1, "AC003", "cycle detected in delegation graph"))
    if max_depth > MAX_DEPTH:
        findings.append(make(RULE_BY_ID, source, 1, "AC002", f"depth={max_depth} > {MAX_DEPTH}"))
    return build_report(findings, scanned=len(edges))


def audit_file(path, *extra):
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        report = Report()
        report.errors.append(str(exc))
        return report
    return audit_text(text, path.replace("\\", "/").split("/")[-1], *extra)
