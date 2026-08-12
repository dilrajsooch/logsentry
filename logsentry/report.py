"""Reporting for LogSentry.

Turns a list of :class:`~logsentry.detectors.Finding` objects plus parse
statistics into a structured report dictionary, and renders it as either a
plain-text summary grouped by severity or a JSON string.
"""

from __future__ import annotations

import json
from collections import Counter
from typing import Any, Dict, List

from logsentry.detectors import Finding, SEVERITY_WEIGHTS

_SEVERITY_ORDER = ["critical", "high", "medium", "low"]


def build_report(
    findings: List[Finding],
    total_lines: int,
    parsed: int,
    skipped: int,
) -> Dict[str, Any]:
    """Build a JSON-serializable report dictionary.

    Args:
        findings: Detected findings to include.
        total_lines: Total non-empty input lines seen.
        parsed: Number of successfully parsed lines.
        skipped: Number of malformed/skipped lines.

    Returns:
        A dictionary with metadata, severity/category counts, and a list of
        serialized findings.
    """
    severity_counts: Counter = Counter()
    category_counts: Counter = Counter()
    findings_list: List[Dict[str, Any]] = []

    for finding in findings:
        severity_counts[finding.severity] += 1
        category_counts[finding.category] += 1
        findings_list.append(
            {
                "source_ip": finding.source_ip,
                "category": finding.category,
                "severity": finding.severity,
                "description": finding.description,
                "evidence": finding.evidence,
                "timestamp": (
                    finding.timestamp.isoformat()
                    if finding.timestamp is not None
                    else None
                ),
                "count": finding.count,
            }
        )

    return {
        "metadata": {
            "total_lines": total_lines,
            "parsed": parsed,
            "skipped": skipped,
            "total_findings": len(findings),
        },
        "counts_by_severity": dict(severity_counts),
        "counts_by_category": dict(category_counts),
        "findings": findings_list,
    }


def render_json(report: Dict[str, Any], indent: int = 2) -> str:
    """Render a report dictionary as a JSON string.

    Args:
        report: A report dict produced by :func:`build_report`.
        indent: Indentation level for pretty-printing.

    Returns:
        The report serialized as JSON.
    """
    return json.dumps(report, indent=indent, sort_keys=False)


def render_text(report: Dict[str, Any]) -> str:
    """Render a report dictionary as a plain-text summary.

    Findings are grouped by severity (critical first) and shown in a simple
    aligned table.

    Args:
        report: A report dict produced by :func:`build_report`.

    Returns:
        A multi-line string suitable for printing to a terminal.
    """
    meta = report["metadata"]
    lines: List[str] = []
    lines.append("=" * 70)
    lines.append("LogSentry Threat Report")
    lines.append("=" * 70)
    lines.append(
        "Lines: {0} total | {1} parsed | {2} skipped".format(
            meta["total_lines"], meta["parsed"], meta["skipped"]
        )
    )
    lines.append("Findings: {0}".format(meta["total_findings"]))

    sev_counts = report["counts_by_severity"]
    sev_summary = ", ".join(
        "{0}={1}".format(sev, sev_counts.get(sev, 0))
        for sev in _SEVERITY_ORDER
        if sev_counts.get(sev, 0)
    )
    lines.append("By severity: {0}".format(sev_summary or "none"))
    lines.append("")

    findings = report["findings"]
    grouped: Dict[str, List[Dict[str, Any]]] = {}
    for finding in findings:
        grouped.setdefault(finding["severity"], []).append(finding)

    if not findings:
        lines.append("No findings at or above the requested severity.")
        return "\n".join(lines)

    for severity in _SEVERITY_ORDER:
        group = grouped.get(severity)
        if not group:
            continue
        lines.append("-" * 70)
        lines.append("[{0}] ({1})".format(severity.upper(), len(group)))
        lines.append("-" * 70)
        header = "{0:<16} {1:<22} {2}".format("SOURCE IP", "CATEGORY", "DETAIL")
        lines.append(header)
        for finding in group:
            detail = "{0} | {1}".format(
                finding["description"], finding["evidence"]
            )
            lines.append(
                "{0:<16} {1:<22} {2}".format(
                    finding["source_ip"], finding["category"], detail
                )
            )
        lines.append("")

    return "\n".join(lines).rstrip()
