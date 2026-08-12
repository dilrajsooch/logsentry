"""Tests for logsentry.report."""

from __future__ import annotations

import json

from tests.conftest import make_entry

from logsentry.detectors import detect_all
from logsentry.report import build_report, render_json, render_text


def _sample_findings():
    entries = [
        make_entry(ip="a", path="/admin"),  # medium sensitive path
        make_entry(ip="b", path="/x?q=<script>alert(1)</script>"),  # high XSS
    ]
    return detect_all(entries, rate_threshold=1000, min_severity="low")


def test_build_report_structure_and_counts():
    findings = _sample_findings()
    report = build_report(findings, total_lines=10, parsed=9, skipped=1)

    assert set(report.keys()) == {
        "metadata",
        "counts_by_severity",
        "counts_by_category",
        "findings",
    }
    meta = report["metadata"]
    assert meta["total_lines"] == 10
    assert meta["parsed"] == 9
    assert meta["skipped"] == 1
    assert meta["total_findings"] == len(findings)
    assert len(report["findings"]) == len(findings)
    # Severity counts sum to the number of findings.
    assert sum(report["counts_by_severity"].values()) == len(findings)
    assert sum(report["counts_by_category"].values()) == len(findings)


def test_build_report_empty():
    report = build_report([], total_lines=0, parsed=0, skipped=0)
    assert report["metadata"]["total_findings"] == 0
    assert report["findings"] == []
    assert report["counts_by_severity"] == {}


def test_render_json_valid_and_round_trips():
    findings = _sample_findings()
    report = build_report(findings, total_lines=10, parsed=9, skipped=1)
    text = render_json(report)
    parsed = json.loads(text)  # valid JSON
    assert parsed["metadata"]["total_findings"] == len(findings)
    # Datetimes serialized to ISO strings (JSON-safe).
    for f in parsed["findings"]:
        assert f["timestamp"] is None or isinstance(f["timestamp"], str)
    # Structural round-trip.
    assert parsed == report


def test_render_json_timestamp_is_iso_string():
    findings = _sample_findings()
    report = build_report(findings, 2, 2, 0)
    parsed = json.loads(render_json(report))
    stamps = [f["timestamp"] for f in parsed["findings"] if f["timestamp"]]
    assert stamps
    # ISO format is parseable back into a datetime.
    from datetime import datetime

    for s in stamps:
        assert datetime.fromisoformat(s)


def test_render_text_no_findings():
    report = build_report([], total_lines=5, parsed=5, skipped=0)
    text = render_text(report)
    assert "LogSentry Threat Report" in text
    assert "No findings" in text
    assert "Findings: 0" in text


def test_render_text_with_findings():
    findings = _sample_findings()
    report = build_report(findings, total_lines=10, parsed=9, skipped=1)
    text = render_text(report)
    assert "LogSentry Threat Report" in text
    assert "SOURCE IP" in text
    # At least one severity section header rendered.
    assert any(
        sev in text for sev in ("[CRITICAL]", "[HIGH]", "[MEDIUM]", "[LOW]")
    )
    assert "No findings" not in text
