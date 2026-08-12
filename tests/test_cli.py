"""Tests for logsentry.cli (the ``scan`` subcommand)."""

from __future__ import annotations

import json
import os

from logsentry.cli import main

SAMPLE_LOG = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "data",
    "sample_access.log",
)


def test_scan_returns_zero_and_prints_findings(capsys):
    rc = main(["scan", SAMPLE_LOG])
    assert rc == 0
    out = capsys.readouterr().out
    assert "LogSentry Threat Report" in out
    # The sample log contains attacks, so findings should be present.
    assert "Findings:" in out
    assert "SOURCE IP" in out


def test_scan_nonexistent_file_returns_nonzero(capsys):
    # H1: missing file -> error to stderr, non-zero exit code.
    rc = main(["scan", "/no/such/file/does-not-exist.log"])
    assert rc != 0
    captured = capsys.readouterr()
    assert "Error" in captured.err
    assert captured.out == ""


def test_scan_json_format_valid(capsys):
    rc = main(["scan", SAMPLE_LOG, "--format", "json"])
    assert rc == 0
    out = capsys.readouterr().out
    data = json.loads(out)  # valid JSON
    assert "metadata" in data
    assert "findings" in data
    assert data["metadata"]["total_findings"] == len(data["findings"])
    assert data["metadata"]["skipped"] == 1


def test_scan_min_severity_filters(capsys):
    # Low severity includes more findings than critical-only.
    main(["scan", SAMPLE_LOG, "--format", "json", "--min-severity", "low"])
    low = json.loads(capsys.readouterr().out)

    main(
        ["scan", SAMPLE_LOG, "--format", "json", "--min-severity", "critical"]
    )
    critical = json.loads(capsys.readouterr().out)

    assert low["metadata"]["total_findings"] >= (
        critical["metadata"]["total_findings"]
    )
    # Every critical-filtered finding is indeed critical.
    for f in critical["findings"]:
        assert f["severity"] == "critical"


def test_scan_rate_threshold_flag(capsys):
    # A very low rate threshold should surface a High Request Rate finding.
    rc = main(["scan", SAMPLE_LOG, "--format", "json", "--rate-threshold", "1"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    cats = {f["category"] for f in data["findings"]}
    assert "High Request Rate" in cats
