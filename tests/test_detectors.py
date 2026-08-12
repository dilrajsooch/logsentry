"""Tests for logsentry.detectors."""

from __future__ import annotations

from tests.conftest import make_entry

from logsentry.detectors import (
    Finding,
    detect_all,
    run_behavioral_detection,
    run_signature_detection,
)


def _by_category(findings):
    cats = {}
    for f in findings:
        cats.setdefault(f.category, []).append(f)
    return cats


# --- run_signature_detection ------------------------------------------------


def test_run_signature_detection_small_list():
    entries = [
        make_entry(ip="1.1.1.1", path="/index.html"),  # benign
        make_entry(ip="2.2.2.2", path="/x?q=<script>alert(1)</script>"),
        make_entry(ip="3.3.3.3", path="/download?file=../../etc/passwd"),
    ]
    findings = run_signature_detection(entries)
    cats = _by_category(findings)
    assert "XSS" in cats
    assert "Path Traversal" in cats
    # Benign entry produced nothing; findings attributed to the right IPs.
    assert all(f.source_ip in {"2.2.2.2", "3.3.3.3"} for f in findings)


def test_run_signature_detection_ua_evidence():
    entries = [make_entry(ip="4.4.4.4", path="/", user_agent="sqlmap/1.6")]
    findings = run_signature_detection(entries)
    assert findings
    assert any(f.evidence.startswith("UA:") for f in findings)


# --- high request rate boundary --------------------------------------------


def test_rate_threshold_boundary():
    # threshold=3: exactly 3 requests must NOT fire (uses strict >).
    entries = [make_entry(ip="9.9.9.9", offset_seconds=i) for i in range(3)]
    findings = run_behavioral_detection(entries, rate_threshold=3)
    assert not any(f.category == "High Request Rate" for f in findings)

    # 4 requests exceeds the threshold and fires.
    entries = [make_entry(ip="9.9.9.9", offset_seconds=i) for i in range(4)]
    findings = run_behavioral_detection(entries, rate_threshold=3)
    rate = [f for f in findings if f.category == "High Request Rate"]
    assert len(rate) == 1
    assert rate[0].count == 4
    assert rate[0].severity == "high"


# --- 4xx ratio boundary (count + ratio gates) ------------------------------


def test_fourxx_both_gates_pass():
    # 2 of 4 are 4xx -> ratio 0.5, count 2. Gates: count>=2, ratio>=0.5.
    entries = [
        make_entry(ip="5.5.5.5", status=404, offset_seconds=0),
        make_entry(ip="5.5.5.5", status=404, offset_seconds=1),
        make_entry(ip="5.5.5.5", status=200, offset_seconds=2),
        make_entry(ip="5.5.5.5", status=200, offset_seconds=3),
    ]
    findings = run_behavioral_detection(
        entries, rate_threshold=1000, fourxx_threshold=2, fourxx_ratio=0.5
    )
    ratio = [f for f in findings if f.category == "High 4xx Ratio"]
    assert len(ratio) == 1
    assert ratio[0].count == 2


def test_fourxx_count_gate_fails():
    # Only 1 4xx: ratio 0.5 but count 1 < threshold 2 -> no finding.
    entries = [
        make_entry(ip="6.6.6.6", status=404, offset_seconds=0),
        make_entry(ip="6.6.6.6", status=200, offset_seconds=1),
    ]
    findings = run_behavioral_detection(
        entries, rate_threshold=1000, fourxx_threshold=2, fourxx_ratio=0.5
    )
    assert not any(f.category == "High 4xx Ratio" for f in findings)


def test_fourxx_ratio_gate_fails():
    # 2 4xx of 5 -> count gate passes (2>=2) but ratio 0.4 < 0.5 -> no finding.
    entries = [
        make_entry(ip="7.7.7.7", status=404, offset_seconds=0),
        make_entry(ip="7.7.7.7", status=404, offset_seconds=1),
        make_entry(ip="7.7.7.7", status=200, offset_seconds=2),
        make_entry(ip="7.7.7.7", status=200, offset_seconds=3),
        make_entry(ip="7.7.7.7", status=200, offset_seconds=4),
    ]
    findings = run_behavioral_detection(
        entries, rate_threshold=1000, fourxx_threshold=2, fourxx_ratio=0.5
    )
    assert not any(f.category == "High 4xx Ratio" for f in findings)


# --- sensitive path (L1 segment boundary) ----------------------------------


def test_sensitive_path_config_no_prefix_false_positive():
    # L1: /configuration must NOT match sensitive /config.
    entries = [make_entry(ip="8.8.8.8", path="/configuration")]
    findings = run_behavioral_detection(entries, rate_threshold=1000)
    assert not any(f.category == "Sensitive Path Access" for f in findings)


def test_sensitive_path_exact_match():
    entries = [make_entry(ip="8.8.8.8", path="/config")]
    findings = run_behavioral_detection(entries, rate_threshold=1000)
    sens = [f for f in findings if f.category == "Sensitive Path Access"]
    assert len(sens) == 1
    assert "/config" in sens[0].description


def test_sensitive_path_subpath_match():
    # /admin/x matches /admin on a segment boundary.
    entries = [make_entry(ip="8.8.8.8", path="/admin/users")]
    findings = run_behavioral_detection(entries, rate_threshold=1000)
    sens = [f for f in findings if f.category == "Sensitive Path Access"]
    assert len(sens) == 1
    assert "/admin" in sens[0].description


# --- M2: dedupe per (source_ip, sensitive_path) ----------------------------


def test_sensitive_path_dedup_single_finding():
    # N /admin hits from one IP collapse into ONE finding with a count.
    entries = [
        make_entry(ip="8.8.8.8", path="/admin", offset_seconds=i)
        for i in range(5)
    ]
    findings = run_behavioral_detection(entries, rate_threshold=1000)
    sens = [f for f in findings if f.category == "Sensitive Path Access"]
    assert len(sens) == 1
    assert sens[0].count == 5


def test_sensitive_path_dedup_distinct_ips_and_paths():
    entries = [
        make_entry(ip="1.1.1.1", path="/admin"),
        make_entry(ip="1.1.1.1", path="/admin/users"),  # same sensitive /admin
        make_entry(ip="2.2.2.2", path="/admin"),  # different IP
        make_entry(ip="1.1.1.1", path="/.env"),  # different sensitive path
    ]
    findings = run_behavioral_detection(entries, rate_threshold=1000)
    sens = [f for f in findings if f.category == "Sensitive Path Access"]
    keys = {(f.source_ip, f.description) for f in sens}
    # (1.1.1.1,/admin x2), (2.2.2.2,/admin), (1.1.1.1,/.env) -> 3 findings.
    assert len(sens) == 3
    assert len(keys) == 3


# --- detect_all: filtering + sort ------------------------------------------


def test_detect_all_min_severity_filter():
    entries = [
        make_entry(ip="a", path="/admin"),  # medium sensitive path
        make_entry(ip="b", path="/x?q=<script>alert(1)</script>"),  # high XSS
    ]
    all_findings = detect_all(entries, rate_threshold=1000, min_severity="low")
    assert any(f.severity == "medium" for f in all_findings)

    high_only = detect_all(
        entries, rate_threshold=1000, min_severity="high"
    )
    assert high_only
    assert all(f.weight() >= 3 for f in high_only)
    assert not any(f.category == "Sensitive Path Access" for f in high_only)


def test_detect_all_sorted_highest_severity_first():
    entries = [
        make_entry(ip="a", path="/admin"),  # medium
        make_entry(
            ip="b",
            path="/products?id=1+UNION+SELECT+a+FROM+b",
        ),  # critical SQLi
        make_entry(ip="c", path="/x?q=<script>alert(1)</script>"),  # high
    ]
    findings = detect_all(entries, rate_threshold=1000, min_severity="low")
    weights = [f.weight() for f in findings]
    assert weights == sorted(weights, reverse=True)
    assert findings[0].weight() == 4  # critical first


def test_finding_weight():
    assert Finding("ip", "c", "critical", "d", "e").weight() == 4
    assert Finding("ip", "c", "unknown", "d", "e").weight() == 0
