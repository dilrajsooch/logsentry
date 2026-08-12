"""Detection engine for LogSentry.

Combines signature detection (per-entry regex matching) with behavioral
heuristics computed across a batch of entries (request-rate spikes, high
4xx/404 ratios, and sensitive-path access). Each detection is emitted as a
:class:`Finding`.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from typing import Dict, List, Optional

from logsentry.parser import LogEntry
from logsentry.signatures import scan_entry

# Numeric weights used for ordering and minimum-severity filtering.
SEVERITY_WEIGHTS: Dict[str, int] = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

# Default behavioral thresholds.
DEFAULT_RATE_THRESHOLD = 100
DEFAULT_FOURXX_THRESHOLD = 20
DEFAULT_FOURXX_RATIO = 0.5

# Sensitive paths that should rarely be requested by normal users.
SENSITIVE_PATHS = [
    "/admin",
    "/.env",
    "/wp-login.php",
    "/wp-admin",
    "/.git",
    "/phpmyadmin",
    "/config",
    "/.aws",
    "/server-status",
]


@dataclass
class Finding:
    """A single threat-detection result.

    Attributes:
        source_ip: IP address the finding is attributed to.
        category: Detection category (e.g. ``SQL Injection``, ``High Rate``).
        severity: One of ``low``, ``medium``, ``high``, ``critical``.
        description: Human-readable summary of what was detected.
        evidence: Supporting detail (matched path, UA, counts, etc.).
        timestamp: Time of the triggering request, if applicable.
        count: Associated count (e.g. number of requests), if applicable.
    """

    source_ip: str
    category: str
    severity: str
    description: str
    evidence: str
    timestamp: Optional[datetime] = None
    count: Optional[int] = None

    def weight(self) -> int:
        """Return the numeric severity weight for this finding."""
        return SEVERITY_WEIGHTS.get(self.severity, 0)


def run_signature_detection(entries: List[LogEntry]) -> List[Finding]:
    """Run per-entry signature detection over a batch of entries.

    Args:
        entries: Parsed log entries to scan.

    Returns:
        A list of :class:`Finding` objects, one per matched signature.
    """
    findings: List[Finding] = []
    for entry in entries:
        for sig in scan_entry(entry):
            if sig.target == "user_agent":
                evidence = "UA: {0}".format(entry.user_agent)
            else:
                evidence = "{0} {1}".format(entry.method, entry.path)
            findings.append(
                Finding(
                    source_ip=entry.ip,
                    category=sig.category,
                    severity=sig.severity,
                    description="{0} matched signature '{1}'".format(
                        sig.category, sig.name
                    ),
                    evidence=evidence,
                    timestamp=entry.timestamp,
                )
            )
    return findings


def run_behavioral_detection(
    entries: List[LogEntry],
    rate_threshold: int = DEFAULT_RATE_THRESHOLD,
    fourxx_threshold: int = DEFAULT_FOURXX_THRESHOLD,
    fourxx_ratio: float = DEFAULT_FOURXX_RATIO,
) -> List[Finding]:
    """Run cross-entry behavioral heuristics.

    Detects three behaviors:

    * **High request rate** — an IP issuing more than ``rate_threshold``
      requests across the log.
    * **High 4xx ratio** — an IP with at least ``fourxx_threshold`` 4xx
      responses and a 4xx ratio at or above ``fourxx_ratio`` (enumeration
      or brute-force indicator).
    * **Sensitive path access** — any request whose path targets a known
      sensitive resource.

    Args:
        entries: Parsed log entries to analyse.
        rate_threshold: Request-count threshold for the high-rate detector.
        fourxx_threshold: Minimum 4xx count for the ratio detector.
        fourxx_ratio: Minimum 4xx ratio for the ratio detector.

    Returns:
        A list of behavioral :class:`Finding` objects.
    """
    findings: List[Finding] = []

    total_by_ip: Dict[str, int] = defaultdict(int)
    fourxx_by_ip: Dict[str, int] = defaultdict(int)
    last_seen: Dict[str, datetime] = {}

    # M2: dedupe sensitive-path findings per (source_ip, sensitive_path).
    # Keyed on (ip, sensitive) with aggregated count and first-seen evidence.
    sensitive_hits: Dict[tuple, Dict[str, object]] = {}

    for entry in entries:
        total_by_ip[entry.ip] += 1
        if 400 <= entry.status < 500:
            fourxx_by_ip[entry.ip] += 1
        last_seen[entry.ip] = entry.timestamp

        # L1: match on a path-segment boundary so /config does not match
        # /configuration. Only path == s or path starts with s + "/".
        lowered = entry.path.lower()
        for sensitive in SENSITIVE_PATHS:
            if lowered == sensitive or lowered.startswith(sensitive + "/"):
                key = (entry.ip, sensitive)
                record = sensitive_hits.get(key)
                if record is None:
                    sensitive_hits[key] = {
                        "count": 1,
                        "evidence": "{0} {1} -> {2}".format(
                            entry.method, entry.path, entry.status
                        ),
                        "timestamp": entry.timestamp,
                    }
                else:
                    record["count"] += 1
                break

    # Emit one deduped finding per (ip, sensitive path).
    for (ip, sensitive), record in sensitive_hits.items():
        count = record["count"]
        evidence = record["evidence"]
        if count > 1:
            evidence = "{0} (x{1})".format(evidence, count)
        findings.append(
            Finding(
                source_ip=ip,
                category="Sensitive Path Access",
                severity="medium",
                description="Access to sensitive path {0}".format(sensitive),
                evidence=evidence,
                timestamp=record["timestamp"],
                count=count,
            )
        )

    # High request rate per IP.
    for ip, total in total_by_ip.items():
        if total > rate_threshold:
            findings.append(
                Finding(
                    source_ip=ip,
                    category="High Request Rate",
                    severity="high",
                    description=(
                        "IP issued {0} requests (> {1} threshold)".format(
                            total, rate_threshold
                        )
                    ),
                    evidence="total_requests={0}".format(total),
                    timestamp=last_seen.get(ip),
                    count=total,
                )
            )

    # High 4xx / 404 ratio per IP.
    for ip, fourxx in fourxx_by_ip.items():
        total = total_by_ip[ip]
        ratio = fourxx / total if total else 0.0
        if fourxx >= fourxx_threshold and ratio >= fourxx_ratio:
            findings.append(
                Finding(
                    source_ip=ip,
                    category="High 4xx Ratio",
                    severity="high",
                    description=(
                        "IP produced {0} 4xx responses "
                        "({1:.0%} of {2} requests)".format(
                            fourxx, ratio, total
                        )
                    ),
                    evidence="fourxx={0} total={1} ratio={2:.2f}".format(
                        fourxx, total, ratio
                    ),
                    timestamp=last_seen.get(ip),
                    count=fourxx,
                )
            )

    return findings


def detect_all(
    entries: List[LogEntry],
    rate_threshold: int = DEFAULT_RATE_THRESHOLD,
    fourxx_threshold: int = DEFAULT_FOURXX_THRESHOLD,
    fourxx_ratio: float = DEFAULT_FOURXX_RATIO,
    min_severity: str = "low",
) -> List[Finding]:
    """Run all detectors and return findings sorted by severity.

    Args:
        entries: Parsed log entries to analyse.
        rate_threshold: Request-count threshold for the high-rate detector.
        fourxx_threshold: Minimum 4xx count for the ratio detector.
        fourxx_ratio: Minimum 4xx ratio for the ratio detector.
        min_severity: Drop findings below this severity level.

    Returns:
        A severity-sorted (highest first) list of :class:`Finding`.
    """
    findings = run_signature_detection(entries)
    findings += run_behavioral_detection(
        entries, rate_threshold, fourxx_threshold, fourxx_ratio
    )

    threshold = SEVERITY_WEIGHTS.get(min_severity, 1)
    filtered = [f for f in findings if f.weight() >= threshold]
    filtered.sort(key=lambda f: f.weight(), reverse=True)
    return filtered
