"""LogSentry — Web Server Access Log Threat Detector.

LogSentry parses Apache/Nginx access logs (Common Log Format and Combined
Log Format) and flags suspicious requests using both signature-based
detection and behavioral heuristics, producing a prioritized findings
report.

This package exposes the key classes and functions used across the
pipeline for convenience.
"""

from logsentry.parser import LogEntry, ParseError, parse_line, parse_file
from logsentry.signatures import Signature, SIGNATURES, scan_entry
from logsentry.detectors import (
    Finding,
    run_signature_detection,
    run_behavioral_detection,
    detect_all,
)
from logsentry.report import build_report, render_text, render_json

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "LogEntry",
    "ParseError",
    "parse_line",
    "parse_file",
    "Signature",
    "SIGNATURES",
    "scan_entry",
    "Finding",
    "run_signature_detection",
    "run_behavioral_detection",
    "detect_all",
    "build_report",
    "render_text",
    "render_json",
]
