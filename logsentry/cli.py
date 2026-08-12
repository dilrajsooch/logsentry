"""Command-line interface for LogSentry.

Exposes a ``scan`` subcommand that parses an access-log file, runs all
detectors, and prints a prioritized report as text or JSON.
"""

from __future__ import annotations

import argparse
import sys
from typing import List, Optional

from logsentry import __version__
from logsentry.detectors import (
    DEFAULT_FOURXX_THRESHOLD,
    DEFAULT_RATE_THRESHOLD,
    detect_all,
)
from logsentry.parser import parse_file_with_stats
from logsentry.report import build_report, render_json, render_text


def build_parser() -> argparse.ArgumentParser:
    """Construct and return the LogSentry argument parser."""
    parser = argparse.ArgumentParser(
        prog="logsentry",
        description="LogSentry — Web Server Access Log Threat Detector",
    )
    parser.add_argument(
        "--version",
        action="version",
        version="logsentry {0}".format(__version__),
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    scan = subparsers.add_parser(
        "scan", help="Scan an access-log file for threats"
    )
    scan.add_argument("logfile", help="Path to the access-log file")
    scan.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Output format (default: text)",
    )
    scan.add_argument(
        "--min-severity",
        choices=["low", "medium", "high", "critical"],
        default="low",
        help="Only report findings at or above this severity",
    )
    scan.add_argument(
        "--rate-threshold",
        type=int,
        default=DEFAULT_RATE_THRESHOLD,
        help="Requests-per-IP threshold for high-rate detection",
    )
    scan.add_argument(
        "--fourxx-threshold",
        type=int,
        default=DEFAULT_FOURXX_THRESHOLD,
        help="Minimum 4xx responses per IP for ratio detection",
    )
    return parser


def _run_scan(args: argparse.Namespace) -> int:
    """Execute the ``scan`` subcommand and print its report.

    Returns:
        Process exit code (0 on success, 1 if the log file cannot be read).
    """
    try:
        entries, total_lines, skipped = parse_file_with_stats(args.logfile)
    except OSError as exc:
        print(
            "Error: could not read {0}: {1}".format(args.logfile, exc),
            file=sys.stderr,
        )
        return 1

    parsed = len(entries)
    findings = detect_all(
        entries,
        rate_threshold=args.rate_threshold,
        fourxx_threshold=args.fourxx_threshold,
        min_severity=args.min_severity,
    )
    report = build_report(findings, total_lines, parsed, skipped)

    if args.format == "json":
        print(render_json(report))
    else:
        print(render_text(report))
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    """Entry point for the ``logsentry`` command.

    Args:
        argv: Optional argument list (defaults to ``sys.argv[1:]``).

    Returns:
        Process exit code (0 on a successful scan).
    """
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        return _run_scan(args)

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
