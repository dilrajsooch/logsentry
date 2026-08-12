"""Tests for logsentry.parser."""

from __future__ import annotations

import os

import pytest

from logsentry.parser import (
    LogEntry,
    ParseError,
    parse_file,
    parse_file_with_stats,
    parse_line,
)

CLF_LINE = (
    '127.0.0.1 - frank [12/Aug/2026:08:01:12 -0400] '
    '"GET /index.html HTTP/1.1" 200 5321'
)
COMBINED_LINE = (
    '203.0.113.55 - - [12/Aug/2026:08:03:44 -0400] '
    '"GET /products?id=15 HTTP/1.1" 200 8123 '
    '"https://example.com/" "Mozilla/5.0 (X11; Linux x86_64)"'
)


def test_parse_clf_line():
    entry = parse_line(CLF_LINE)
    assert isinstance(entry, LogEntry)
    assert entry.ip == "127.0.0.1"
    assert entry.user == "frank"
    assert entry.method == "GET"
    assert entry.path == "/index.html"
    assert entry.protocol == "HTTP/1.1"
    assert entry.status == 200
    assert entry.size == 5321
    # CLF has no referer/user-agent.
    assert entry.referer is None
    assert entry.user_agent is None


def test_parse_combined_line():
    entry = parse_line(COMBINED_LINE)
    assert entry.ip == "203.0.113.55"
    assert entry.path == "/products?id=15"
    assert entry.referer == "https://example.com/"
    assert entry.user_agent == "Mozilla/5.0 (X11; Linux x86_64)"


def test_malformed_line_raises():
    with pytest.raises(ParseError):
        parse_line("this is a totally malformed line that should be skipped")


def test_empty_string_raises():
    with pytest.raises(ParseError):
        parse_line("")
    with pytest.raises(ParseError):
        parse_line("   \n")


def test_size_dash_handled():
    line = (
        '10.0.0.9 - - [12/Aug/2026:08:01:12 -0400] '
        '"GET /empty HTTP/1.1" 204 -'
    )
    entry = parse_line(line)
    assert entry.size == 0
    assert entry.status == 204


def test_bad_timestamp_raises():
    line = (
        '10.0.0.9 - - [not-a-timestamp] '
        '"GET /x HTTP/1.1" 200 10'
    )
    with pytest.raises(ParseError):
        parse_line(line)


def test_missing_timestamp_raises():
    # No bracketed timestamp field at all -> does not match the format.
    line = '10.0.0.9 - - "GET /x HTTP/1.1" 200 10'
    with pytest.raises(ParseError):
        parse_line(line)


def test_malformed_request_raises():
    line = (
        '10.0.0.9 - - [12/Aug/2026:08:01:12 -0400] '
        '"GET-only" 200 10'
    )
    with pytest.raises(ParseError):
        parse_line(line)


def test_timestamp_is_tz_aware():
    entry = parse_line(CLF_LINE)
    assert entry.timestamp.tzinfo is not None
    assert entry.timestamp.utcoffset() is not None
    # -0400 offset.
    assert entry.timestamp.utcoffset().total_seconds() == -4 * 3600


def test_parse_line_strips_whitespace():
    entry = parse_line("  " + CLF_LINE + "  \n")
    assert entry.ip == "127.0.0.1"
    assert entry.raw == CLF_LINE


def test_parse_file_skips_bad_lines(sample_log_path):
    entries = list(parse_file(sample_log_path))
    # Every returned item is a valid entry; the malformed line is skipped.
    assert all(isinstance(e, LogEntry) for e in entries)
    assert all("malformed" not in e.raw for e in entries)
    assert len(entries) > 0


def test_parse_file_with_stats_counts(sample_log_path):
    entries, total_lines, skipped = parse_file_with_stats(sample_log_path)
    assert len(entries) == total_lines - skipped
    # The sample log contains exactly one malformed line.
    assert skipped == 1
    assert total_lines == len(entries) + skipped


def test_parse_file_with_stats_matches_parse_file(sample_log_path):
    stats_entries, _, _ = parse_file_with_stats(sample_log_path)
    gen_entries = list(parse_file(sample_log_path))
    assert len(stats_entries) == len(gen_entries)
