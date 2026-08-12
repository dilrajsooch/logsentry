"""Access-log parsing for LogSentry.

Provides a robust parser for the Common Log Format (CLF) and the Combined
Log Format used by Apache and Nginx. Successfully parsed lines are turned
into :class:`LogEntry` instances; malformed lines raise :class:`ParseError`
so callers can count and skip them.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from typing import Iterator, Optional, Tuple


class ParseError(Exception):
    """Raised when a log line cannot be parsed into a :class:`LogEntry`."""


@dataclass
class LogEntry:
    """A single parsed access-log record.

    Attributes:
        ip: Remote client IP address.
        ident: RFC 1413 identity (usually ``-``).
        user: Authenticated HTTP user (usually ``-``).
        timestamp: Timezone-aware datetime of the request.
        method: HTTP request method (e.g. ``GET``).
        path: Request path including any query string.
        protocol: Request protocol (e.g. ``HTTP/1.1``).
        status: HTTP status code as an integer.
        size: Response size in bytes (0 when the server logs ``-``).
        referer: Referer header value, or ``None`` if absent (CLF).
        user_agent: User-Agent header value, or ``None`` if absent (CLF).
        raw: The original, unmodified log line.
    """

    ip: str
    ident: str
    user: str
    timestamp: datetime
    method: str
    path: str
    protocol: str
    status: int
    size: int
    referer: Optional[str]
    user_agent: Optional[str]
    raw: str


# Combined Log Format:
#   host ident user [date] "request" status size "referer" "user-agent"
# Common Log Format is the same without the trailing referer/user-agent.
_LINE_RE = re.compile(
    r'^(?P<ip>\S+)\s+'
    r'(?P<ident>\S+)\s+'
    r'(?P<user>\S+)\s+'
    r'\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<request>[^"]*)"\s+'
    r'(?P<status>\d{3})\s+'
    r'(?P<size>\S+)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<agent>[^"]*)")?'
    r'\s*$'
)

# Apache/Nginx timestamp, e.g. 10/Oct/2000:13:55:36 -0700
_TIME_FORMAT = "%d/%b/%Y:%H:%M:%S %z"


def _parse_request(request: str) -> Tuple[str, str, str]:
    """Split a request line into (method, path, protocol).

    Raises:
        ParseError: If the request line does not have three parts.
    """
    parts = request.split()
    if len(parts) != 3:
        raise ParseError("Malformed request line: {0!r}".format(request))
    return parts[0], parts[1], parts[2]


def _parse_timestamp(value: str) -> datetime:
    """Parse an Apache/Nginx timestamp into a tz-aware datetime.

    Raises:
        ParseError: If the timestamp cannot be parsed.
    """
    try:
        return datetime.strptime(value, _TIME_FORMAT)
    except ValueError as exc:
        raise ParseError("Bad timestamp: {0!r}".format(value)) from exc


def parse_line(line: str) -> LogEntry:
    """Parse a single access-log line into a :class:`LogEntry`.

    Handles both Common and Combined log formats. Trailing/leading
    whitespace is ignored.

    Raises:
        ParseError: If the line is empty or does not match a known format.
    """
    stripped = line.strip()
    if not stripped:
        raise ParseError("Empty line")

    match = _LINE_RE.match(stripped)
    if match is None:
        raise ParseError("Line does not match CLF/Combined format")

    data = match.groupdict()
    method, path, protocol = _parse_request(data["request"])
    timestamp = _parse_timestamp(data["time"])

    size_raw = data["size"]
    size = 0 if size_raw == "-" else int(size_raw) if size_raw.isdigit() else 0

    return LogEntry(
        ip=data["ip"],
        ident=data["ident"],
        user=data["user"],
        timestamp=timestamp,
        method=method,
        path=path,
        protocol=protocol,
        status=int(data["status"]),
        size=size,
        referer=data.get("referer"),
        user_agent=data.get("agent"),
        raw=stripped,
    )


def parse_file(path: str) -> Iterator[LogEntry]:
    """Yield :class:`LogEntry` objects for each parseable line in a file.

    Lines that raise :class:`ParseError` are silently skipped. Callers that
    need parse statistics should use :func:`parse_file_with_stats`.

    Args:
        path: Filesystem path to the access-log file.

    Yields:
        Parsed :class:`LogEntry` instances.
    """
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            try:
                yield parse_line(line)
            except ParseError:
                continue


def parse_file_with_stats(path: str) -> Tuple[list, int, int]:
    """Parse a file and return (entries, total_lines, skipped).

    Args:
        path: Filesystem path to the access-log file.

    Returns:
        A tuple ``(entries, total_lines, skipped)`` where ``entries`` is a
        list of :class:`LogEntry`, ``total_lines`` counts every non-empty
        input line, and ``skipped`` counts lines that failed to parse.
    """
    entries = []
    total_lines = 0
    skipped = 0
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            if not line.strip():
                continue
            total_lines += 1
            try:
                entries.append(parse_line(line))
            except ParseError:
                skipped += 1
    return entries, total_lines, skipped
