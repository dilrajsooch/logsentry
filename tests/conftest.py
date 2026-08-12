"""Shared test fixtures and path setup for the LogSentry test suite.

Adds the project root to ``sys.path`` so ``import logsentry`` works without
installing the package, and exposes helpers for building synthetic log
entries and locating the bundled sample access log.
"""

from __future__ import annotations

import os
import sys
from datetime import datetime, timedelta, timezone

import pytest

# Make ``import logsentry`` work without an editable/build install.
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from logsentry.parser import LogEntry  # noqa: E402

_BASE_TIME = datetime(2026, 8, 12, 8, 0, 0, tzinfo=timezone(timedelta(hours=-4)))


@pytest.fixture
def sample_log_path():
    """Absolute path to the bundled sample access log."""
    return os.path.join(PROJECT_ROOT, "data", "sample_access.log")


def make_entry(
    ip="10.0.0.1",
    path="/index.html",
    status=200,
    method="GET",
    user_agent="Mozilla/5.0",
    offset_seconds=0,
    size=100,
):
    """Build a :class:`LogEntry` for detector/report tests."""
    return LogEntry(
        ip=ip,
        ident="-",
        user="-",
        timestamp=_BASE_TIME + timedelta(seconds=offset_seconds),
        method=method,
        path=path,
        protocol="HTTP/1.1",
        status=status,
        size=size,
        referer=None,
        user_agent=user_agent,
        raw="{0} - - [...] \"{1} {2} HTTP/1.1\" {3} {4}".format(
            ip, method, path, status, size
        ),
    )


@pytest.fixture
def entry_factory():
    """Expose :func:`make_entry` to tests as a fixture."""
    return make_entry
