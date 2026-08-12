"""Tests for logsentry.signatures."""

from __future__ import annotations

from tests.conftest import make_entry

from logsentry.signatures import scan_entry


def _categories(entry):
    return {sig.category for sig in scan_entry(entry)}


def test_sqli_union_select():
    entry = make_entry(
        path="/products?id=1+UNION+SELECT+username,password+FROM+users"
    )
    assert "SQL Injection" in _categories(entry)


def test_sqli_boolean_tautology():
    entry = make_entry(path="/products?id=1'+OR+'1'='1")
    assert "SQL Injection" in _categories(entry)


def test_xss_script_tag():
    entry = make_entry(path="/search?q=<script>alert(1)</script>")
    assert "XSS" in _categories(entry)


def test_xss_event_handler():
    entry = make_entry(path="/comment?text=<img+src=x+onerror=alert(1)>")
    assert "XSS" in _categories(entry)


def test_path_traversal_plain():
    entry = make_entry(path="/download?file=../../../../etc/passwd")
    assert "Path Traversal" in _categories(entry)


def test_path_traversal_encoded():
    entry = make_entry(path="/static/%2e%2e%2f%2e%2e%2fetc/passwd")
    assert "Path Traversal" in _categories(entry)


def test_command_injection():
    entry = make_entry(path="/ping?host=127.0.0.1;cat+/etc/passwd")
    assert "Command Injection" in _categories(entry)


def test_scanner_user_agent():
    entry = make_entry(
        path="/?id=1",
        user_agent="sqlmap/1.6.12#stable (http://sqlmap.org)",
    )
    assert "Scanner UA" in _categories(entry)


def test_scanner_ua_only_scans_user_agent_target():
    # A benign path with a scanner UA still flags via the UA target.
    entry = make_entry(path="/robots.txt", user_agent="Nikto/2.1.6")
    cats = _categories(entry)
    assert "Scanner UA" in cats


def test_benign_request_no_matches():
    entry = make_entry(
        path="/index.html",
        user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
    )
    assert scan_entry(entry) == []


def test_benign_query_no_matches():
    entry = make_entry(
        path="/products?id=15",
        user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
    )
    assert scan_entry(entry) == []
