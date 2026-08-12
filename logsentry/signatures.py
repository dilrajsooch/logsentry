"""Signature-based detection for LogSentry.

Defines a catalogue of compiled regular-expression signatures covering
common web attacks (SQL injection, cross-site scripting, path traversal,
command injection) and known malicious scanner user-agents. Each signature
carries a category and severity used by the reporting layer.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Pattern
from urllib.parse import unquote, unquote_plus

from logsentry.parser import LogEntry


@dataclass
class Signature:
    """A single detection signature.

    Attributes:
        name: Short human-readable identifier for the signature.
        category: Attack class (e.g. ``SQL Injection``).
        severity: One of ``low``, ``medium``, ``high``, ``critical``.
        pattern: Raw regex string used to build :attr:`regex`.
        target: Which field to scan: ``path`` or ``user_agent``.
        regex: Compiled, case-insensitive pattern (built automatically).
    """

    name: str
    category: str
    severity: str
    pattern: str
    target: str = "path"
    regex: Pattern = field(init=False)

    def __post_init__(self) -> None:
        """Compile :attr:`pattern` into a case-insensitive regex."""
        self.regex = re.compile(self.pattern, re.IGNORECASE)


SIGNATURES: List[Signature] = [
    # --- SQL injection -------------------------------------------------
    Signature(
        name="SQLi UNION SELECT",
        category="SQL Injection",
        severity="critical",
        pattern=r"union\s+(all\s+)?select",
    ),
    Signature(
        name="SQLi boolean tautology",
        category="SQL Injection",
        severity="high",
        pattern=r"(\bor\b|\band\b)\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+",
    ),
    Signature(
        name="SQLi comment/terminator",
        category="SQL Injection",
        severity="medium",
        pattern=r"(--|#|;)\s*(drop|select|insert|update|delete)\b",
    ),
    Signature(
        name="SQLi function probe",
        category="SQL Injection",
        severity="high",
        pattern=r"\b(sleep|benchmark|extractvalue|updatexml|concat)\s*\(",
    ),
    # --- Cross-site scripting -----------------------------------------
    Signature(
        name="XSS script tag",
        category="XSS",
        severity="high",
        pattern=r"<\s*script\b",
    ),
    Signature(
        name="XSS event handler",
        category="XSS",
        severity="medium",
        pattern=r"on(error|load|mouseover|click)\s*=",
    ),
    Signature(
        name="XSS javascript URI",
        category="XSS",
        severity="medium",
        pattern=r"javascript\s*:",
    ),
    Signature(
        name="XSS img/svg vector",
        category="XSS",
        severity="medium",
        pattern=r"<\s*(img|svg|iframe|body)\b[^>]*=",
    ),
    # --- Path traversal ------------------------------------------------
    Signature(
        name="Path traversal (../)",
        category="Path Traversal",
        severity="high",
        pattern=r"\.\./|\.\.\\",
    ),
    Signature(
        name="Path traversal (encoded)",
        category="Path Traversal",
        severity="high",
        pattern=r"%2e%2e(%2f|%5c|/|\\)",
    ),
    Signature(
        name="Sensitive file target (/etc/passwd)",
        category="Path Traversal",
        severity="critical",
        pattern=r"/etc/passwd|boot\.ini|win\.ini",
    ),
    # --- Command injection --------------------------------------------
    Signature(
        name="Command injection separator",
        category="Command Injection",
        severity="high",
        pattern=r"(;|\||&&|`|\$\()\s*(cat|ls|id|whoami|wget|curl|nc|bash|sh)\b",
    ),
    Signature(
        name="Command injection binary probe",
        category="Command Injection",
        severity="high",
        pattern=r"\b(/bin/(ba)?sh|cmd\.exe|powershell)\b",
    ),
    # --- Malicious / scanner user-agents ------------------------------
    Signature(
        name="Scanner user-agent",
        category="Scanner UA",
        severity="high",
        pattern=r"\b(sqlmap|nikto|nmap|masscan|dirbuster|acunetix|nessus|wpscan)\b",
        target="user_agent",
    ),
]


def scan_entry(entry: LogEntry) -> List[Signature]:
    """Return the list of signatures that match a single log entry.

    The request path (URL-decoded two ways to catch simple encoding
    evasion — ``%xx`` escapes and ``+`` as space) and the user-agent string
    are checked against every signature whose ``target`` matches the field.

    Args:
        entry: The parsed log entry to inspect.

    Returns:
        A list of matching :class:`Signature` objects (possibly empty).
    """
    matches: List[Signature] = []

    path_haystacks = {
        entry.path,
        unquote(entry.path),
        unquote_plus(entry.path),
    }
    agent = entry.user_agent or ""

    for sig in SIGNATURES:
        if sig.target == "user_agent":
            if agent and sig.regex.search(agent):
                matches.append(sig)
        else:
            if any(sig.regex.search(h) for h in path_haystacks):
                matches.append(sig)
    return matches
