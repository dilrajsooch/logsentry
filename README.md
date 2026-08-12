# LogSentry

**A stdlib-only Python CLI that parses Apache/Nginx access logs and flags web attacks — injection, traversal, scanner activity, and brute-force enumeration — with severity scoring and JSON output.**

## Problem Statement

A busy web server can generate millions of access-log lines a day. Buried in that noise are the fingerprints of real attacks: SQL injection probes, cross-site scripting payloads, path-traversal attempts, automated vulnerability scanners, and IPs quietly enumerating your app through a wall of 404s. Manually grepping these logs does not scale, and full SIEM platforms are heavyweight for a single host, a lab, or a CI gate. LogSentry sits in that gap — a lightweight, dependency-free tool that turns raw Apache/Nginx access logs into a short, prioritized list of things worth investigating.

## Security Problem Solved

LogSentry surfaces the categories of hostile web traffic that most commonly precede a breach:

- **Injection attacks** — SQL injection (UNION SELECT, boolean tautologies), cross-site scripting (script tags, event handlers), and OS command injection in request paths and query strings.
- **Path traversal / file disclosure** — `../` sequences, percent-encoded (`%2e%2e`) evasion, and direct references to sensitive targets such as `/etc/passwd`.
- **Automated scanning** — requests from known offensive tooling identified by user-agent (sqlmap, Nikto, Nmap, masscan, dirbuster, Acunetix, Nessus, wpscan).
- **Enumeration & brute-force** — IPs producing a high volume or high ratio of 4xx/404 responses, a classic signal of directory brute-forcing or credential guessing.
- **Recon of sensitive endpoints** — access to paths like `/admin`, `/.env`, `/.git`, `/wp-login.php`, `/phpmyadmin`, and `/config`.

Each finding is assigned a severity (low / medium / high / critical) so responders can triage the critical items first.

## Features

- Robust parser for both **Common Log Format (CLF)** and **Combined Log Format**, producing structured, timezone-aware `LogEntry` records.
- Malformed lines are safely skipped and counted rather than crashing the scan.
- **Signature detection** across the request path, query string, and user-agent, with URL-decoding (`%xx` and `+`) to defeat basic encoding evasion.
- **Behavioral detection** across the whole log: high request-rate per IP, high 4xx-ratio enumeration (gated on both a minimum count and a ratio), and sensitive-path access — deduplicated per IP/path.
- **Severity scoring** with filtering via `--min-severity`.
- Output as a **grouped text report** or **machine-readable JSON** for piping into other tooling.
- Configurable thresholds (`--rate-threshold`, `--fourxx-threshold`).
- **Zero third-party dependencies** — Python standard library only, Python 3.9+.
- **49 unit tests** with continuous integration across Python 3.9, 3.11, and 3.12.

## Architecture

LogSentry is a small package with a clean, one-way data flow:

```
access.log ──► parser ──► [LogEntry] ──► detectors ──► [Finding] ──► report ──► text / JSON
                                    ▲
                              signatures
```

- **`logsentry/parser.py`** — `parse_line()` turns a raw log line into a `LogEntry` dataclass (ip, timestamp, method, path, status, size, referer, user-agent); `parse_file()` streams entries and skips malformed lines; `parse_file_with_stats()` also returns total/skipped counts.
- **`logsentry/signatures.py`** — the `Signature` dataclass and the `SIGNATURES` catalogue of compiled regexes grouped by category; `scan_entry()` matches a single entry against every signature.
- **`logsentry/detectors.py`** — the `Finding` dataclass, `run_signature_detection()` (per-request), `run_behavioral_detection()` (cross-entry heuristics with dedup), and `detect_all()` which combines both and applies severity filtering and sorting.
- **`logsentry/report.py`** — `build_report()` assembles metadata plus counts by severity and category; `render_text()` and `render_json()` produce the two output formats.
- **`logsentry/cli.py`** — the argparse front end (`main()`), exposing the `scan` subcommand and its flags. Returns a non-zero exit code on file-read errors.

## Installation

Requires Python 3.9 or newer. No external dependencies.

```bash
git clone <your-repo-url>
cd "LogSentry"

# Optional: install as a console script named `logsentry`
pip install -e .

# Or just run it in place — the standard library is all it needs.
```

## Usage

Run against the bundled sample log:

```bash
python -m logsentry.cli scan data/sample_access.log --format text
```

```
======================================================================
LogSentry Threat Report
======================================================================
Lines: 32 total | 31 parsed | 1 skipped
Findings: 25
By severity: critical=4, high=11, medium=10

----------------------------------------------------------------------
[CRITICAL] (4)
----------------------------------------------------------------------
SOURCE IP        CATEGORY               DETAIL
203.0.113.55     SQL Injection          SQLi UNION SELECT | GET /products?id=1+UNION+SELECT+username,password+FROM+users
203.0.113.99     Path Traversal         Sensitive file target (/etc/passwd) | GET /download?file=../../../../etc/passwd
```

Emit JSON and only show high-severity-and-above findings:

```bash
python -m logsentry.cli scan data/sample_access.log --format json --min-severity high
```

```json
{
  "metadata": { "total_lines": 32, "parsed": 31, "skipped": 1, "total_findings": 15 },
  "counts_by_severity": { "critical": 4, "high": 11 },
  "findings": [
    {
      "source_ip": "203.0.113.55",
      "category": "SQL Injection",
      "severity": "critical",
      "description": "SQL Injection matched signature 'SQLi UNION SELECT'",
      "evidence": "GET /products?id=1+UNION+SELECT+username,password+FROM+users",
      "timestamp": "2026-08-12T08:03:44-04:00"
    }
  ]
}
```

Tune the behavioral thresholds:

```bash
# Flag any IP with more than 50 requests, or 10+ 4xx responses
python -m logsentry.cli scan data/sample_access.log --rate-threshold 50 --fourxx-threshold 10
```

If installed via `pip install -e .`, the same commands are available as `logsentry scan ...`.

### Flags

| Flag | Description |
|------|-------------|
| `--format {text,json}` | Output format (default: `text`). |
| `--min-severity {low,medium,high,critical}` | Only show findings at or above this severity. |
| `--rate-threshold N` | Requests-per-IP above which an IP is flagged for high request rate. |
| `--fourxx-threshold N` | Minimum 4xx count per IP before the enumeration heuristic applies. |

## Running Tests

```bash
pip install pytest
pytest -q
```

The suite contains **49 tests** covering the parser, signatures, behavioral detectors, report rendering, and CLI exit codes. Continuous integration runs the full suite on **Python 3.9, 3.11, and 3.12** via GitHub Actions (`.github/workflows/ci.yml`).

## Ethical & Legal Note

LogSentry is a **defensive** tool. Only analyze logs from systems you own or are explicitly authorized to assess. Access logs can contain personal data (IP addresses, request paths, user agents) subject to privacy regulations — handle them accordingly. Do not use this tool, or the traffic patterns it documents, against systems without permission. Detection of an attack signature indicates a *request was made*, not that it succeeded; always corroborate findings with additional evidence before acting.

## Resume Bullet

Built **LogSentry**, a dependency-free Python CLI that parses Apache/Nginx Common and Combined Log Format access logs and flags web attacks — SQL injection, XSS, path traversal (including percent-encoded evasion), command injection, offensive-scanner user-agents, and high-4xx enumeration/brute-force — assigning each finding a severity (low→critical) and emitting prioritized text or machine-readable JSON reports; hardened with **49 unit tests** and a GitHub Actions CI matrix across **Python 3.9, 3.11, and 3.12**.
