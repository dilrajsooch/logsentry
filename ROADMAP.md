# LogSentry Roadmap

Planned direction for LogSentry, organized by horizon. Items are aspirational and subject to change.

## Near-term

- **Custom signature config** — load additional signature rules from a user-supplied YAML/JSON file so teams can add app-specific patterns without editing source.
- **Allowlist / denylist** — suppress findings from known-good IPs (monitoring, health checks) and force-flag known-bad ones.
- **Expanded scanner UA catalogue** — cover more offensive tooling (feroxbuster, gobuster, ffuf, Burp Suite, ZAP) and generic bot heuristics.
- **GeoIP enrichment** — annotate source IPs with country/ASN for faster triage (optional, offline database).
- **Per-finding remediation hints** — short guidance attached to each category.

## Mid-term

- **Streaming / tail mode** — follow a live log file (`--follow`) and emit findings in real time.
- **Additional log formats** — Nginx JSON logs, syslog, and AWS/ELB access-log formats via pluggable parsers.
- **Rate-limiting & burst alerts** — time-windowed request-rate analysis rather than whole-file counts, to catch short bursts.
- **Configurable output sinks** — write findings to a file, syslog, or webhook in addition to stdout.
- **Baseline/anomaly thresholds** — auto-derive per-IP request-rate baselines instead of static thresholds.

## Long-term

- **SIEM integration** — native export to Splunk HEC, Elastic, or a generic OpenTelemetry pipeline.
- **ML-based anomaly scoring** — unsupervised models over request features to catch novel attacks that no signature covers.
- **Correlation across sources** — join access logs with auth logs and firewall logs to build attacker timelines.
- **Web dashboard** — a lightweight local UI for browsing, filtering, and triaging findings interactively.
- **Rule-pack sharing** — a community format for publishing and importing signature packs.
