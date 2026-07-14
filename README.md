# log_analyzer

A memory-conscious, streaming access-log analyzer that detects classic web-pentest artifacts and turns them into actionable output: structured JSON alerts, a Markdown incident report, and a ready-to-run `ufw` mitigation script.

## What it catches

| Category | Logic |
|---|---|
| Directory Traversal / LFI | Regex on decoded path: `../../`, `/etc/passwd`, `php://filter`, etc. |
| SQL Injection | Regex: `' OR 1=1`, `--`, `UNION SELECT`, `SLEEP()`, `information_schema` |
| XSS | Regex: `<script`, `onload=`, `onerror=`, `<img ... src`, `document.cookie` |
| Bot / Directory Brute-Forcing | Sliding window: N+ 404s from one IP in a time window **and** at least one probed path matches a sensitive-directory list (`/admin`, `/.env`, `/config`, ...) |
| **Danger Zone** — Credential Stuffing Success | Sliding window: 20+ `401`s from one IP, immediately followed by a `200` |
| Automated tool recon | User-Agent substring match against known scanner signatures (sqlmap, nikto, nmap, gobuster, ...) |

Every alert is enriched with an OWASP Top 10 (2021) tag and a User-Agent classification, and carries a one-line mitigation command.

## Quick start

```bash
pip install pyyaml

# Analyze a finished log file
python3 log_analyzer.py --log sample_access.log --config config.yaml --output-dir output

# Pipe a log in from stdin
cat access.log | python3 log_analyzer.py --log - --config config.yaml

# Tail a live log (tail -f semantics) and alert in real time
python3 log_analyzer.py --log /var/log/nginx/access.log --follow
```

Outputs land in `--output-dir` (default `output/`):
- `alerts.json` — full structured alert feed
- `security_report.md` — human-readable incident report
- `mitigate.sh` — `chmod +x` shell script of `ufw deny` rules for every
  high/critical-severity offending IP (whitelisted IPs are always skipped)

With `--follow`, each alert is also printed to stdout as one JSON line the
moment it's detected, so it can be piped into `jq`, a SIEM forwarder, etc.
Press Ctrl+C to stop tailing; the three report files are still written on
exit.

## Why it's built this way

- Generators, not full reads. stream_log_lines() yields one line at a time, so a 10 GB log file uses the same memory as a 10-line one.

- Bounded state. Time-windowed counters (404 spikes, 401 brute-force runs) live in collections.deque, trimmed on every event. Memory is O(time window), never O(log size) — the process can run against a log tail forever without growing.

- Data-Driven Dynamic Parsing: Timestamps are no longer bound to a hardcoded layout. The engine utilizes a dynamic parsing matrix driven entirely by config.yaml, allowing it to adapt to multiple enterprise log formats (Apache, Nginx, or custom variations) on the fly without changing a single line of Python code.

- Nothing detection-related is hardcoded. Every regex, threshold, sensitive path, scanner signature, and whitelisted IP lives in config.yaml. Tune detection without touching code.

- Never crashes on bad input. Real logs have truncated lines, bad timestamps, and non-standard formats. Every parse failure is caught, logged via the logging module with the offending line number, and skipped — the run continues.

- Space-tolerant request-line parsing. Naively splitting a request line on whitespace truncates payloads that themselves contain spaces (' OR 1=1 --, <img src=x onload=...>). The parser anchors on the trailing HTTP/x.x token instead, so the full payload survives intact for regex matching.

## Extending it

- Add support for a new log timestamp format: Append the `strftime`      
  pattern to the `timestamp_formats` list inside `config.yaml`.
- Add a new attack signature: add a pattern under `detection:` in
  `config.yaml` — no code change needed.
- Add a new scanner signature: append to
  `user_agent_classification.scanners`.
- Add a new sensitive directory to watch for brute-forcing: append to
  `bruteforce.sensitive_dirs`.
- Tighten/loosen brute-force or credential-stuffing sensitivity: edit
  `window_seconds` / `threshold_404` / `threshold_401`.
- Change the mitigation command (e.g. to `iptables` or a cloud WAF API
  call instead of `ufw`): edit `mitigation.command_template`.

## Files

- `log_analyzer.py` — the engine (parsing, detection, reporting, CLI)
- `config.yaml` — externalized regex/thresholds/whitelist
- `sample_access.log` — mock log with one example of every detection
  category mixed into benign traffic, plus a few malformed lines, so you
  can run the tool immediately without a real server log
