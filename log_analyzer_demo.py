#!/usr/bin/env python3
"""
A memory-conscious, streaming access-log analyzer that flags classic web
pentest artifacts (LFI/traversal, SQLi, XSS, directory brute-forcing, and
credential-stuffing success) and emits three deliverables:

  1. A structured JSON alert feed (one object per finding, OWASP-tagged)
  2. A clean Markdown incident report
  3. A ready-to-run mitigation shell script (ufw deny rules)

Design notes
------------
* Log lines are streamed with a generator (`stream_log_lines`) — the file
  is never fully loaded into memory, so this scales to multi-GB logs.
* Time-windowed state (404 spikes, 401 brute-force runs) is kept in
  `collections.deque`, trimmed on every event so memory stays O(window),
  not O(log size).
* All regex, thresholds, sensitive paths, scanner signatures, and IP
  whitelists live in config.yaml — nothing detection-related is hardcoded.
* Malformed lines are caught and logged via the `logging` module and
  skipped; a single bad line never crashes a run.

Usage
-----
    python3 log_analyzer.py --log access.log --config config.yaml
    python3 log_analyzer.py --log access.log --follow      # tail -f style
    cat access.log | python3 log_analyzer.py --log -       # stdin
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import sys
import time
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from urllib.parse import unquote

try:
    import yaml
except ImportError:
    sys.exit("Missing dependency: pyyaml. Install with: pip install pyyaml")


# Logging setup — parse failures are warnings, never crashes.
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("log_sentinel")


# Log line parsing

# Matches Apache/Nginx "common" and "combined" log formats. The request line
# is captured as one raw block (not \S+) because malicious or malformed
# requests routinely contain literal, unencoded spaces -- e.g. a raw
# "' OR 1=1 --" payload or a malformed client request line. Splitting it
# strictly on whitespace would silently truncate the very payloads we're
# trying to catch. The trailing referer/UA group is optional so the same
# regex parses both "common" and "combined" formats.
ACCESS_LOG_PATTERN = re.compile(
    r'(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<timestamp>[^\]]+)\]\s+'
    r'"(?P<request_line>[^"]*)"\s+'
    r'(?P<status>\d{3})\s+(?P<size>\S+)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<user_agent>[^"]*)")?'
)

# Splits a captured request line ("GET /path?x=1 HTTP/1.1") into its parts.
# Non-greedy path capture anchored on a trailing HTTP/x.x token correctly
# keeps embedded spaces (payloads) inside the path instead of truncating it.
REQUEST_LINE_PATTERN = re.compile(
    r'^(?P<method>[A-Za-z]+)\s+(?P<path>.+?)\s+(?P<protocol>HTTP/\d(?:\.\d)?)$',
    re.IGNORECASE,
)

TIMESTAMP_FORMAT = "%d/%b/%Y:%H:%M:%S %z"


def parse_request_line(request_line: str) -> tuple[str, str, str]:
    """Splits 'METHOD /path HTTP/1.1' into (method, path, protocol).
    Falls back gracefully for malformed clients that omit the protocol
    token entirely (seen from some scanners and broken bots)."""
    match = REQUEST_LINE_PATTERN.match(request_line)
    if match:
        return match.group("method").upper(), match.group("path"), match.group("protocol")

    parts = request_line.split(" ", 1)
    method = parts[0].upper() if parts and parts[0] else "UNKNOWN"
    path = parts[1] if len(parts) > 1 else "/"
    return method, path, ""


@dataclass
class LogEntry:
    ip: str
    timestamp: datetime
    method: str
    raw_path: str
    decoded_path: str
    protocol: str
    status: int
    size: str
    referer: str
    user_agent: str
    raw_line: str
    line_number: int


def stream_log_lines(path: str, follow: bool = False):
    """
    Generator that yields raw log lines one at a time.

    Supports a real file, '-' for stdin, and --follow (tail -f semantics)
    for live log monitoring without ever holding the whole file in memory.
    """
    if path == "-":
        for line in sys.stdin:
            yield line.rstrip("\n")
        return

    with open(path, "r", errors="replace") as fh:
        if follow:
            fh.seek(0, os.SEEK_END)
            while True:
                line = fh.readline()
                if not line:
                    time.sleep(0.5)
                    continue
                yield line.rstrip("\n")
        else:
            for line in fh:
                yield line.rstrip("\n")


def _decode(text: str) -> str:
    """URL-decode twice to catch single and double percent-encoded payloads
    (e.g. ../ encoded as %2e%2e%2f, or %2527 double-encoded quotes)."""
    try:
        return unquote(unquote(text))
    except Exception:
        return text


def parse_log_line(line: str, line_number: int) -> LogEntry | None:
    """Parse one raw line into a LogEntry, or return None if it doesn't
    match the expected format. Real-world logs are messy, so this never
    raises for malformed input -- callers wrap it for safety regardless."""
    match = ACCESS_LOG_PATTERN.match(line)
    if not match:
        return None

    fields = match.groupdict()
    timestamp = datetime.strptime(fields["timestamp"], TIMESTAMP_FORMAT)
    status = int(fields["status"])
    method, raw_path, protocol = parse_request_line(fields["request_line"])

    return LogEntry(
        ip=fields["ip"],
        timestamp=timestamp,
        method=method,
        raw_path=raw_path,
        decoded_path=_decode(raw_path),
        protocol=protocol,
        status=status,
        size=fields["size"],
        referer=fields.get("referer") or "-",
        user_agent=fields.get("user_agent") or "-",
        raw_line=line,
        line_number=line_number,
    )


def parse_entries(lines):
    """Wrap parse_log_line with exception handling so a single malformed,
    truncated, or encoding-broken line is logged and skipped, never fatal."""
    for line_number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        try:
            entry = parse_log_line(line, line_number)
        except Exception as exc:  # noqa: BLE001 - intentionally broad: never crash on bad input
            log.warning("Line %d: failed to parse (%s) -- skipping. Raw: %.120s",
                        line_number, exc, line)
            continue
        if entry is None:
            log.warning("Line %d: does not match expected log format -- skipping. Raw: %.120s",
                        line_number, line)
            continue
        yield entry


# =============================================================================
# Config loading
# =============================================================================

def load_config(path: str) -> dict:
    with open(path, "r") as fh:
        cfg = yaml.safe_load(fh)

    # Pre-compile every payload regex once, case-insensitively.
    for _category, rule in cfg["detection"].items():
        rule["compiled"] = [re.compile(p, re.IGNORECASE) for p in rule["patterns"]]

    cfg["user_agent_classification"]["scanners"] = [
        s.lower() for s in cfg["user_agent_classification"]["scanners"]
    ]
    cfg["whitelist_ips"] = set(cfg.get("whitelist_ips", []) or [])
    return cfg


def classify_user_agent(user_agent: str, scanner_signatures: list[str]) -> str:
    """Returns a short classification label used to enrich every alert."""
    if not user_agent or user_agent == "-":
        return "empty/unknown"
    ua_lower = user_agent.lower()
    for sig in scanner_signatures:
        if sig in ua_lower:
            return f"automated_tool:{sig}"
    if any(b in ua_lower for b in ("mozilla", "chrome", "safari", "firefox", "edge")):
        return "browser/likely-human"
    return "other/unclassified"


# =============================================================================
# Detection engine
# =============================================================================

class ThreatDetector:
    """
    Stateful detector. Holds only bounded, time-windowed state per IP
    (deques trimmed on every event), so memory stays flat regardless of
    how long the stream runs.
    """

    def __init__(self, config: dict, on_alert=None):
        self.config = config
        self.on_alert = on_alert  # optional callback, fired the instant an alert fires
        self.scanner_signatures = config["user_agent_classification"]["scanners"]
        self.whitelist = config["whitelist_ips"]

        bf = config["bruteforce"]
        self.bf_window = timedelta(seconds=bf["window_seconds"])
        self.bf_threshold = bf["threshold_404"]
        self.sensitive_dirs = [d.lower() for d in bf["sensitive_dirs"]]

        cs = config["credential_stuffing"]
        self.cs_window = timedelta(seconds=cs["window_seconds"])
        self.cs_threshold = cs["threshold_401"]

        # Sliding-window state, all bounded by collections.deque
        self._404_window: dict[str, deque] = defaultdict(deque)        # ip -> deque[(ts, path)]
        self._401_window: dict[str, deque] = defaultdict(deque)        # ip -> deque[ts]
        self._cred_stuff_armed: dict[str, datetime] = {}               # ip -> ts when armed
        self._last_dirbrute_alert: dict[str, datetime] = {}            # ip -> ts, de-dupe spam
        self._ua_flagged_ips: set[str] = set()                         # de-dupe UA alerts per IP

        self.alerts: list[dict] = []
        self.stats = defaultdict(int)

    # -- public entry point ---------------------------------------------

    def process(self, entry: LogEntry) -> None:
        self.stats["total_requests"] += 1
        if entry.ip in self.whitelist:
            self.stats["whitelisted_skipped"] += 1
            return

        self._check_payload_attacks(entry)
        self._check_scanner_user_agent(entry)
        self._check_directory_bruteforce(entry)
        self._check_credential_stuffing(entry)

    # -- individual rules --------------------------------------------------

    def _check_payload_attacks(self, entry: LogEntry) -> None:
        haystack = entry.decoded_path
        for category, rule in self.config["detection"].items():
            for pattern in rule["compiled"]:
                m = pattern.search(haystack)
                if m:
                    self._raise_alert(
                        entry=entry,
                        alert_type=rule["description"],
                        severity=rule["severity"],
                        owasp_tag=rule["owasp_tag"],
                        evidence={
                            "matched_pattern": pattern.pattern,
                            "matched_text": m.group(0)[:120],
                            "decoded_path": haystack[:300],
                        },
                    )
                    break  # one alert per category per request is enough

    def _check_scanner_user_agent(self, entry: LogEntry) -> None:
        classification = classify_user_agent(entry.user_agent, self.scanner_signatures)
        if classification.startswith("automated_tool:") and entry.ip not in self._ua_flagged_ips:
            self._ua_flagged_ips.add(entry.ip)
            tool = classification.split(":", 1)[1]
            self._raise_alert(
                entry=entry,
                alert_type="Automated Scanning Tool Detected",
                severity="medium",
                owasp_tag="A07:2021 - Identification and Authentication Failures (Recon)",
                evidence={"detected_tool": tool, "user_agent": entry.user_agent},
            )

    def _check_directory_bruteforce(self, entry: LogEntry) -> None:
        if entry.status != 404:
            return

        window = self._404_window[entry.ip]
        window.append((entry.timestamp, entry.raw_path))
        while window and entry.timestamp - window[0][0] > self.bf_window:
            window.popleft()

        if len(window) < self.bf_threshold:
            return

        sensitive_hits = [p for _, p in window if self._touches_sensitive_dir(p)]
        if not sensitive_hits:
            return

        # De-dupe: only one alert per IP per window, not one per request.
        last = self._last_dirbrute_alert.get(entry.ip)
        if last and entry.timestamp - last <= self.bf_window:
            return
        self._last_dirbrute_alert[entry.ip] = entry.timestamp

        self._raise_alert(
            entry=entry,
            alert_type="Directory / Bot Brute-Forcing",
            severity="medium",
            owasp_tag="A05:2021 - Security Misconfiguration",
            evidence={
                "404_count_in_window": len(window),
                "window_seconds": self.bf_window.total_seconds(),
                "sensitive_paths_probed": sorted(set(sensitive_hits))[:10],
            },
        )

    def _check_credential_stuffing(self, entry: LogEntry) -> None:
        if entry.status == 401:
            window = self._401_window[entry.ip]
            window.append(entry.timestamp)
            while window and entry.timestamp - window[0] > self.cs_window:
                window.popleft()
            if len(window) >= self.cs_threshold:
                self._cred_stuff_armed[entry.ip] = entry.timestamp
            return

        if entry.status == 200:
            armed_at = self._cred_stuff_armed.get(entry.ip)
            if armed_at and entry.timestamp - armed_at <= self.cs_window:
                self._raise_alert(
                    entry=entry,
                    alert_type="DANGER ZONE: Credential Stuffing Success",
                    severity="critical",
                    owasp_tag="A07:2021 - Identification and Authentication Failures",
                    evidence={
                        "failed_401_count": self.cs_threshold,
                        "window_seconds": self.cs_window.total_seconds(),
                        "narrative": (
                            f"{entry.ip} issued {self.cs_threshold}+ failed logins (401) "
                            f"then received 200 OK on {entry.raw_path} -- likely "
                            "successful brute-force / credential-stuffing login."
                        ),
                    },
                )
                # Reset so we don't re-fire on every subsequent 200 from this IP.
                del self._cred_stuff_armed[entry.ip]

    # -- helpers ------------------------------------------------------------

    def _touches_sensitive_dir(self, path: str) -> bool:
        path_lower = path.lower()
        return any(d in path_lower for d in self.sensitive_dirs)

    def _raise_alert(self, entry: LogEntry, alert_type: str, severity: str,
                      owasp_tag: str, evidence: dict) -> None:
        alert = {
            "alert_id": str(uuid.uuid4()),
            "timestamp": entry.timestamp.isoformat(),
            "source_ip": entry.ip,
            "alert_type": alert_type,
            "severity": severity,
            "owasp_tag": owasp_tag,
            "request": {
                "method": entry.method,
                "path": entry.raw_path,
                "status": entry.status,
            },
            "user_agent": entry.user_agent,
            "user_agent_classification": classify_user_agent(entry.user_agent, self.scanner_signatures),
            "evidence": evidence,
            "raw_log_line": entry.raw_line[:300],
            "recommended_mitigation": self.config["mitigation"]["command_template"].format(ip=entry.ip),
        }
        self.alerts.append(alert)
        self.stats[f"alerts_{severity}"] += 1
        self.stats["alerts_total"] += 1
        if self.on_alert:
            self.on_alert(alert)


# =============================================================================
# Report generation
# =============================================================================

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def write_json_report(alerts: list[dict], path: str) -> None:
    with open(path, "w") as fh:
        json.dump(alerts, fh, indent=2)


def write_markdown_report(alerts: list[dict], stats: dict, path: str) -> None:
    by_type = defaultdict(list)
    by_ip = defaultdict(list)
    for a in alerts:
        by_type[a["alert_type"]].append(a)
        by_ip[a["source_ip"]].append(a)

    lines = []
    lines.append("# Security Log Analysis Report")
    lines.append(f"\nGenerated: {datetime.now().isoformat(timespec='seconds')}\n")

    lines.append("## Summary")
    lines.append(f"- Total requests processed: **{stats.get('total_requests', 0)}**")
    lines.append(f"- Total alerts raised: **{stats.get('alerts_total', 0)}**")
    lines.append(f"  - Critical: {stats.get('alerts_critical', 0)}")
    lines.append(f"  - High: {stats.get('alerts_high', 0)}")
    lines.append(f"  - Medium: {stats.get('alerts_medium', 0)}")
    lines.append(f"  - Low: {stats.get('alerts_low', 0)}")
    lines.append(f"- Distinct offending IPs: **{len(by_ip)}**\n")

    lines.append("## Top Offending IPs")
    lines.append("| IP | Alerts | Highest Severity | Alert Types |")
    lines.append("|---|---|---|---|")
    ranked_ips = sorted(by_ip.items(), key=lambda kv: len(kv[1]), reverse=True)
    for ip, ip_alerts in ranked_ips[:15]:
        highest = min(ip_alerts, key=lambda a: SEVERITY_ORDER.get(a["severity"], 9))["severity"]
        types = ", ".join(sorted({a["alert_type"] for a in ip_alerts}))
        lines.append(f"| {ip} | {len(ip_alerts)} | {highest} | {types} |")
    lines.append("")

    lines.append("## Findings by Category")
    for alert_type, type_alerts in sorted(by_type.items(), key=lambda kv: -len(kv[1])):
        owasp = type_alerts[0]["owasp_tag"]
        lines.append(f"\n### {alert_type}  ({len(type_alerts)} occurrence(s))")
        lines.append(f"*OWASP mapping: {owasp}*\n")
        lines.append("| Time | Source IP | Request | UA Classification |")
        lines.append("|---|---|---|---|")
        for a in type_alerts[:20]:
            req = f"{a['request']['method']} {a['request']['path']} -> {a['request']['status']}"
            lines.append(
                f"| {a['timestamp']} | {a['source_ip']} | `{req[:80]}` | {a['user_agent_classification']} |"
            )
        if len(type_alerts) > 20:
            lines.append(f"| ... | *{len(type_alerts) - 20} more occurrence(s) omitted* | | |")

    lines.append("\n## Critical Alerts -- Immediate Action Recommended")
    criticals = [a for a in alerts if a["severity"] == "critical"]
    if not criticals:
        lines.append("\nNone detected in this log window.")
    for a in criticals:
        lines.append(f"\n- **{a['alert_type']}** from `{a['source_ip']}` at {a['timestamp']}")
        narrative = a["evidence"].get("narrative")
        if narrative:
            lines.append(f"  - {narrative}")
        lines.append(f"  - Mitigation: `{a['recommended_mitigation']}`")

    with open(path, "w") as fh:
        fh.write("\n".join(lines) + "\n")


def write_mitigation_script(alerts: list[dict], whitelist: set, path: str) -> None:
    """Generates a deduplicated, commented shell script of ufw deny rules
    for every IP that produced a high or critical severity alert."""
    actionable = [a for a in alerts if a["severity"] in ("high", "critical")]
    by_ip = defaultdict(list)
    for a in actionable:
        if a["source_ip"] not in whitelist:
            by_ip[a["source_ip"]].append(a)

    lines = [
        "#!/usr/bin/env bash",
        "# Auto-generated by log_sentinel.py -- review before running in production.",
        f"# Generated: {datetime.now().isoformat(timespec='seconds')}",
        f"# {len(by_ip)} IP(s) flagged with high/critical severity findings.",
        "set -e",
        "",
    ]

    for ip, ip_alerts in sorted(by_ip.items(), key=lambda kv: -len(kv[1])):
        reasons = sorted({a["alert_type"] for a in ip_alerts})
        lines.append(f"# {ip} -- {len(ip_alerts)} alert(s): {', '.join(reasons)}")
        lines.append(f"sudo ufw deny from {ip} to any")
        lines.append("")

    if not by_ip:
        lines.append("# No high/critical severity offenders found -- nothing to block.")

    with open(path, "w") as fh:
        fh.write("\n".join(lines) + "\n")
    os.chmod(path, 0o755)


# =============================================================================
# CLI
# =============================================================================

def main():
    parser = argparse.ArgumentParser(description="Stream and analyze a web server access log for attack signatures.")
    parser.add_argument("--log", default="sample_access.log", help="Path to access log, or '-' for stdin.")
    parser.add_argument("--config", default="config.yaml", help="Path to config.yaml.")
    parser.add_argument("--output-dir", default="output", help="Directory to write reports into.")
    parser.add_argument("--follow", action="store_true", help="Tail the log live (like tail -f) instead of exiting at EOF.")
    parser.add_argument("--quiet", action="store_true", help="Suppress real-time per-alert stdout printing.")
    args = parser.parse_args()

    config = load_config(args.config)
    os.makedirs(args.output_dir, exist_ok=True)

    def print_alert_live(alert: dict):
        if not args.quiet:
            print(json.dumps(alert))

    detector = ThreatDetector(config, on_alert=print_alert_live)

    log.info("Starting analysis of %s (follow=%s)", args.log, args.follow)
    try:
        for entry in parse_entries(stream_log_lines(args.log, follow=args.follow)):
            detector.process(entry)
    except KeyboardInterrupt:
        log.info("Interrupted by user -- writing final reports before exit.")
    except FileNotFoundError:
        log.error("Log file not found: %s", args.log)
        sys.exit(1)

    json_path = os.path.join(args.output_dir, "alerts.json")
    md_path = os.path.join(args.output_dir, "security_report.md")
    sh_path = os.path.join(args.output_dir, "mitigate.sh")

    write_json_report(detector.alerts, json_path)
    write_markdown_report(detector.alerts, detector.stats, md_path)
    write_mitigation_script(detector.alerts, detector.whitelist, sh_path)

    log.info(
        "Done. %d requests processed, %d alerts raised. Reports written to %s/",
        detector.stats["total_requests"], detector.stats["alerts_total"], args.output_dir,
    )


if __name__ == "__main__":
    main()
