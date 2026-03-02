#!/usr/bin/env python3
"""
Security Log Analyzer (Mini SIEM)

Usage examples:
  python analyzer.py --type auth --log logs/sample_auth.log --out out_report.json
  python analyzer.py --type apache --log logs/sample_access.log --out out_report.json --csv out_events.csv
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from parsers import parse_auth_log, parse_apache_access_log
from detectors import (
    detect_auth_bruteforce,
    detect_auth_spraying,
    detect_apache_404_spike,
    detect_sensitive_endpoint_hits,
)
from report import summarize, to_csv


def load_endpoints(path: Path) -> list[str]:
    endpoints: list[str] = []
    if not path.exists():
        return endpoints
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        endpoints.append(s)
    return endpoints


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Analyze auth or Apache logs to flag suspicious activity and generate a report."
    )
    parser.add_argument("--type", choices=["auth", "apache"], required=True, help="Log type.")
    parser.add_argument("--log", required=True, help="Path to log file.")
    parser.add_argument("--out", default="report.json", help="Output JSON report path.")
    parser.add_argument("--csv", default=None, help="Optional CSV path for flagged events.")
    parser.add_argument(
        "--endpoints",
        default="suspicious_endpoints.txt",
        help="File containing suspicious endpoints (one per line).",
    )

    # auth thresholds
    parser.add_argument("--bf-threshold", type=int, default=6, help="Failed logins per IP to flag brute force.")
    parser.add_argument("--bf-window-min", type=int, default=10, help="Time window (minutes) for brute force grouping.")

    # spraying thresholds
    parser.add_argument("--spray-users", type=int, default=4, help="Distinct usernames per IP to flag spraying.")
    parser.add_argument("--spray-window-min", type=int, default=15, help="Time window (minutes) for spraying grouping.")

    # apache thresholds
    parser.add_argument("--404-threshold", type=int, default=25, help="404s per IP to flag scanning.")
    parser.add_argument("--404-window-min", type=int, default=10, help="Time window (minutes) for 404 spike grouping.")

    args = parser.parse_args()

    log_path = Path(args.log)
    if not log_path.exists():
        raise SystemExit(f"Log file not found: {log_path}")

    endpoints = load_endpoints(Path(args.endpoints))

    flagged_events = []
    if args.type == "auth":
        events = parse_auth_log(log_path)
        flagged_events.extend(
            detect_auth_bruteforce(events, threshold=args.bf_threshold, window_minutes=args.bf_window_min)
        )
        flagged_events.extend(
            detect_auth_spraying(events, distinct_users=args.spray_users, window_minutes=args.spray_window_min)
        )
    else:
        events = parse_apache_access_log(log_path)
        flagged_events.extend(
            detect_apache_404_spike(events, threshold=args.__dict__["404_threshold"], window_minutes=args.__dict__["404_window_min"])
        )
        flagged_events.extend(detect_sensitive_endpoint_hits(events, endpoints=endpoints))

    report = summarize(events=events, flagged_events=flagged_events, log_type=args.type, log_file=str(log_path))

    out_path = Path(args.out)
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    if args.csv:
        to_csv(flagged_events, Path(args.csv))

    print("\n=== Security Log Analyzer ===")
    print(f"Log type: {args.type}")
    print(f"Log file: {log_path}")
    print(f"Total parsed events: {report['stats']['total_events']}")
    print(f"Flagged events: {report['stats']['flagged_events']}")
    print(f"Unique suspicious IPs: {report['stats']['unique_suspicious_ips']}")
    print(f"Risk level: {report['risk']['level']} (score: {report['risk']['score']})")
    print(f"JSON report written to: {out_path}")
    if args.csv:
        print(f"CSV written to: {args.csv}")

    if report["top_suspicious_ips"]:
        print("\nTop suspicious IPs:")
        for ip, count in report["top_suspicious_ips"][:10]:
            print(f"  {ip:>15}  {count} flagged events")

    print("")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
