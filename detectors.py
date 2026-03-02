from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import timedelta

from parsers import Event

@dataclass(frozen=True)
class FlaggedEvent:
    ts: str
    ip: str
    category: str
    severity: str  # LOW/MEDIUM/HIGH
    summary: str
    evidence: list[str]

def _within_window(events: list[Event], window_minutes: int) -> list[list[Event]]:
    if not events:
        return []
    groups: list[list[Event]] = []
    current: list[Event] = [events[0]]
    start_ts = events[0].ts

    for ev in events[1:]:
        if ev.ts - start_ts <= timedelta(minutes=window_minutes):
            current.append(ev)
        else:
            groups.append(current)
            current = [ev]
            start_ts = ev.ts

    groups.append(current)
    return groups

def detect_auth_bruteforce(events: list[Event], threshold: int = 6, window_minutes: int = 10) -> list[FlaggedEvent]:
    failed = [e for e in events if e.action == "FAILED_LOGIN" and e.ip]
    by_ip: dict[str, list[Event]] = defaultdict(list)
    for e in failed:
        by_ip[e.ip].append(e)

    flagged: list[FlaggedEvent] = []
    for ip, evs in by_ip.items():
        evs = sorted(evs, key=lambda x: x.ts)
        for group in _within_window(evs, window_minutes):
            if len(group) >= threshold:
                users = sorted({g.username for g in group if g.username})
                evidence = [g.detail for g in group[:10]]
                flagged.append(
                    FlaggedEvent(
                        ts=group[-1].ts.isoformat(sep=" "),
                        ip=ip,
                        category="AUTH_BRUTE_FORCE",
                        severity="HIGH",
                        summary=f"{len(group)} failed SSH logins within {window_minutes} min (users: {', '.join(users[:8])}{'...' if len(users)>8 else ''})",
                        evidence=evidence,
                    )
                )
    return flagged

def detect_auth_spraying(events: list[Event], distinct_users: int = 4, window_minutes: int = 15) -> list[FlaggedEvent]:
    failed = [e for e in events if e.action == "FAILED_LOGIN" and e.ip and e.username]
    by_ip: dict[str, list[Event]] = defaultdict(list)
    for e in failed:
        by_ip[e.ip].append(e)

    flagged: list[FlaggedEvent] = []
    for ip, evs in by_ip.items():
        evs = sorted(evs, key=lambda x: x.ts)
        for group in _within_window(evs, window_minutes):
            users = {g.username for g in group if g.username}
            if len(users) >= distinct_users and len(group) >= distinct_users:
                evidence = [g.detail for g in group[:10]]
                flagged.append(
                    FlaggedEvent(
                        ts=group[-1].ts.isoformat(sep=" "),
                        ip=ip,
                        category="AUTH_PASSWORD_SPRAYING",
                        severity="MEDIUM",
                        summary=f"Failed SSH logins for {len(users)} usernames within {window_minutes} min",
                        evidence=evidence,
                    )
                )
    return flagged

def detect_apache_404_spike(events: list[Event], threshold: int = 25, window_minutes: int = 10) -> list[FlaggedEvent]:
    notfounds = [e for e in events if e.action == "HTTP_404" and e.ip]
    by_ip: dict[str, list[Event]] = defaultdict(list)
    for e in notfounds:
        by_ip[e.ip].append(e)

    flagged: list[FlaggedEvent] = []
    for ip, evs in by_ip.items():
        evs = sorted(evs, key=lambda x: x.ts)
        for group in _within_window(evs, window_minutes):
            if len(group) >= threshold:
                evidence = [g.detail for g in group[:10]]
                flagged.append(
                    FlaggedEvent(
                        ts=group[-1].ts.isoformat(sep=" "),
                        ip=ip,
                        category="APACHE_404_SPIKE",
                        severity="MEDIUM",
                        summary=f"{len(group)} HTTP 404s within {window_minutes} min (possible scanning)",
                        evidence=evidence,
                    )
                )
    return flagged

def detect_sensitive_endpoint_hits(events: list[Event], endpoints: list[str]) -> list[FlaggedEvent]:
    if not endpoints:
        return []

    endpoint_set = set(endpoints)
    flagged: list[FlaggedEvent] = []

    for e in events:
        if not e.ip or e.source != "apache":
            continue
        if "->" not in e.detail:
            continue

        try:
            left = e.detail.split("->")[0].strip()
            parts = left.split(" ", 1)
            req_path = parts[1].strip() if len(parts) > 1 else ""
        except Exception:
            continue

        hit = req_path in endpoint_set or any(
            req_path.startswith(ep.rstrip("*")) for ep in endpoint_set if ep.endswith("*")
        )
        if hit:
            flagged.append(
                FlaggedEvent(
                    ts=e.ts.isoformat(sep=" "),
                    ip=e.ip,
                    category="SENSITIVE_ENDPOINT_HIT",
                    severity="HIGH",
                    summary=f"Request to suspicious endpoint: {req_path}",
                    evidence=[e.detail],
                )
            )

    return flagged
