from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Optional

@dataclass(frozen=True)
class Event:
    ts: datetime
    source: str  # "auth" or "apache"
    ip: Optional[str]
    username: Optional[str]
    action: str
    detail: str


_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12
}

def _parse_syslog_timestamp(line: str, default_year: int) -> Optional[datetime]:
    try:
        m = re.match(r"^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(\d{1,2})\s+(\d\d):(\d\d):(\d\d)", line)
        if not m:
            return None
        month = _MONTHS[m.group(1)]
        day = int(m.group(2))
        hh = int(m.group(3))
        mm = int(m.group(4))
        ss = int(m.group(5))
        return datetime(default_year, month, day, hh, mm, ss)
    except Exception:
        return None

_AUTH_FAILED_RE = re.compile(
    r"Failed password for (invalid user )?(?P<user>[\w\-\.\@]+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)
_AUTH_ACCEPT_RE = re.compile(
    r"Accepted password for (?P<user>[\w\-\.\@]+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)

def parse_auth_log(path: Path, default_year: Optional[int] = None) -> list[Event]:
    text = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    if default_year is None:
        default_year = datetime.now().year

    events: list[Event] = []
    for line in text:
        ts = _parse_syslog_timestamp(line, default_year)
        if not ts:
            continue

        m_fail = _AUTH_FAILED_RE.search(line)
        if m_fail:
            events.append(
                Event(
                    ts=ts,
                    source="auth",
                    ip=m_fail.group("ip"),
                    username=m_fail.group("user"),
                    action="FAILED_LOGIN",
                    detail=line.strip(),
                )
            )
            continue

        m_ok = _AUTH_ACCEPT_RE.search(line)
        if m_ok:
            events.append(
                Event(
                    ts=ts,
                    source="auth",
                    ip=m_ok.group("ip"),
                    username=m_ok.group("user"),
                    action="ACCEPTED_LOGIN",
                    detail=line.strip(),
                )
            )
            continue

    return sorted(events, key=lambda e: e.ts)

_APACHE_RE = re.compile(
    r'^(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+\S+\s+\S+\s+\[(?P<dt>[^]]+)\]\s+"(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+HTTP/[^"]+"\s+(?P<status>\d{3})\s+(?P<size>\S+)'
)

def _parse_apache_dt(dt_str: str) -> Optional[datetime]:
    try:
        main = dt_str.split(" ")[0]
        return datetime.strptime(main, "%d/%b/%Y:%H:%M:%S")
    except Exception:
        return None

def parse_apache_access_log(path: Path) -> list[Event]:
    lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    events: list[Event] = []

    for line in lines:
        m = _APACHE_RE.match(line)
        if not m:
            continue
        ts = _parse_apache_dt(m.group("dt"))
        if not ts:
            continue

        ip = m.group("ip")
        method = m.group("method")
        req_path = m.group("path")
        status = int(m.group("status"))

        action = "HTTP_REQUEST"
        if status == 404:
            action = "HTTP_404"

        events.append(
            Event(
                ts=ts,
                source="apache",
                ip=ip,
                username=None,
                action=action,
                detail=f"{method} {req_path} -> {status}",
            )
        )

    return sorted(events, key=lambda e: e.ts)
