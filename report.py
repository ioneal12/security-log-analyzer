from __future__ import annotations

import csv
from collections import Counter
from pathlib import Path
from typing import Any

from parsers import Event
from detectors import FlaggedEvent

def _risk_score(flagged: list[FlaggedEvent]) -> int:
    score = 0
    for f in flagged:
        if f.severity == "HIGH":
            score += 10
        elif f.severity == "MEDIUM":
            score += 5
        else:
            score += 2
    return score

def _risk_level(score: int) -> str:
    if score >= 40:
        return "HIGH"
    if score >= 15:
        return "MEDIUM"
    return "LOW"

def summarize(events: list[Event], flagged_events: list[FlaggedEvent], log_type: str, log_file: str) -> dict[str, Any]:
    suspicious_ips = [f.ip for f in flagged_events if f.ip]
    ip_counts = Counter(suspicious_ips)

    score = _risk_score(flagged_events)
    level = _risk_level(score)

    return {
        "meta": {"log_type": log_type, "log_file": log_file},
        "stats": {
            "total_events": len(events),
            "flagged_events": len(flagged_events),
            "unique_suspicious_ips": len(ip_counts),
        },
        "risk": {"score": score, "level": level},
        "top_suspicious_ips": ip_counts.most_common(20),
        "flagged": [
            {
                "ts": f.ts,
                "ip": f.ip,
                "category": f.category,
                "severity": f.severity,
                "summary": f.summary,
                "evidence": f.evidence,
            }
            for f in flagged_events
        ],
    }

def to_csv(flagged_events: list[FlaggedEvent], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["ts", "ip", "category", "severity", "summary", "evidence"])
        for fe in flagged_events:
            w.writerow([fe.ts, fe.ip, fe.category, fe.severity, fe.summary, " | ".join(fe.evidence)])
