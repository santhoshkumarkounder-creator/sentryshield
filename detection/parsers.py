# SentryLog  -  Author: Santhoshkumar  (https://github.com/santhoshkumarkounder-creator/sentrylog)
# Licensed under the MIT License.
"""Log parsers for SentryLog.

Turns raw log lines from common sources (Linux SSH auth logs and
Apache/Nginx access logs) into a uniform list of ``LogEvent`` records that
the detection engine can reason about.

Each parser is deliberately tolerant: lines it does not recognise are
skipped rather than raising, so a messy real-world file still yields useful
events.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Iterable, Iterator, Optional

_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


@dataclass
class LogEvent:
    """A single normalised event extracted from a log line."""

    timestamp: datetime
    kind: str
    source_ip: Optional[str] = None
    username: Optional[str] = None
    status: Optional[int] = None
    path: Optional[str] = None
    method: Optional[str] = None
    raw: str = ""
    meta: dict = field(default_factory=dict)


# --- SSH / auth.log -------------------------------------------------------
_SSH_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"\S+\s+sshd\[\d+\]:\s+"
    r"(?P<result>Failed|Accepted)\s+\S+\s+for\s+(?:invalid user\s+)?"
    r"(?P<user>\S+)\s+from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+port\s+\d+",
    re.IGNORECASE,
)


def _syslog_time(mon: str, day: str, time: str, year: int) -> datetime:
    hh, mm, ss = (int(x) for x in time.split(":"))
    return datetime(year, _MONTHS[mon], int(day), hh, mm, ss)


def parse_ssh_line(line: str, year: int) -> Optional[LogEvent]:
    m = _SSH_RE.search(line)
    if not m:
        return None
    result = m.group("result").lower()
    kind = "ssh_failed_login" if result == "failed" else "ssh_accepted_login"
    invalid = "invalid user" in line.lower()
    return LogEvent(
        timestamp=_syslog_time(m.group("mon"), m.group("day"), m.group("time"), year),
        kind=kind,
        source_ip=m.group("ip"),
        username=m.group("user"),
        raw=line.rstrip("\n"),
        meta={"invalid_user": invalid},
    )


# --- Apache / Nginx combined access log ----------------------------------
_WEB_RE = re.compile(
    r"^(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+\S+\s+\S+\s+"
    r"\[(?P<ts>[^\]]+)\]\s+"
    r'"(?P<method>[A-Z]+)\s+(?P<path>[^\s"]+)[^"]*"\s+'
    r"(?P<status>\d{3})\s+\S+"
)

_WEB_TS_FMT = "%d/%b/%Y:%H:%M:%S %z"


def parse_web_line(line: str, year: int) -> Optional[LogEvent]:
    m = _WEB_RE.search(line)
    if not m:
        return None
    try:
        ts = datetime.strptime(m.group("ts"), _WEB_TS_FMT).replace(tzinfo=None)
    except ValueError:
        return None
    return LogEvent(
        timestamp=ts,
        kind="http_request",
        source_ip=m.group("ip"),
        status=int(m.group("status")),
        path=m.group("path"),
        method=m.group("method"),
        raw=line.rstrip("\n"),
    )


# --- Dispatcher -----------------------------------------------------------

def parse_lines(lines: Iterable[str], year: int, log_type: str = "auto") -> Iterator[LogEvent]:
    """Yield ``LogEvent`` objects from an iterable of raw log lines."""
    for line in lines:
        if not line.strip():
            continue
        event = None
        if log_type in ("ssh", "auto"):
            event = parse_ssh_line(line, year)
        if event is None and log_type in ("web", "auto"):
            event = parse_web_line(line, year)
        if event is not None:
            yield event


def parse_file(path: str, year: int, log_type: str = "auto") -> list:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return list(parse_lines(fh, year, log_type))
