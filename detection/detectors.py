# SentryLog  -  Author: Santhoshkumar  (https://github.com/santhoshkumarkounder-creator/sentrylog)
# Licensed under the MIT License.
"""Detection rules for SentryLog.

Each detector consumes the full list of ``LogEvent`` objects and returns a
list of ``Alert`` objects. Detectors are intentionally independent and
stateless so new rules can be added without touching the engine.

Techniques implemented
----------------------
* SSH brute force        - many failed logins from one IP in a short window
* Password spraying      - one IP trying many *different* usernames
* Successful login after brute force - a compromise indicator
* Web enumeration / scan - one IP generating many 404s (dir busting)
* Sensitive path probing - requests to admin panels, .env, .git, shells
* Statistical anomaly    - IPs whose request volume is a strong outlier
"""

from __future__ import annotations

from collections import defaultdict, Counter
from dataclasses import dataclass, field
from datetime import timedelta
from statistics import mean, pstdev
from typing import List

from .parsers import LogEvent

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1}


@dataclass
class Alert:
    rule: str
    severity: str          # critical | high | medium | low
    source_ip: str
    title: str
    detail: str
    count: int = 0
    first_seen: str = ""
    last_seen: str = ""
    samples: List[str] = field(default_factory=list)

    def sort_key(self):
        return (-SEVERITY_ORDER.get(self.severity, 0), -self.count)


def _window_bursts(times, window_seconds, threshold):
    """Return True if >= threshold events fall within any sliding window."""
    times = sorted(times)
    win = timedelta(seconds=window_seconds)
    left = 0
    for right in range(len(times)):
        while times[right] - times[left] > win:
            left += 1
        if right - left + 1 >= threshold:
            return True
    return False


# --- SSH detectors --------------------------------------------------------

def detect_ssh_bruteforce(events, window_seconds=60, threshold=8):
    by_ip = defaultdict(list)
    for e in events:
        if e.kind == "ssh_failed_login":
            by_ip[e.source_ip].append(e)
    alerts = []
    for ip, evs in by_ip.items():
        times = [e.timestamp for e in evs]
        if len(evs) >= threshold and _window_bursts(times, window_seconds, threshold):
            alerts.append(Alert(
                rule="ssh_bruteforce",
                severity="high",
                source_ip=ip,
                title=f"SSH brute-force from {ip}",
                detail=(f"{len(evs)} failed SSH logins, with at least {threshold} "
                        f"inside a {window_seconds}s window."),
                count=len(evs),
                first_seen=str(min(times)),
                last_seen=str(max(times)),
                samples=[e.raw for e in evs[:3]],
            ))
    return alerts


def detect_password_spray(events, min_users=6):
    by_ip = defaultdict(set)
    raw_by_ip = defaultdict(list)
    for e in events:
        if e.kind == "ssh_failed_login":
            by_ip[e.source_ip].add((e.username or "").lower())
            raw_by_ip[e.source_ip].append(e)
    alerts = []
    for ip, users in by_ip.items():
        if len(users) >= min_users:
            evs = raw_by_ip[ip]
            times = [e.timestamp for e in evs]
            alerts.append(Alert(
                rule="password_spray",
                severity="high",
                source_ip=ip,
                title=f"Password spraying from {ip}",
                detail=(f"{ip} attempted {len(users)} distinct usernames "
                        f"({', '.join(sorted(users)[:8])}...)."),
                count=len(evs),
                first_seen=str(min(times)),
                last_seen=str(max(times)),
                samples=[e.raw for e in evs[:3]],
            ))
    return alerts


def detect_compromise(events, window_seconds=120, fail_threshold=8):
    """Successful login from an IP that was brute-forcing = likely breach."""
    fails = defaultdict(list)
    accepts = defaultdict(list)
    for e in events:
        if e.kind == "ssh_failed_login":
            fails[e.source_ip].append(e)
        elif e.kind == "ssh_accepted_login":
            accepts[e.source_ip].append(e)
    alerts = []
    for ip, acc_evs in accepts.items():
        f = fails.get(ip, [])
        if len(f) < fail_threshold:
            continue
        for acc in acc_evs:
            recent_fails = [e for e in f if 0 <= (acc.timestamp - e.timestamp).total_seconds() <= window_seconds]
            if len(recent_fails) >= fail_threshold:
                alerts.append(Alert(
                    rule="successful_login_after_bruteforce",
                    severity="critical",
                    source_ip=ip,
                    title=f"Possible compromise: {acc.username}@ from {ip}",
                    detail=(f"Account '{acc.username}' logged in successfully after "
                            f"{len(recent_fails)} failed attempts within {window_seconds}s. "
                            f"Treat as a suspected breach."),
                    count=len(f) + 1,
                    first_seen=str(min(e.timestamp for e in recent_fails)),
                    last_seen=str(acc.timestamp),
                    samples=[e.raw for e in recent_fails[:2]] + [acc.raw],
                ))
    return alerts


# --- Web detectors --------------------------------------------------------

SENSITIVE_MARKERS = (
    "/.env", "/.git", "/wp-admin", "/wp-login", "/admin", "/phpmyadmin",
    "/config", "/.aws", "/shell", "/cgi-bin", "/etc/passwd", "/actuator",
    "/.ssh", "/backup", "/../", "%2e%2e", "/xmlrpc.php",
)


def detect_web_enumeration(events, window_seconds=60, threshold=15):
    by_ip_404 = defaultdict(list)
    for e in events:
        if e.kind == "http_request" and e.status in (404, 403):
            by_ip_404[e.source_ip].append(e)
    alerts = []
    for ip, evs in by_ip_404.items():
        times = [e.timestamp for e in evs]
        if len(evs) >= threshold and _window_bursts(times, window_seconds, threshold):
            paths = Counter(e.path for e in evs)
            alerts.append(Alert(
                rule="web_enumeration",
                severity="medium",
                source_ip=ip,
                title=f"Directory scanning from {ip}",
                detail=(f"{len(evs)} 404/403 responses (likely dir/file brute force). "
                        f"Sample paths: {', '.join(list(paths)[:5])}."),
                count=len(evs),
                first_seen=str(min(times)),
                last_seen=str(max(times)),
                samples=[e.raw for e in evs[:3]],
            ))
    return alerts


def detect_sensitive_probes(events):
    hits = defaultdict(list)
    for e in events:
        if e.kind == "http_request" and e.path:
            p = e.path.lower()
            if any(marker in p for marker in SENSITIVE_MARKERS):
                hits[e.source_ip].append(e)
    alerts = []
    for ip, evs in hits.items():
        times = [e.timestamp for e in evs]
        # Normalise: drop query strings so /admin.php?v=1 and ?v=2 count once.
        targets = sorted({(e.path or "").split("?")[0] for e in evs})
        alerts.append(Alert(
            rule="sensitive_path_probe",
            severity="high" if len(targets) > 2 else "medium",
            source_ip=ip,
            title=f"Sensitive-path probing from {ip}",
            detail=(f"{ip} requested {len(targets)} sensitive path(s): "
                    f"{', '.join(targets[:6])}."),
            count=len(evs),
            first_seen=str(min(times)),
            last_seen=str(max(times)),
            samples=[e.raw for e in evs[:3]],
        ))
    return alerts


def detect_volume_anomaly(events, z_threshold=3.0, min_requests=30):
    """Flag IPs whose HTTP request volume is a strong statistical outlier."""
    counts = Counter(e.source_ip for e in events if e.kind == "http_request")
    if len(counts) < 4:
        return []
    values = list(counts.values())
    mu = mean(values)
    sigma = pstdev(values) or 1.0
    alerts = []
    for ip, n in counts.items():
        z = (n - mu) / sigma
        if z >= z_threshold and n >= min_requests:
            alerts.append(Alert(
                rule="volume_anomaly",
                severity="low",
                source_ip=ip,
                title=f"Traffic outlier: {ip}",
                detail=(f"{ip} made {n} requests (z-score {z:.1f} vs mean "
                        f"{mu:.1f}). Possible scraping or DoS."),
                count=n,
            ))
    return alerts


ALL_DETECTORS = (
    detect_ssh_bruteforce,
    detect_password_spray,
    detect_compromise,
    detect_web_enumeration,
    detect_sensitive_probes,
    detect_volume_anomaly,
)


def run_all(events) -> List[Alert]:
    alerts: List[Alert] = []
    for det in ALL_DETECTORS:
        alerts.extend(det(events))
    alerts.sort(key=lambda a: a.sort_key())
    return alerts
