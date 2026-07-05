# SentryLog  -  Author: Santhoshkumar  (https://github.com/santhoshkumarkounder-creator/sentrylog)
# Licensed under the MIT License.
"""Generate realistic sample logs with embedded attacks.

Produces two files under sample_logs/:
  * auth.log        - SSH authentication events (syslog format)
  * access.log      - Apache/Nginx combined access log

The traffic is mostly benign, but we deliberately weave in:
  - an SSH brute-force + eventual successful login (compromise)
  - a password-spray source
  - a directory-busting web scanner
  - probes to sensitive paths (.env, .git, wp-admin)
This makes the analyzer demonstrably catch every rule it ships with.
"""

from __future__ import annotations

import os
import random
from datetime import datetime, timedelta

random.seed(1337)

MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
BENIGN_USERS = ["deploy", "www-data", "backup", "ubuntu"]
SPRAY_USERS = ["admin", "root", "test", "oracle", "postgres", "git", "jenkins", "user"]
BENIGN_IPS = ["198.51.100.7", "198.51.100.23", "203.0.113.5", "203.0.113.44"]
BRUTE_IP = "192.0.2.10"
SPRAY_IP = "192.0.2.55"
SCAN_IP = "203.0.113.9"
PROBE_IP = "192.0.2.77"

BENIGN_PATHS = ["/", "/index.html", "/about", "/products", "/api/health",
                "/static/app.css", "/static/app.js", "/favicon.ico"]
SCAN_PATHS = ["/backup.zip", "/old", "/test", "/admin.php", "/db.sql", "/.svn",
              "/login.bak", "/wp-content", "/server-status", "/api/v1/users",
              "/uploads", "/tmp", "/private", "/secret", "/data.json"]
SENSITIVE_PATHS = ["/.env", "/.git/config", "/wp-admin", "/phpmyadmin", "/actuator/health"]

UA = '"Mozilla/5.0" '
CURL_UA = '"curl/8.4.0"'


def syslog_ts(dt: datetime) -> str:
    return f"{MONTHS[dt.month-1]} {dt.day:2d} {dt:%H:%M:%S}"


def web_ts(dt: datetime) -> str:
    return f"{dt:%d/%b/%Y:%H:%M:%S} +0000"


def gen_auth(start: datetime):
    lines = []  # (datetime, text) so we can sort chronologically

    def ssh(dt, result, user, ip, invalid=False):
        iu = "invalid user " if invalid else ""
        port = random.randint(30000, 60000)
        lines.append((dt, f"{syslog_ts(dt)} web01 sshd[{random.randint(1000,9999)}]: "
                          f"{result} password for {iu}{user} from {ip} port {port} ssh2"))

    # Benign background logins over ~30 min
    t = start
    for _ in range(25):
        t += timedelta(seconds=random.randint(20, 90))
        ssh(t, "Accepted", random.choice(BENIGN_USERS), random.choice(BENIGN_IPS))

    # Brute force from BRUTE_IP: 20 fast failures then a success (compromise)
    t = start + timedelta(minutes=5)
    for _ in range(20):
        t += timedelta(seconds=random.randint(1, 4))
        ssh(t, "Failed", "root", BRUTE_IP, invalid=False)
    t += timedelta(seconds=3)
    ssh(t, "Accepted", "root", BRUTE_IP)  # breach!

    # Password spray from SPRAY_IP: many usernames, few tries each, slower
    t = start + timedelta(minutes=8)
    for user in SPRAY_USERS:
        for _ in range(2):
            t += timedelta(seconds=random.randint(5, 20))
            ssh(t, "Failed", user, SPRAY_IP, invalid=(user not in BENIGN_USERS))

    lines.sort(key=lambda x: x[0])
    return [txt for _, txt in lines]


def gen_access(start: datetime):
    lines = []

    def req(dt, ip, method, path, status, ua=UA):
        size = random.randint(180, 5000)
        lines.append((dt, f'{ip} - - [{web_ts(dt)}] "{method} {path} HTTP/1.1" '
                          f'{status} {size} "-" {ua}'))

    # Benign browsing
    t = start
    for _ in range(120):
        t += timedelta(seconds=random.randint(1, 8))
        ip = random.choice(BENIGN_IPS)
        path = random.choice(BENIGN_PATHS)
        status = random.choices([200, 200, 200, 304, 404], weights=[6,6,6,2,1])[0]
        req(t, ip, "GET", path, status)

    # Directory scanner: rapid 404 burst from SCAN_IP
    t = start + timedelta(minutes=3)
    for _ in range(40):
        t += timedelta(milliseconds=random.randint(200, 900))
        path = random.choice(SCAN_PATHS) + f"?v={random.randint(1,999)}"
        req(t, SCAN_IP, "GET", path, 404, ua=CURL_UA)

    # Sensitive path probing from PROBE_IP
    t = start + timedelta(minutes=6)
    for path in SENSITIVE_PATHS:
        t += timedelta(seconds=random.randint(2, 8))
        status = random.choice([403, 404, 200])
        req(t, PROBE_IP, "GET", path, status, ua=CURL_UA)

    lines.sort(key=lambda x: x[0])
    return [txt for _, txt in lines]


def write_samples(out_dir: str, year: int | None = None) -> dict:
    os.makedirs(out_dir, exist_ok=True)
    year = year or datetime.now().year
    start = datetime(year, datetime.now().month, datetime.now().day, 13, 0, 0)
    auth = gen_auth(start)
    access = gen_access(start)
    auth_path = os.path.join(out_dir, "auth.log")
    access_path = os.path.join(out_dir, "access.log")
    with open(auth_path, "w") as f:
        f.write("\n".join(auth) + "\n")
    with open(access_path, "w") as f:
        f.write("\n".join(access) + "\n")
    return {"auth": auth_path, "access": access_path,
            "auth_lines": len(auth), "access_lines": len(access)}


if __name__ == "__main__":
    here = os.path.join(os.path.dirname(__file__), "..", "sample_logs")
    info = write_samples(os.path.abspath(here))
    print(f"Wrote {info['auth_lines']} auth lines -> {info['auth']}")
    print(f"Wrote {info['access_lines']} access lines -> {info['access']}")
