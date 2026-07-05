# SentryShield  -  detection engine (reused & extended from SentryLog)
# Author: Santhoshkumar  (https://github.com/santhoshkumarkounder-creator)
"""Log parsing + intrusion-detection rules shared by the web app."""
from .parsers import parse_lines, parse_file, LogEvent
from .detectors import run_all, Alert
