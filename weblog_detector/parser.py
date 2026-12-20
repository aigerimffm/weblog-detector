"""Parse web access logs: Apache/nginx 'combined' and Caddy JSON."""
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterator, Optional
from urllib.parse import unquote

# 127.0.0.1 - - [19/Dec/2026:10:00:00 +0000] "GET /path HTTP/1.1" 200 123 "-" "UA"
LINE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<target>\S+)(?: HTTP/[\d.]+)?" '
    r'(?P<status>\d{3}) (?P<size>\S+)'
)


COMBINED_TIME = "%d/%b/%Y:%H:%M:%S %z"


@dataclass
class Entry:
    ip: str
    time: datetime   # timezone-aware
    method: str
    target: str      # raw, as logged
    decoded: str     # URL-decoded twice
    path: str        # decoded path only
    status: int
    line_no: int


def decode(value: str) -> str:
    """Decode twice: handles double encoding like %2500 -> %00 -> NUL."""
    return unquote(unquote(value))


def _entry(ip, when, method, target, status, line_no) -> Entry:
    decoded = decode(target)
    return Entry(ip, when, method, target, decoded, decoded.split("?", 1)[0],
                 status, line_no)


def parse_combined(line: str, line_no: int = 0) -> Optional[Entry]:
    m = LINE.match(line.strip())
    if not m:
        return None
    try:
        when = datetime.strptime(m.group("time"), COMBINED_TIME)
    except ValueError:
        return None
    return _entry(m.group("ip"), when, m.group("method"), m.group("target"),
                  int(m.group("status")), line_no)


def parse_caddy(line: str, line_no: int = 0) -> Optional[Entry]:
    """One Caddy JSON access-log record per line; None if it is not one."""
    try:
        d = json.loads(line)
        r = d["request"]
        when = datetime.fromtimestamp(d["ts"], timezone.utc)
        return _entry(r["remote_ip"], when, r["method"], r["uri"],
                      int(d["status"]), line_no)
    except (ValueError, KeyError, TypeError, AttributeError, OSError, OverflowError):
        return None


FORMATS = ("auto", "combined", "caddy")


def parse_line(line: str, line_no: int = 0, fmt: str = "auto") -> Optional[Entry]:
    line = line.strip()
    if fmt == "auto":
        fmt = "caddy" if line.startswith("{") else "combined"
    if fmt == "caddy":
        return parse_caddy(line, line_no)
    return parse_combined(line, line_no)


def parse_file(handle, fmt: str = "auto") -> Iterator[Entry]:
    for n, line in enumerate(handle, 1):
        e = parse_line(line, n, fmt)
        if e:
            yield e
