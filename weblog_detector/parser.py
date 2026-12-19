"""Parse web access logs (Apache/nginx 'combined' format)."""
import re
from dataclasses import dataclass
from typing import Iterator, Optional
from urllib.parse import unquote

# 127.0.0.1 - - [19/Dec/2026:10:00:00 +0000] "GET /path HTTP/1.1" 200 123 "-" "UA"
LINE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<target>\S+)(?: HTTP/[\d.]+)?" '
    r'(?P<status>\d{3}) (?P<size>\S+)'
)


@dataclass
class Entry:
    ip: str
    time: str
    method: str
    target: str      # raw, as logged
    decoded: str     # URL-decoded twice
    path: str        # decoded path only
    status: int
    line_no: int


def decode(value: str) -> str:
    """Decode twice: handles double encoding like %2500 -> %00 -> NUL."""
    return unquote(unquote(value))


def parse_line(line: str, line_no: int = 0) -> Optional[Entry]:
    m = LINE.match(line.strip())
    if not m:
        return None
    target = m.group("target")
    decoded = decode(target)
    path = decoded.split("?", 1)[0]
    return Entry(m.group("ip"), m.group("time"), m.group("method"),
                 target, decoded, path, int(m.group("status")), line_no)


def parse_file(handle) -> Iterator[Entry]:
    for n, line in enumerate(handle, 1):
        e = parse_line(line, n)
        if e:
            yield e
