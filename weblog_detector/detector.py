"""Apply rules to entries and add behavioural (rate-based) detections."""
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Iterable, List

from .parser import Entry
from .rules import RULES


def outcome(status):
    """What the server did with the request. 'answered' does not prove success."""
    if status in (401, 403):
        return "denied"
    if status == 404:
        return "not-found"
    if 200 <= status < 300:
        return "answered"
    if 300 <= status < 400:
        return "redirected"
    if status >= 500:
        return "error"
    return "other"


@dataclass
class Finding:
    rule_id: str
    name: str
    cwe: str
    severity: str
    ip: str
    line_no: int
    request: str
    status: int
    hint: str
    path: str = ""   # empty for behavioural findings
    outcome: str = field(init=False, default="")

    def __post_init__(self):
        self.outcome = outcome(self.status)


PATH_ONLY = {"METRICS", "SENSITIVE-FILE"}


def burst_in_window(times, threshold, window_seconds):
    """True if `threshold` events fit inside `window_seconds` seconds."""
    if len(times) < threshold:
        return False
    times = sorted(times)
    for i in range(len(times) - threshold + 1):
        if times[i + threshold - 1] - times[i] <= timedelta(seconds=window_seconds):
            return True
    return False


def scan(entries: Iterable[Entry], bruteforce_threshold: int = 5,
         bruteforce_window: int = 60) -> List[Finding]:
    findings: List[Finding] = []
    failed_logins = defaultdict(list)  # ip -> [entries]

    for e in entries:
        for rule in RULES:
            # These rules look at the path only: a probed name inside a query
            # parameter (e.g. /login?back=/.env) is not a request for that file.
            subject = e.path if rule.id in PATH_ONLY else e.decoded
            if rule.pattern.search(subject):
                findings.append(Finding(rule.id, rule.name, rule.cwe, rule.severity,
                                        e.ip, e.line_no, f"{e.method} {e.target}",
                                        e.status, rule.hint, e.path))
        # Behavioural: repeated failed logins from one IP (CWE-307).
        if e.method == "POST" and "login" in e.path.lower() and e.status in (401, 403):
            failed_logins[e.ip].append(e)

    for ip, items in failed_logins.items():
        if burst_in_window([e.time for e in items], bruteforce_threshold, bruteforce_window):
            last = items[-1]
            findings.append(Finding(
                "BRUTEFORCE", "Possible password brute force", "CWE-307", "high",
                ip, last.line_no, f"{len(items)} failed logins",
                last.status,
                f"{bruteforce_threshold}+ failed logins from one IP within {bruteforce_window}s."))
    return sorted(findings, key=lambda f: f.line_no)
