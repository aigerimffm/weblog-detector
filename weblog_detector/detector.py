"""Apply rules to entries and add behavioural (rate-based) detections."""
from collections import defaultdict
from dataclasses import dataclass
from typing import Iterable, List

from .parser import Entry
from .rules import RULES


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


def scan(entries: Iterable[Entry], bruteforce_threshold: int = 5) -> List[Finding]:
    findings: List[Finding] = []
    failed_logins = defaultdict(list)  # ip -> [entries]

    for e in entries:
        for rule in RULES:
            # METRICS looks at the path only; the others at the full request.
            subject = e.path if rule.id == "METRICS" else e.decoded
            if rule.pattern.search(subject):
                findings.append(Finding(rule.id, rule.name, rule.cwe, rule.severity,
                                        e.ip, e.line_no, f"{e.method} {e.target}",
                                        e.status, rule.hint))
        # Behavioural: repeated failed logins from one IP (CWE-307).
        if e.method == "POST" and "login" in e.path.lower() and e.status in (401, 403):
            failed_logins[e.ip].append(e)

    for ip, items in failed_logins.items():
        if len(items) >= bruteforce_threshold:
            last = items[-1]
            findings.append(Finding(
                "BRUTEFORCE", "Possible password brute force", "CWE-307", "high",
                ip, last.line_no, f"{len(items)} failed logins",
                last.status,
                f"{len(items)} failed logins from one IP (threshold {bruteforce_threshold})."))
    return sorted(findings, key=lambda f: f.line_no)
