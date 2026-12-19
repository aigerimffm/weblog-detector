"""Detection rules. Each rule maps to a vulnerability class and a CWE.

A rule looks at the decoded request path + query string. Decoding is done
twice on purpose: attackers often double-encode (%2500 -> %00 -> NUL).
"""
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    cwe: str
    severity: str  # low | medium | high
    pattern: re.Pattern
    hint: str


def _r(p: str) -> re.Pattern:
    return re.compile(p, re.IGNORECASE)


RULES = [
    Rule("SQLI-UNION", "SQL injection (UNION-based)", "CWE-89", "high",
         _r(r"union(\s|\+|/\*.*?\*/)+(all\s+)?select"),
         "UNION SELECT in the request: likely data extraction."),
    Rule("SQLI-AUTH", "SQL injection (auth bypass / tautology)", "CWE-89", "high",
         _r(r"('|\")\s*(or|and)\s+('?\d+'?\s*=\s*'?\d+|true)|'\s*--|;\s*--"),
         "Quote + OR/AND tautology or comment marker."),
    Rule("SQLI-SCHEMA", "SQL injection (schema probing)", "CWE-89", "high",
         _r(r"sqlite_master|information_schema|pg_catalog|sys\.tables"),
         "Request mentions database metadata tables."),
    Rule("XSS", "Cross-site scripting", "CWE-79", "high",
         _r(r"<\s*script|<\s*iframe|<\s*img[^>]+on\w+\s*=|javascript:|on(error|load|click)\s*="),
         "HTML/JS markup in a request parameter."),
    Rule("NULLBYTE", "Poison null byte", "CWE-158", "high",
         _r(r"\x00"),
         "Null byte in the path: filter-bypass attempt."),
    Rule("TRAVERSAL", "Path traversal", "CWE-22", "high",
         _r(r"(\.\./|\.\.\\|%2e%2e)"),
         "Directory traversal sequence."),
    Rule("SENSITIVE-FILE", "Access to backup / sensitive file", "CWE-538", "medium",
         _r(r"\.(bak|old|orig|swp|sql|kdbx|env|git|zip|tar|gz)(\b|$)|/\.git/|/\.env"),
         "Request for a backup or configuration file."),
    Rule("METRICS", "Probing of monitoring endpoints", "CWE-200", "low",
         _r(r"^/(metrics|actuator|debug|server-status)\b"),
         "Monitoring or debug endpoint requested."),
]
