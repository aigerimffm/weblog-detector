"""Hide findings that the operator has declared expected (own checks, health probes)."""

KEYS = ("ip", "path", "rule")


def parse_allowlist(handle):
    """One exception per line: space-separated key=value pairs; '#' starts a comment."""
    exceptions = []
    for n, line in enumerate(handle, 1):
        words = line.split()
        exception = {}
        for word in words:
            if word.startswith("#"):
                break
            key, sep, value = word.partition("=")
            # A typo must be reported, not silently turned into a different exception.
            if not sep or key not in KEYS or not value or key in exception:
                raise ValueError(f"allowlist line {n}: bad entry {word!r}")
            exception[key] = value
        if exception:
            exceptions.append(exception)
    return exceptions


def is_allowed(found, exceptions):
    """True if every field of at least one exception matches the finding."""
    for exception in exceptions:
        if exception and all(found.get(key) == value for key, value in exception.items()):
            return True
    return False


def apply_allowlist(findings, exceptions):
    return [f for f in findings
            if not is_allowed({"ip": f.ip, "path": f.path, "rule": f.rule_id}, exceptions)]
