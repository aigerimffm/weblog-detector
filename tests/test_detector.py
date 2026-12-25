import io
import unittest

from weblog_detector.detector import outcome, scan
from weblog_detector.parser import decode, parse_file, parse_line
import json
from weblog_detector.allowlist import apply_allowlist, is_allowed, parse_allowlist
from datetime import datetime, timezone


def _t(hms):
    return datetime.strptime(f"19/Dec/2026:{hms} +0000", "%d/%b/%Y:%H:%M:%S %z")


def run(*requests, status=200, ip="198.51.100.1", threshold=5):
    log = "".join(
        f'{ip} - - [19/Dec/2026:10:00:00 +0000] "GET {r} HTTP/1.1" {status} 1 "-" "x"\n'
        for r in requests)
    return scan(parse_file(io.StringIO(log)), threshold)


def ids(findings):
    return {f.rule_id for f in findings}


class ParserTests(unittest.TestCase):
    def test_parses_combined_line(self):
        e = parse_line('1.2.3.4 - - [19/Dec/2026:10:00:00 +0000] "GET /a?b=1 HTTP/1.1" 404 9 "-" "x"')
        self.assertEqual((e.ip, e.method, e.path, e.status), ("1.2.3.4", "GET", "/a", 404))

    def test_garbage_line_is_skipped(self):
        self.assertIsNone(parse_line("not a log line"))

    def test_double_decoding_reaches_null_byte(self):
        self.assertEqual(decode("a%2500b"), "a\x00b")


class RuleTests(unittest.TestCase):
    def test_union_select(self):
        self.assertIn("SQLI-UNION", ids(run("/s?q=x%27))%20UNION%20SELECT%201,2--")))

    def test_auth_bypass(self):
        self.assertIn("SQLI-AUTH", ids(run("/l?e=%27%20OR%201%3D1%3B--")))

    def test_schema_probe(self):
        self.assertIn("SQLI-SCHEMA", ids(run("/s?q=1%20FROM%20sqlite_master")))

    def test_xss(self):
        self.assertIn("XSS", ids(run("/s?q=%3Ciframe%20src%3Djavascript:alert(1)%3E")))

    def test_null_byte_double_encoded(self):
        self.assertIn("NULLBYTE", ids(run("/ftp/package.json.bak%2500.md")))

    def test_backup_file(self):
        self.assertIn("SENSITIVE-FILE", ids(run("/ftp/package.json.bak")))

    def test_sensitive_name_in_query_is_not_a_file_request(self):
        self.assertNotIn("SENSITIVE-FILE", ids(run("/login.html?back=%2F.env")))
        self.assertIn("SENSITIVE-FILE", ids(run("/.env?x=1")))

    def test_plain_gz_download_is_not_flagged_but_sql_gz_is(self):
        self.assertNotIn("SENSITIVE-FILE", ids(run("/download/report.xml.gz")))
        self.assertIn("SENSITIVE-FILE", ids(run("/backup/db.sql.gz")))
        self.assertIn("SENSITIVE-FILE", ids(run("/site.tar.gz")))

    def test_traversal(self):
        self.assertIn("TRAVERSAL", ids(run("/ftp/..%2f..%2fetc/passwd")))

    def test_metrics_only_on_path(self):
        self.assertIn("METRICS", ids(run("/metrics")))
        self.assertNotIn("METRICS", ids(run("/search?q=/metrics")))

    def test_clean_traffic_has_no_findings(self):
        self.assertEqual(run("/", "/rest/products/search?q=apple", "/assets/logo.png"), [])


class BruteforceTests(unittest.TestCase):
    def _logins(self, n, status=401):
        log = "".join(
            '203.0.113.20 - - [19/Dec/2026:10:00:00 +0000] "POST /rest/user/login HTTP/1.1" '
            f'{status} 1 "-" "x"\n' for _ in range(n))
        return scan(parse_file(io.StringIO(log)), 5)

    def test_alert_at_threshold(self):
        self.assertIn("BRUTEFORCE", ids(self._logins(5)))

    def test_no_alert_below_threshold(self):
        self.assertNotIn("BRUTEFORCE", ids(self._logins(4)))

    def test_successful_logins_do_not_count(self):
        self.assertNotIn("BRUTEFORCE", ids(self._logins(10, status=200)))


class BruteforceWindowTests(unittest.TestCase):
    def _at(self, minutes_apart, n=5):
        log = "".join(
            f'203.0.113.20 - - [19/Dec/2026:10:{i * minutes_apart:02d}:00 +0000] '
            '"POST /rest/user/login HTTP/1.1" 401 1 "-" "x"\n' for i in range(n))
        return scan(parse_file(io.StringIO(log)), 5, 60)

    def test_five_failures_within_window_alert(self):
        log = "".join(
            f'203.0.113.20 - - [19/Dec/2026:10:00:{i * 2:02d} +0000] '
            '"POST /rest/user/login HTTP/1.1" 401 1 "-" "x"\n' for i in range(5))
        self.assertIn("BRUTEFORCE", ids(scan(parse_file(io.StringIO(log)), 5, 60)))

    def test_five_failures_spread_over_minutes_do_not_alert(self):
        self.assertNotIn("BRUTEFORCE", ids(self._at(5)))   # one every 5 minutes

    def test_burst_found_after_old_failures(self):
        from weblog_detector.detector import burst_in_window
        times = [_t("09:00:00"), _t("09:30:00")] + [_t(f"10:00:0{i}") for i in range(5)]
        self.assertTrue(burst_in_window(times, 5, 60))

    def test_unsorted_input_is_handled(self):
        from weblog_detector.detector import burst_in_window
        times = [_t(f"10:00:0{i}") for i in (4, 0, 3, 1, 2)]
        self.assertTrue(burst_in_window(times, 5, 60))


def caddy(uri, status=200, ts=1797771213.5, ip="198.51.100.7", method="GET"):
    return json.dumps({"ts": ts, "request": {"remote_ip": ip, "method": method,
                                             "uri": uri}, "status": status})


class CaddyTests(unittest.TestCase):
    def test_parses_caddy_line(self):
        e = parse_line(caddy("/a?b=1", 404))
        self.assertEqual((e.ip, e.method, e.path, e.status), ("198.51.100.7", "GET", "/a", 404))
        self.assertEqual(e.time, datetime.fromtimestamp(1797771213.5, timezone.utc))

    def test_broken_json_is_skipped(self):
        self.assertIsNone(parse_line('{"ts": 1797771213.5, "requ'))

    def test_json_without_request_is_skipped(self):
        self.assertIsNone(parse_line('{"level":"info","msg":"started"}'))

    def test_detects_attack_in_caddy_log(self):
        log = caddy("/ftp/package.json.bak%2500.md") + "\n"
        self.assertIn("NULLBYTE", ids(scan(parse_file(io.StringIO(log)))))

    def test_mixed_formats_in_one_file(self):
        log = (caddy("/a") + "\n" +
               '1.2.3.4 - - [19/Dec/2026:10:00:00 +0000] "GET /b HTTP/1.1" 200 1 "-" "x"\n')
        self.assertEqual([e.path for e in parse_file(io.StringIO(log))], ["/a", "/b"])

    def test_forced_format_does_not_guess(self):
        self.assertIsNone(parse_line(caddy("/a"), fmt="combined"))

    def test_bruteforce_across_formats_compares_times(self):
        log = "".join(caddy("/rest/user/login", 401, ts=1797771213 + i, method="POST") + "\n"
                      for i in range(5))
        self.assertIn("BRUTEFORCE", ids(scan(parse_file(io.StringIO(log)), 5, 60)))


class AllowlistTests(unittest.TestCase):
    found = {"ip": "203.0.113.5", "path": "/.env", "rule": "SENSITIVE-FILE"}

    def test_all_fields_must_match(self):
        self.assertFalse(is_allowed(self.found, [{"ip": "203.0.113.5", "path": "/health"}]))
        self.assertTrue(is_allowed(self.found, [{"ip": "203.0.113.5", "path": "/.env"}]))

    def test_empty_exception_hides_nothing(self):
        self.assertFalse(is_allowed(self.found, [{}]))

    def test_comments_and_blank_lines(self):
        text = "# own check\n\nip=203.0.113.5 rule=XSS  # why\n"
        self.assertEqual(parse_allowlist(io.StringIO(text)),
                         [{"ip": "203.0.113.5", "rule": "XSS"}])

    def test_typos_are_rejected(self):
        for bad in ("pth=/x", "ip=", "203.0.113.5", "ip=1 ip=2"):
            with self.assertRaises(ValueError, msg=bad):
                parse_allowlist(io.StringIO(bad))

    def test_hides_only_the_matching_finding(self):
        findings = run("/.env", "/backup.sql")
        left = apply_allowlist(findings, [{"path": "/.env"}])
        self.assertEqual([f.path for f in left], ["/backup.sql"])


class OutcomeTests(unittest.TestCase):
    def test_codes_map_to_outcomes(self):
        expected = {200: "answered", 206: "answered", 302: "redirected", 401: "denied",
                    403: "denied", 404: "not-found", 500: "error", 502: "error",
                    400: "other", 422: "other"}
        for status, name in expected.items():
            self.assertEqual(outcome(status), name, status)

    def test_finding_carries_outcome_and_keeps_severity(self):
        ok = run("/.env", status=200)[0]
        refused = run("/.env", status=403)[0]
        self.assertEqual((ok.outcome, refused.outcome), ("answered", "denied"))
        self.assertEqual(ok.severity, refused.severity)


if __name__ == "__main__":
    unittest.main()
