# weblog-detector

[Русская версия](README.ru.md)

A small, dependency-free Python tool that scans web access logs for common attacks. Every rule maps to a vulnerability class and a CWE, and each one corresponds to an attack worked through by hand in the [security write-ups](https://github.com/aigerimffm/security-writeups) (the "Detection" sections there are what this tool implements).

## What it detects

| Rule | Attack | CWE | Severity |
|---|---|---|---|
| `SQLI-UNION` | UNION-based SQL injection | CWE-89 | high |
| `SQLI-AUTH` | SQL injection: login bypass (`' OR 1=1--`) | CWE-89 | high |
| `SQLI-SCHEMA` | Probing database metadata (`sqlite_master`, `information_schema`) | CWE-89 | high |
| `XSS` | Script / iframe / event-handler markup in parameters | CWE-79 | high |
| `NULLBYTE` | Poison null byte, including double-encoded `%2500` | CWE-158 | high |
| `TRAVERSAL` | Directory traversal (`../`, `..%2f`) | CWE-22 | high |
| `SENSITIVE-FILE` | Requests for backups and config files (`.bak`, `.env`, `.git`, ...) | CWE-538 | medium |
| `METRICS` | Probing `/metrics`, `/actuator`, `/debug` | CWE-200 | low |
| `BRUTEFORCE` | N failed logins from one IP within a time window (default 5 in 60 s) | CWE-307 | high |

Requests are URL-decoded **twice**, because attackers double-encode to slip past filters (the null-byte write-up is exactly that case).

## Usage

Python 3.8+, standard library only.

```
python -m weblog_detector samples/access.log
python -m weblog_detector access.log --min-severity high
python -m weblog_detector access.log --json
python -m weblog_detector access.log --threshold 10 --window 120
cat access.log | python -m weblog_detector -
python -m weblog_detector access.log --format caddy
python -m weblog_detector access.log --allow allow.txt
```

`--allow` hides expected findings, such as the operator's own checks. One exception per line; every field on the line must match (`ip`, `path`, `rule`), `path` is compared exactly. A misspelled entry stops the run, and the report says how many findings were hidden.

```
# own availability check
ip=203.0.113.5 path=/metrics
ip=203.0.113.5 rule=SENSITIVE-FILE
```

Supported inputs: Apache/nginx *combined* and Caddy JSON access logs. The format is detected per line; `--format combined|caddy` forces one. The exit code is `1` if any high-severity finding exists, so it can gate a script or CI job.

Example output on the included synthetic log:

```
[HIGH  ] line 5    SQLI-AUTH      CWE-89   203.0.113.5  POST /rest/user/login?email=%27%20OR%201%3D1%3B--
[HIGH  ] line 11   NULLBYTE       CWE-158  203.0.113.9  GET /ftp/package.json.bak%2500.md
[HIGH  ] line 18   BRUTEFORCE     CWE-307  203.0.113.20  6 failed logins
...
11 finding(s): SQLI-UNION=2, SENSITIVE-FILE=2, SQLI-AUTH=1, ...
```

## Outcome

Each finding also says what the server did with the request: `answered` (2xx), `redirected` (3xx), `denied` (401, 403), `not-found` (404), `error` (5xx) or `other`. Severity stays tied to the rule and nothing is hidden. Look at `answered` and `error` first, but `answered` does not prove an attack worked: a login page or a catch-all route also returns 200.

## First run on a real log

The first run on real traffic (three days of a small server's Caddy log, 17,212 requests) exposed two problems that the synthetic sample could not show:

1. The tool understood 0 of 17,212 lines: Caddy writes JSON, not *combined*. A Caddy parser was added. "0 findings" from a tool that parsed nothing is not "clean".
2. `SENSITIVE-FILE` raised 29 false positives on responses with status 200: 28 were a login page receiving the probed path in a query parameter (`/login.html?back=/.env`), 1 was a legitimate `.xml.gz` attachment download. The rule now looks at the path only, and a bare `.gz` is no longer flagged (`.sql.gz` and `.tar.gz` still are).

After the fix: 676 findings, none with status 200 (363 × 401, 238 × 302, 75 × 404), i.e. background probing for `.env` / `.git` files that did not succeed. This is one log from one server, so it is a data point, not a measured precision or recall.

## Tests

```
python -m unittest discover -s tests -t .
```

## Limits (honest)

- Signature rules catch known patterns; a determined attacker can obfuscate around them. Treat findings as leads, not verdicts.
- A match does not mean the attack worked. Check the response status and the application.
- Requests are decoded twice (what the target server does). Triple-encoded payloads slip through.
- `METRICS` matches only paths that start with `/metrics`, `/actuator`, ...; the same data at `/api/metrics` is missed. Adjust for your app.
- Brute force is counted per IP. An attacker rotating IPs stays under the threshold; grouping by subnet or by target account (needs the application log) would catch that.
- Access logs usually omit POST bodies, so attacks sent in a body are invisible here.
- `SENSITIVE-FILE` and `METRICS` look at the path only; a sensitive name placed in a query parameter is not matched.
- Rules can produce false positives (a user searching for a quote and `--`, for example). Tune them for your traffic.

The sample log is synthetic and uses reserved documentation IP ranges (`192.0.2.0/24`, `203.0.113.0/24`).

## License

MIT
