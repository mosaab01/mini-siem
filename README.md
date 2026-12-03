# Mini SIEM

[![CI](https://github.com/mosaab01/mini-siem/actions/workflows/ci.yml/badge.svg)](https://github.com/mosaab01/mini-siem/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

A lightweight SIEM-style pipeline that ingests SSH and web server logs, applies
**detection rules mapped to MITRE ATT&CK**, and surfaces prioritized alerts in a CLI and
a web dashboard. It is small enough to read in an afternoon, and built the way a real
detection pipeline is: normalized events, tunable rules, correlation, tests and CI.

![Dashboard](docs/dashboard.png)

## Why this project

SOC analysts spend their day turning noisy logs into a short list of things worth
investigating. This project models that workflow end to end:

1. **Parse** heterogeneous logs into one normalized event schema
2. **Detect** with rules over time windows and across event types (correlation)
3. **Prioritize** by severity, with ATT&CK tactic and technique for triage context
4. **Investigate** through a dashboard with raw log evidence for every alert

## Quick start

**Docker** (one command, includes sample data):

```bash
docker compose up --build
# open http://localhost:5000
```

**Local:**

```bash
git clone https://github.com/mosaab01/mini-siem.git && cd mini-siem
pip install -e ".[dev]"

minisiem demo            # generate sample logs, analyze them, store alerts
minisiem serve           # dashboard at http://127.0.0.1:5000
```

## Usage

```bash
# Analyze real logs (syslog year is not in the log line, so pass it if not the current year)
minisiem analyze /var/log/auth.log /var/log/nginx/access.log

# Machine-readable output, only high severity and above
minisiem analyze auth.log --format json --min-severity high

# Tune detection thresholds without touching code
minisiem analyze auth.log --config config.example.json

# Use as a CI / pipeline gate: exit status 2 if anything critical is found
minisiem analyze auth.log --fail-on critical

# List rules and their current parameters
minisiem rules
```

Example output:

```
SEVERITY  FIRST SEEN          RULE     SOURCE           COUNT  TITLE
CRITICAL  2026-11-30 12:00:00 SSH-002  198.51.100.23       13  Successful SSH login after repeated failures
HIGH      2026-11-30 09:30:00 WEB-002  198.51.100.7        20  Web attack payload detected: SQL injection
HIGH      2026-11-30 10:00:00 SSH-001  203.0.113.45        40  SSH brute-force attempt
MEDIUM    2026-11-30 13:00:00 SSH-003  192.0.2.77           8  SSH username enumeration
```

## Detections

| Rule | Severity | What it detects | MITRE ATT&CK |
|------|----------|-----------------|--------------|
| `SSH-001` | High | Burst of failed SSH logins from one source | T1110 Brute Force |
| `SSH-002` | **Critical** | Successful login shortly after repeated failures from the same source (**correlation**) | T1078 Valid Accounts |
| `SSH-003` | Medium | One source probing many distinct invalid usernames | T1087 Account Discovery |
| `WEB-001` | Medium | Burst of 404s: automated scanning | T1595.002 Vulnerability Scanning |
| `WEB-002` | Medium / High | SQLi, XSS, path traversal and command-injection payloads in URLs. Escalates to High if any request got a 2xx | T1190 Exploit Public-Facing Application |
| `WEB-003` | Medium | Default user agents of known attack tools (sqlmap, Nikto, ...) | T1595.002 Vulnerability Scanning |
| `WEB-004` | Medium | Probing for `.env`, `.git`, phpMyAdmin and other sensitive paths | T1595.003 Wordlist Scanning |

ATT&CK mappings are the closest-fit technique for each behaviour and are meant as triage
context rather than a formal classification.

## Architecture

```mermaid
flowchart LR
    A[auth.log<br/>sshd syslog] --> P
    B[access.log<br/>nginx / apache] --> P
    P[Parsers<br/>normalize to Event] --> E[Detection engine<br/>7 rules, sliding windows]
    E --> S[(SQLite<br/>alert store)]
    S --> D[Flask dashboard<br/>+ JSON API]
    E --> C[CLI table / JSON<br/>--fail-on exit codes]
```

```
src/minisiem/
├── models.py      Event, Alert, Severity: the shared schema
├── parsers.py     sshd syslog + combined access log -> Event
├── rules.py       detection rules, sliding-window helper, ATT&CK metadata
├── engine.py      orchestration: parse -> detect -> sort by severity
├── storage.py     SQLite persistence (parameterized queries only)
├── dashboard.py   Flask app: HTML dashboard, /api/alerts, /api/stats, /healthz
├── cli.py         analyze | demo | serve | rules
└── sample.py      deterministic attack-scenario log generator
```

### Design decisions

- **Normalize first, detect second.** Rules never see raw text, so adding a new log source
  means writing a parser, not touching detections.
- **O(n) sliding windows with burst merging.** A sustained 10,000-attempt attack produces
  one alert, not thousands. Overlapping windows are merged (`find_bursts` in `rules.py`).
- **Correlation, not just counting.** `SSH-002` joins failures and successes per source
  across a time window. This is the alert that matters most in practice: the attacker got in.
- **Low-noise by construction.** Rules need *distinct* usernames or paths where raw volume
  would be misleading, and `WEB-002` severity depends on the HTTP response.
- **Idempotent ingestion.** Alert IDs are a hash of rule, source and first-seen time, so
  re-analysing the same logs never duplicates alerts.
- **Config typos fail loudly.** An unknown rule ID or parameter name in a config file
  raises an error rather than silently leaving a detection at its default.

### Security considerations

Log files are attacker-controlled input, so the tool treats them that way:

- Evidence shown in the dashboard is HTML-escaped (covered by a test that plants a
  `<script>` payload in an alert) and the dashboard sends a strict Content-Security-Policy
  with no script execution allowed.
- All SQL uses bound parameters (covered by an injection test).
- Files are read with `errors="replace"`, so malformed bytes can't crash ingestion.
- The Docker image runs as an unprivileged user.

## Testing

```bash
pytest --cov=minisiem --cov-report=term-missing
ruff check . && ruff format --check .
```

59 tests, ~98% coverage. They cover parsers and edge cases (padded days, invalid dates,
timezone conversion, binary garbage), each rule at, below and above its threshold, slow-drip
attacks that must **not** alert, benign traffic that must produce **zero** false positives,
storage idempotency, dashboard escaping and headers, and CLI exit codes. GitHub Actions
runs lint and tests on Python 3.10, 3.11 and 3.12, then builds the Docker image.

## Limitations and roadmap

Honest scope notes: this is a learning-grade pipeline, not a production SIEM.

- Batch analysis only; no live tailing yet. *Next: `--follow` mode and a syslog listener.*
- Syslog timestamps have no year or timezone, so UTC and a caller-supplied year are assumed.
- Rules are Python classes. *Next: Sigma rule import.*
- Detection is per source IP, so distributed attacks (many IPs, one target account) are not yet correlated.
- No threat-intel enrichment. *Next: GeoIP and reputation lookups for source IPs.*
- Single-user dashboard with no authentication; bind to localhost or put it behind a reverse proxy.

## License

MIT. See [LICENSE](LICENSE).
