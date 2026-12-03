"""Detection rules.

Each rule inspects the full, time-ordered event stream and returns zero or more
:class:`~minisiem.models.Alert` objects tagged with a MITRE ATT&CK technique.
Thresholds are constructor parameters so they can be tuned from a config file.

Note: ATT&CK mappings are the closest-fit technique for each behaviour. They are
meant as triage context, not as a formal classification.
"""

from __future__ import annotations

import bisect
import re
from abc import ABC, abstractmethod
from collections import Counter, defaultdict
from collections.abc import Callable, Hashable, Sequence
from datetime import timedelta
from typing import Any
from urllib.parse import unquote_plus

from .models import Alert, Event, Severity

MAX_EVIDENCE = 8


# --------------------------------------------------------------------------- helpers
def group_by_ip(
    events: Sequence[Event], predicate: Callable[[Event], bool]
) -> dict[str, list[Event]]:
    """Group matching events by source IP, each group sorted by time."""
    groups: dict[str, list[Event]] = defaultdict(list)
    for ev in events:
        if predicate(ev):
            groups[ev.src_ip].append(ev)
    for evs in groups.values():
        evs.sort(key=lambda e: e.timestamp)
    return dict(groups)


def find_bursts(
    events: Sequence[Event],
    window: timedelta,
    threshold: int,
    distinct: Callable[[Event], Hashable] | None = None,
) -> list[tuple[int, int]]:
    """Find sliding-window bursts in a time-sorted event list.

    A burst is any window of length ``window`` containing at least ``threshold``
    events (or ``threshold`` *distinct* values of ``distinct(event)``). Overlapping
    windows are merged, so one sustained attack yields one burst, not hundreds.
    Returns inclusive ``(start, end)`` index pairs. Runs in O(n).
    """
    keys = [distinct(e) if distinct else i for i, e in enumerate(events)]
    counter: Counter[Hashable] = Counter()
    bursts: list[tuple[int, int]] = []
    left = 0
    for right, ev in enumerate(events):
        counter[keys[right]] += 1
        while ev.timestamp - events[left].timestamp > window:
            counter[keys[left]] -= 1
            if counter[keys[left]] == 0:
                del counter[keys[left]]
            left += 1
        if len(counter) >= threshold:
            if bursts and left <= bursts[-1][1]:
                bursts[-1] = (bursts[-1][0], right)
            else:
                bursts.append((left, right))
    return bursts


def _decode(value: str) -> str:
    """URL-decode up to twice, to defeat simple double-encoding evasion."""
    for _ in range(2):
        decoded = unquote_plus(value)
        if decoded == value:
            break
        value = decoded
    return value


# ------------------------------------------------------------------------ base class
class Rule(ABC):
    id: str
    title: str
    severity: Severity
    tactic: str
    technique_id: str
    technique_name: str
    description: str

    params: dict[str, Any]

    @abstractmethod
    def evaluate(self, events: Sequence[Event]) -> list[Alert]:
        """Return alerts for the given time-ordered events."""

    def _alert(
        self,
        ip: str,
        evs: Sequence[Event],
        *,
        description: str,
        severity: Severity | None = None,
        title: str | None = None,
    ) -> Alert:
        return Alert(
            rule_id=self.id,
            title=title or self.title,
            severity=severity or self.severity,
            src_ip=ip,
            first_seen=min(e.timestamp for e in evs),
            last_seen=max(e.timestamp for e in evs),
            count=len(evs),
            tactic=self.tactic,
            technique_id=self.technique_id,
            technique_name=self.technique_name,
            description=description,
            evidence=[e.raw for e in evs[:MAX_EVIDENCE]],
        )


# --------------------------------------------------------------------------- SSH rules
class SSHBruteForce(Rule):
    id = "SSH-001"
    title = "SSH brute-force attempt"
    severity = Severity.HIGH
    tactic = "Credential Access"
    technique_id = "T1110"
    technique_name = "Brute Force"
    description = "Many failed SSH logins from a single source in a short time."

    def __init__(self, threshold: int = 5, window_seconds: int = 60) -> None:
        self.threshold = threshold
        self.window = timedelta(seconds=window_seconds)
        self.params = {"threshold": threshold, "window_seconds": window_seconds}

    def evaluate(self, events: Sequence[Event]) -> list[Alert]:
        alerts = []
        for ip, evs in group_by_ip(events, lambda e: e.action == "ssh_failed").items():
            for start, end in find_bursts(evs, self.window, self.threshold):
                burst = evs[start : end + 1]
                users = {e.user for e in burst}
                alerts.append(
                    self._alert(
                        ip,
                        burst,
                        description=(
                            f"{len(burst)} failed SSH logins from {ip} against "
                            f"{len(users)} account(s); at least {self.threshold} within "
                            f"{int(self.window.total_seconds())}s."
                        ),
                    )
                )
        return alerts


class SSHSuccessAfterFailures(Rule):
    id = "SSH-002"
    title = "Successful SSH login after repeated failures"
    severity = Severity.CRITICAL
    tactic = "Initial Access"
    technique_id = "T1078"
    technique_name = "Valid Accounts"
    description = (
        "A login succeeded from a source that had just failed repeatedly: likely compromise."
    )

    def __init__(self, threshold: int = 5, window_seconds: int = 300) -> None:
        self.threshold = threshold
        self.window = timedelta(seconds=window_seconds)
        self.params = {"threshold": threshold, "window_seconds": window_seconds}

    def evaluate(self, events: Sequence[Event]) -> list[Alert]:
        failures = group_by_ip(events, lambda e: e.action == "ssh_failed")
        accepted = group_by_ip(events, lambda e: e.action == "ssh_accepted")
        alerts = []
        for ip, accepts in accepted.items():
            fails = failures.get(ip, [])
            times = [e.timestamp for e in fails]
            for acc in accepts:
                lo = bisect.bisect_left(times, acc.timestamp - self.window)
                hi = bisect.bisect_right(times, acc.timestamp)
                if hi - lo >= self.threshold:
                    alerts.append(
                        self._alert(
                            ip,
                            [*fails[lo:hi], acc],
                            description=(
                                f"{ip} logged in as '{acc.user}' after {hi - lo} failed attempts "
                                f"in the preceding {int(self.window.total_seconds())}s. "
                                "Treat the account as compromised until proven otherwise."
                            ),
                        )
                    )
                    break  # one alert per source is enough for triage
        return alerts


class SSHUserEnumeration(Rule):
    id = "SSH-003"
    title = "SSH username enumeration"
    severity = Severity.MEDIUM
    tactic = "Discovery"
    technique_id = "T1087"
    technique_name = "Account Discovery"
    description = "One source probing many distinct, non-existent usernames."

    def __init__(self, threshold: int = 5, window_seconds: int = 300) -> None:
        self.threshold = threshold
        self.window = timedelta(seconds=window_seconds)
        self.params = {"threshold": threshold, "window_seconds": window_seconds}

    def evaluate(self, events: Sequence[Event]) -> list[Alert]:
        # sshd logs "Invalid user X" once per attempt (alongside a "Failed password for
        # invalid user X" line). Counting only the former avoids double-counting.
        alerts = []
        for ip, evs in group_by_ip(events, lambda e: e.action == "ssh_invalid_user").items():
            for start, end in find_bursts(
                evs, self.window, self.threshold, distinct=lambda e: e.user
            ):
                burst = evs[start : end + 1]
                users = sorted({e.user or "" for e in burst})
                alerts.append(
                    self._alert(
                        ip,
                        burst,
                        description=(
                            f"{ip} tried {len(users)} distinct invalid usernames "
                            f"(e.g. {', '.join(users[:5])})."
                        ),
                    )
                )
        return alerts


# --------------------------------------------------------------------------- web rules
def _status(e: Event) -> int:
    return int(e.extra.get("status", 0))


def _is_web(e: Event) -> bool:
    return e.action == "http_request"


class WebScanner(Rule):
    id = "WEB-001"
    title = "Web scanning: burst of 404 responses"
    severity = Severity.MEDIUM
    tactic = "Reconnaissance"
    technique_id = "T1595.002"
    technique_name = "Active Scanning: Vulnerability Scanning"
    description = (
        "One source requesting many missing resources quickly, typical of automated scanners."
    )

    def __init__(self, threshold: int = 15, window_seconds: int = 60) -> None:
        self.threshold = threshold
        self.window = timedelta(seconds=window_seconds)
        self.params = {"threshold": threshold, "window_seconds": window_seconds}

    def evaluate(self, events: Sequence[Event]) -> list[Alert]:
        alerts = []
        for ip, evs in group_by_ip(events, lambda e: _is_web(e) and _status(e) == 404).items():
            for start, end in find_bursts(evs, self.window, self.threshold):
                burst = evs[start : end + 1]
                alerts.append(
                    self._alert(
                        ip,
                        burst,
                        description=(
                            f"{len(burst)} requests from {ip} returned 404 "
                            f"(>= {self.threshold} within {int(self.window.total_seconds())}s)."
                        ),
                    )
                )
        return alerts


_ATTACK_PATTERNS: dict[str, re.Pattern[str]] = {
    "SQL injection": re.compile(
        r"(?i)(\bunion\b.{0,20}\bselect\b|\bor\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+"
        r"|'\s*or\s*'|\bsleep\s*\(|\bbenchmark\s*\(|information_schema|;\s*drop\s+table)"
    ),
    "Cross-site scripting": re.compile(r"(?i)(<script|javascript:|\bonerror\s*=|\bonload\s*=)"),
    "Path traversal": re.compile(r"(?i)(\.\./|\.\.\\|/etc/(passwd|shadow)|boot\.ini|win\.ini)"),
    "Command injection": re.compile(
        r"(?i)((;|\|\||&&|\|)\s*(cat|ls|id|whoami|wget|curl|nc|bash|sh)\b|\$\([^)]+\)|`[^`]+`)"
    ),
}


class WebAttackPatterns(Rule):
    id = "WEB-002"
    title = "Web attack payload detected"
    severity = Severity.MEDIUM
    tactic = "Initial Access"
    technique_id = "T1190"
    technique_name = "Exploit Public-Facing Application"
    description = "Request URLs containing SQLi, XSS, path traversal or command-injection payloads."

    def __init__(self, min_requests: int = 1) -> None:
        self.min_requests = min_requests
        self.params = {"min_requests": min_requests}

    def evaluate(self, events: Sequence[Event]) -> list[Alert]:
        alerts = []
        for ip, evs in group_by_ip(events, _is_web).items():
            decoded = [(e, _decode(e.extra.get("path", ""))) for e in evs]
            for category, pattern in _ATTACK_PATTERNS.items():
                hits = [e for e, path in decoded if pattern.search(path)]
                if len(hits) < self.min_requests:
                    continue
                succeeded = [e for e in hits if 200 <= _status(e) < 300]
                severity = Severity.HIGH if succeeded else Severity.MEDIUM
                note = (
                    f" {len(succeeded)} returned 2xx: verify the application did not execute it."
                    if succeeded
                    else " None returned 2xx."
                )
                alerts.append(
                    self._alert(
                        ip,
                        hits,
                        severity=severity,
                        title=f"{self.title}: {category}",
                        description=f"{len(hits)} request(s) from {ip} matched {category} patterns.{note}",
                    )
                )
        return alerts


_TOOL_UA = re.compile(
    r"(?i)(sqlmap|nikto|nmap|masscan|hydra|dirbuster|gobuster|wpscan|nuclei|zgrab|havij"
    r"|acunetix|netsparker)"
)


class WebSuspiciousUserAgent(Rule):
    id = "WEB-003"
    title = "Known attack-tool user agent"
    severity = Severity.MEDIUM
    tactic = "Reconnaissance"
    technique_id = "T1595.002"
    technique_name = "Active Scanning: Vulnerability Scanning"
    description = (
        "Requests carrying the default user agent of a known scanner or exploitation tool."
    )

    def __init__(self) -> None:
        self.params = {}

    def evaluate(self, events: Sequence[Event]) -> list[Alert]:
        alerts = []
        for ip, evs in group_by_ip(
            events, lambda e: _is_web(e) and bool(_TOOL_UA.search(e.extra.get("user_agent", "")))
        ).items():
            tools = sorted(
                {m.group(1).lower() for e in evs if (m := _TOOL_UA.search(e.extra["user_agent"]))}
            )
            alerts.append(
                self._alert(
                    ip,
                    evs,
                    description=f"{ip} identified itself as: {', '.join(tools)} ({len(evs)} requests).",
                )
            )
        return alerts


_SENSITIVE_PATH = re.compile(
    r"(?i)(/\.env\b|/\.git(?:/|$)|/\.svn|/\.htpasswd|/\.aws/credentials|/phpmyadmin"
    r"|/server-status|/actuator|/wp-config\.php|/config\.php|/backup\.(?:zip|tar|sql)|/id_rsa)"
)


class WebSensitivePathProbe(Rule):
    id = "WEB-004"
    title = "Probing for sensitive files and admin paths"
    severity = Severity.MEDIUM
    tactic = "Reconnaissance"
    technique_id = "T1595.003"
    technique_name = "Active Scanning: Wordlist Scanning"
    description = (
        "One source requesting several well-known sensitive paths (.env, .git, phpMyAdmin...)."
    )

    def __init__(self, min_distinct: int = 2) -> None:
        self.min_distinct = min_distinct
        self.params = {"min_distinct": min_distinct}

    def evaluate(self, events: Sequence[Event]) -> list[Alert]:
        alerts = []
        for ip, evs in group_by_ip(events, _is_web).items():
            hits: list[tuple[Event, str]] = []
            for e in evs:
                m = _SENSITIVE_PATH.search(_decode(e.extra.get("path", "")))
                if m:
                    hits.append((e, m.group(0).lower()))
            distinct = sorted({h for _, h in hits})
            if len(distinct) >= self.min_distinct:
                alerts.append(
                    self._alert(
                        ip,
                        [e for e, _ in hits],
                        description=f"{ip} probed {len(distinct)} sensitive paths: {', '.join(distinct)}.",
                    )
                )
        return alerts


# -------------------------------------------------------------------------- registry
RULE_CLASSES: list[type[Rule]] = [
    SSHBruteForce,
    SSHSuccessAfterFailures,
    SSHUserEnumeration,
    WebScanner,
    WebAttackPatterns,
    WebSuspiciousUserAgent,
    WebSensitivePathProbe,
]


def default_rules(overrides: dict[str, dict[str, Any]] | None = None) -> list[Rule]:
    """Instantiate every rule, applying per-rule parameter overrides.

    ``overrides`` maps a rule ID to constructor kwargs, e.g.
    ``{"SSH-001": {"threshold": 10}}``. Unknown IDs or parameters raise an error
    rather than being silently ignored: a typo in a detection config should be loud.
    """
    overrides = dict(overrides or {})
    known = {cls.id for cls in RULE_CLASSES}
    unknown = set(overrides) - known
    if unknown:
        raise ValueError(f"unknown rule id(s) in config: {', '.join(sorted(unknown))}")
    return [cls(**overrides.get(cls.id, {})) for cls in RULE_CLASSES]
