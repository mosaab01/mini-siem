import pytest
from helpers import accepted, failed, http, invalid

from minisiem.engine import analyze_events
from minisiem.models import Severity
from minisiem.rules import (
    SSHBruteForce,
    SSHSuccessAfterFailures,
    SSHUserEnumeration,
    WebAttackPatterns,
    WebScanner,
    WebSensitivePathProbe,
    WebSuspiciousUserAgent,
    default_rules,
)

IP = "203.0.113.5"


# ------------------------------------------------------------------- SSH-001
def test_brute_force_triggers_at_threshold():
    events = [failed(IP, i * 5) for i in range(5)]
    alerts = SSHBruteForce(threshold=5, window_seconds=60).evaluate(events)
    assert len(alerts) == 1
    assert alerts[0].count == 5 and alerts[0].severity == Severity.HIGH
    assert alerts[0].technique_id == "T1110"


def test_brute_force_below_threshold_is_quiet():
    events = [failed(IP, i * 5) for i in range(4)]
    assert SSHBruteForce(threshold=5).evaluate(events) == []


def test_slow_drip_outside_window_is_quiet():
    # 10 failures but only one per 2 minutes: never 5 inside a 60s window.
    events = [failed(IP, i * 120) for i in range(10)]
    assert SSHBruteForce(threshold=5, window_seconds=60).evaluate(events) == []


def test_sustained_attack_yields_one_merged_alert():
    events = [failed(IP, i * 2) for i in range(100)]
    alerts = SSHBruteForce().evaluate(events)
    assert len(alerts) == 1 and alerts[0].count == 100


def test_separate_bursts_yield_separate_alerts():
    events = [failed(IP, i) for i in range(6)] + [failed(IP, 10_000 + i) for i in range(6)]
    assert len(SSHBruteForce().evaluate(events)) == 2


def test_sources_are_isolated():
    events = [failed("1.1.1.1", i) for i in range(3)] + [failed("2.2.2.2", i) for i in range(3)]
    assert SSHBruteForce(threshold=5).evaluate(events) == []


# ------------------------------------------------------------------- SSH-002
def test_success_after_failures_is_critical():
    events = [failed(IP, i) for i in range(6)] + [accepted(IP, 10, "root")]
    alerts = SSHSuccessAfterFailures().evaluate(events)
    assert len(alerts) == 1
    assert alerts[0].severity == Severity.CRITICAL
    assert "root" in alerts[0].description


def test_success_without_prior_failures_is_quiet():
    assert SSHSuccessAfterFailures().evaluate([accepted(IP, 10)]) == []


def test_success_long_after_failures_is_quiet():
    events = [failed(IP, i) for i in range(6)] + [accepted(IP, 5000)]
    assert SSHSuccessAfterFailures(window_seconds=300).evaluate(events) == []


def test_failures_before_success_from_different_ip_do_not_correlate():
    events = [failed("9.9.9.9", i) for i in range(6)] + [accepted(IP, 10)]
    assert SSHSuccessAfterFailures().evaluate(events) == []


# ------------------------------------------------------------------- SSH-003
def test_user_enumeration_needs_distinct_users():
    same = [invalid(IP, i, "admin") for i in range(10)]
    assert SSHUserEnumeration(threshold=5).evaluate(same) == []
    distinct = [invalid(IP, i, f"user{i}") for i in range(5)]
    alerts = SSHUserEnumeration(threshold=5).evaluate(distinct)
    assert len(alerts) == 1 and alerts[0].technique_id == "T1087"


# ------------------------------------------------------------------- WEB rules
def test_scanner_404_burst():
    events = [http(IP, i, f"/x{i}", 404) for i in range(15)]
    assert len(WebScanner(threshold=15).evaluate(events)) == 1
    assert WebScanner(threshold=16).evaluate(events) == []


def test_scanner_ignores_successful_requests():
    assert WebScanner(threshold=5).evaluate([http(IP, i, f"/p{i}", 200) for i in range(50)]) == []


@pytest.mark.parametrize(
    ("path", "category"),
    [
        ("/p.php?id=1%27%20OR%201%3D1--%20", "SQL injection"),
        ("/p.php?id=1%20UNION%20SELECT%20user,pass%20FROM%20users", "SQL injection"),
        ("/s?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", "Cross-site scripting"),
        ("/d?f=../../../../etc/passwd", "Path traversal"),
        ("/d?f=..%252f..%252fetc%252fpasswd", "Path traversal"),  # double encoded
        ("/ping?host=8.8.8.8;cat%20/etc/hosts", "Command injection"),
    ],
)
def test_attack_patterns_detected(path, category):
    alerts = WebAttackPatterns().evaluate([http(IP, 0, path, 200)])
    assert [a.title.split(": ")[1] for a in alerts] == [category]


def test_attack_severity_depends_on_response():
    blocked = WebAttackPatterns().evaluate([http(IP, 0, "/a?q=<script>", 403)])
    served = WebAttackPatterns().evaluate([http(IP, 0, "/a?q=<script>", 200)])
    assert blocked[0].severity == Severity.MEDIUM
    assert served[0].severity == Severity.HIGH


def test_benign_urls_do_not_alert():
    paths = [
        "/",
        "/products?id=42",
        "/search?q=union+station",
        "/blog/how-to-select-a-laptop",
        "/a/b/c.css",
    ]
    assert WebAttackPatterns().evaluate([http(IP, i, p) for i, p in enumerate(paths)]) == []


def test_tool_user_agent():
    events = [http(IP, i, ua="sqlmap/1.7.2#stable") for i in range(3)] + [http("8.8.8.8", 1)]
    alerts = WebSuspiciousUserAgent().evaluate(events)
    assert len(alerts) == 1 and alerts[0].src_ip == IP and "sqlmap" in alerts[0].description


def test_sensitive_path_probe_needs_multiple_distinct_paths():
    one = [http(IP, i, "/.env", 404) for i in range(10)]
    assert WebSensitivePathProbe(min_distinct=2).evaluate(one) == []
    two = [http(IP, 0, "/.env", 404), http(IP, 1, "/.git/config", 404)]
    alerts = WebSensitivePathProbe(min_distinct=2).evaluate(two)
    assert len(alerts) == 1 and alerts[0].technique_id == "T1595.003"


# ------------------------------------------------------------------- registry / engine
def test_default_rules_overrides_and_validation():
    rules = {r.id: r for r in default_rules({"SSH-001": {"threshold": 99}})}
    assert rules["SSH-001"].threshold == 99
    with pytest.raises(ValueError, match="unknown rule id"):
        default_rules({"NOPE-1": {}})
    with pytest.raises(TypeError):
        default_rules({"SSH-001": {"treshold": 3}})  # typo must be loud


def test_engine_sorts_by_severity_and_is_order_independent():
    events = (
        [failed(IP, i) for i in range(6)]
        + [accepted(IP, 10)]
        + [http("8.8.8.8", 0, "/a?q=<script>", 200)]
    )
    forward = analyze_events(events)
    backward = analyze_events(list(reversed(events)))
    assert [a.id for a in forward] == [a.id for a in backward]
    severities = [int(a.severity) for a in forward]
    assert severities == sorted(severities, reverse=True)
    assert forward[0].severity == Severity.CRITICAL


def test_alert_ids_are_stable_and_distinct_per_title():
    events = [http(IP, 0, "/a?q=<script>&f=../../etc/passwd", 200)]
    alerts = WebAttackPatterns().evaluate(events)
    assert len(alerts) == 2 and len({a.id for a in alerts}) == 2
