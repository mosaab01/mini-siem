"""End-to-end: generated logs -> parsers -> rules -> storage."""

import pytest

from minisiem.engine import analyze_files
from minisiem.models import Severity
from minisiem.sample import YEAR, write_sample_logs
from minisiem.storage import AlertStore


@pytest.fixture(scope="module")
def result(tmp_path_factory):
    out = tmp_path_factory.mktemp("logs")
    ssh_log, web_log = write_sample_logs(out)
    return analyze_files([ssh_log, web_log], year=YEAR)


def found(result, rule_id, ip):
    return [a for a in result.alerts if a.rule_id == rule_id and a.src_ip == ip]


def test_every_line_is_parsed(result):
    assert result.skipped == 0 and result.events == result.lines


def test_each_scripted_attack_is_detected(result):
    expected = [
        ("SSH-001", "203.0.113.45"),
        ("SSH-001", "198.51.100.23"),
        ("SSH-002", "198.51.100.23"),
        ("SSH-003", "192.0.2.77"),
        ("WEB-001", "203.0.113.99"),
        ("WEB-002", "198.51.100.7"),
        ("WEB-002", "192.0.2.150"),
        ("WEB-002", "192.0.2.201"),
        ("WEB-003", "203.0.113.99"),
        ("WEB-003", "198.51.100.7"),
        ("WEB-004", "203.0.113.99"),
    ]
    for rule_id, ip in expected:
        assert found(result, rule_id, ip), f"missing {rule_id} for {ip}"


def test_no_false_positives_on_benign_traffic(result):
    attackers = {
        "203.0.113.45", "198.51.100.23", "192.0.2.77", "203.0.113.99",
        "198.51.100.7", "192.0.2.150", "192.0.2.201",
    }  # fmt: skip
    noisy = [a for a in result.alerts if a.src_ip not in attackers]
    assert noisy == [], f"unexpected alerts: {[(a.rule_id, a.src_ip) for a in noisy]}"


def test_slow_enumeration_does_not_trip_brute_force(result):
    assert not found(result, "SSH-001", "192.0.2.77")


def test_compromise_is_the_top_alert(result):
    top = result.alerts[0]
    assert top.severity == Severity.CRITICAL and top.src_ip == "198.51.100.23"


def test_storage_roundtrip_filters_and_idempotency(result, tmp_path):
    store = AlertStore(tmp_path / "siem.db")
    store.add_alerts(result.alerts)
    store.add_alerts(result.alerts)  # re-ingesting must not duplicate
    assert len(store.list_alerts()) == len(result.alerts)

    crit = store.list_alerts(min_severity=Severity.CRITICAL)
    assert [a.rule_id for a in crit] == ["SSH-002"]
    assert {a.rule_id for a in store.list_alerts(rule_id="WEB-002")} == {"WEB-002"}
    assert all(a.src_ip == "203.0.113.99" for a in store.list_alerts(src_ip="203.0.113.99"))

    original = next(a for a in result.alerts if a.rule_id == "SSH-002")
    restored = crit[0]
    assert restored.to_dict() == original.to_dict()

    stats = store.stats()
    assert stats["total"] == len(result.alerts)
    assert stats["by_severity"]["critical"] == 1
    assert "Credential Access" in {t["tactic"] for t in stats["tactics"]}

    store.clear()
    assert store.list_alerts() == []


def test_storage_is_safe_against_sql_injection_in_filters(result, tmp_path):
    store = AlertStore(tmp_path / "siem.db")
    store.add_alerts(result.alerts)
    assert store.list_alerts(src_ip="1.1.1.1' OR '1'='1") == []
    assert len(store.list_alerts()) == len(result.alerts)  # table intact
