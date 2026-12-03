from datetime import datetime

import pytest

from minisiem.dashboard import create_app, technique_url
from minisiem.models import Alert, Severity
from minisiem.storage import AlertStore


def make_alert(**kw):
    base = dict(
        rule_id="SSH-001", title="SSH brute-force attempt", severity=Severity.HIGH,
        src_ip="203.0.113.5", first_seen=datetime(2026, 11, 30, 8, 0), last_seen=datetime(2026, 11, 30, 8, 1),
        count=7, tactic="Credential Access", technique_id="T1110", technique_name="Brute Force",
        description="d", evidence=["line 1"],
    )  # fmt: skip
    base.update(kw)
    return Alert(**base)


@pytest.fixture
def client(tmp_path):
    db = tmp_path / "siem.db"
    AlertStore(db).add_alerts(
        [
            make_alert(),
            make_alert(rule_id="SSH-002", title="Login after failures", severity=Severity.CRITICAL, src_ip="198.51.100.23"),
            make_alert(
                rule_id="WEB-002", title="Web attack", severity=Severity.MEDIUM, src_ip="192.0.2.9",
                evidence=['<script>alert("xss")</script>'],
            ),
        ]
    )  # fmt: skip
    return create_app(str(db)).test_client()


def test_index_renders(client):
    resp = client.get("/")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "Mini SIEM" in html and "Login after failures" in html


def test_log_content_is_escaped(client):
    html = client.get("/").get_data(as_text=True)
    assert '<script>alert("xss")</script>' not in html
    assert "&lt;script&gt;" in html


def test_security_headers(client):
    h = client.get("/").headers
    assert h["X-Frame-Options"] == "DENY"
    assert "script-src" not in h["Content-Security-Policy"]
    assert h["Content-Security-Policy"].startswith("default-src 'none'")


def test_api_filters(client):
    assert len(client.get("/api/alerts").json) == 3
    assert [a["rule_id"] for a in client.get("/api/alerts?severity=critical").json] == ["SSH-002"]
    assert len(client.get("/api/alerts?severity=high").json) == 2
    assert [a["src_ip"] for a in client.get("/api/alerts?ip=192.0.2.9").json] == ["192.0.2.9"]
    assert len(client.get("/api/alerts?rule=SSH-001").json) == 1


def test_invalid_severity_is_rejected(client):
    assert client.get("/api/alerts?severity=bogus").status_code == 400
    assert client.get("/?severity=bogus").status_code == 400


def test_stats_and_health(client):
    stats = client.get("/api/stats").json
    assert stats["total"] == 3 and stats["by_severity"]["critical"] == 1
    assert client.get("/healthz").json == {"status": "ok"}


def test_empty_database_renders(tmp_path):
    c = create_app(str(tmp_path / "empty.db")).test_client()
    assert c.get("/").status_code == 200
    assert c.get("/api/alerts").json == []


def test_technique_url():
    assert technique_url("T1110") == "https://attack.mitre.org/techniques/T1110/"
    assert technique_url("T1595.002") == "https://attack.mitre.org/techniques/T1595/002/"
