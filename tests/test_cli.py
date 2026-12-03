import json

import pytest

from minisiem.cli import main
from minisiem.sample import write_sample_logs
from minisiem.storage import AlertStore


@pytest.fixture
def logs(tmp_path):
    return [str(p) for p in write_sample_logs(tmp_path / "logs")]


def test_demo_populates_database(tmp_path, capsys):
    db = tmp_path / "siem.db"
    assert main(["demo", "--db", str(db), "--out-dir", str(tmp_path / "out")]) == 0
    assert AlertStore(db).stats()["total"] > 0
    assert "minisiem serve" in capsys.readouterr().out


def test_analyze_table_output(logs, capsys):
    assert main(["analyze", *logs, "--year", "2026"]) == 0
    out = capsys.readouterr()
    assert "CRITICAL" in out.out and "198.51.100.23" in out.out
    assert "0 skipped" in out.err


def test_analyze_json_and_min_severity(logs, capsys):
    assert (
        main(["analyze", *logs, "--year", "2026", "--format", "json", "--min-severity", "critical"])
        == 0
    )
    data = json.loads(capsys.readouterr().out)
    assert [a["rule_id"] for a in data] == ["SSH-002"]


def test_fail_on_sets_exit_code(logs):
    assert main(["analyze", *logs, "--year", "2026", "--fail-on", "critical"]) == 2


def test_fail_on_passes_when_clean(tmp_path):
    clean = tmp_path / "clean.log"
    clean.write_text(
        "Nov 30 08:00:00 h sshd[1]: Accepted publickey for a from 10.0.0.1 port 1 ssh2\n"
    )
    assert main(["analyze", str(clean), "--year", "2026", "--fail-on", "low"]) == 0


def test_config_overrides_thresholds(logs, capsys, tmp_path):
    cfg = tmp_path / "cfg.json"
    cfg.write_text(json.dumps({"SSH-001": {"threshold": 1000}}))
    main(["analyze", *logs, "--year", "2026", "--format", "json", "--config", str(cfg)])
    rule_ids = {a["rule_id"] for a in json.loads(capsys.readouterr().out)}
    assert "SSH-001" not in rule_ids and "SSH-002" in rule_ids


def test_bad_config_reports_error(logs, tmp_path, capsys):
    cfg = tmp_path / "cfg.json"
    cfg.write_text('{"SSH-001": {"treshold": 3}}')
    assert main(["analyze", *logs, "--config", str(cfg)]) == 1
    assert "error:" in capsys.readouterr().err


def test_missing_file_reports_error(capsys):
    assert main(["analyze", "/nonexistent/file.log"]) == 1
    assert "error:" in capsys.readouterr().err


def test_analyze_stores_alerts(logs, tmp_path):
    db = tmp_path / "a.db"
    main(["analyze", *logs, "--year", "2026", "--db", str(db), "--reset"])
    assert AlertStore(db).stats()["total"] > 0


def test_rules_listing(capsys):
    assert main(["rules"]) == 0
    out = capsys.readouterr().out
    assert "SSH-001" in out and "T1110" in out and "WEB-004" in out
