"""SQLite persistence for alerts. All queries are parameterized."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any

from .models import Alert, Severity

_SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id             TEXT PRIMARY KEY,
    rule_id        TEXT NOT NULL,
    title          TEXT NOT NULL,
    severity       INTEGER NOT NULL,
    src_ip         TEXT NOT NULL,
    first_seen     TEXT NOT NULL,
    last_seen      TEXT NOT NULL,
    count          INTEGER NOT NULL,
    tactic         TEXT NOT NULL,
    technique_id   TEXT NOT NULL,
    technique_name TEXT NOT NULL,
    description    TEXT NOT NULL,
    evidence       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts (severity DESC, first_seen);
CREATE INDEX IF NOT EXISTS idx_alerts_src_ip ON alerts (src_ip);
"""


class AlertStore:
    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        with self._connect() as conn:
            conn.executescript(_SCHEMA)

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        try:
            with conn:  # commit / rollback
                yield conn
        finally:
            conn.close()

    def add_alerts(self, alerts: Iterable[Alert]) -> int:
        rows = [
            (
                a.id,
                a.rule_id,
                a.title,
                int(a.severity),
                a.src_ip,
                a.first_seen.isoformat(),
                a.last_seen.isoformat(),
                a.count,
                a.tactic,
                a.technique_id,
                a.technique_name,
                a.description,
                json.dumps(a.evidence),
            )
            for a in alerts
        ]
        with self._connect() as conn:
            conn.executemany(
                "INSERT OR REPLACE INTO alerts VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", rows
            )
        return len(rows)

    def clear(self) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM alerts")

    @staticmethod
    def _from_row(row: sqlite3.Row) -> Alert:
        return Alert(
            rule_id=row["rule_id"],
            title=row["title"],
            severity=Severity(row["severity"]),
            src_ip=row["src_ip"],
            first_seen=datetime.fromisoformat(row["first_seen"]),
            last_seen=datetime.fromisoformat(row["last_seen"]),
            count=row["count"],
            tactic=row["tactic"],
            technique_id=row["technique_id"],
            technique_name=row["technique_name"],
            description=row["description"],
            evidence=json.loads(row["evidence"]),
        )

    def list_alerts(
        self,
        min_severity: Severity | None = None,
        rule_id: str | None = None,
        src_ip: str | None = None,
        limit: int = 500,
    ) -> list[Alert]:
        where, params = [], []
        if min_severity is not None:
            where.append("severity >= ?")
            params.append(int(min_severity))
        if rule_id:
            where.append("rule_id = ?")
            params.append(rule_id)
        if src_ip:
            where.append("src_ip = ?")
            params.append(src_ip)
        sql = "SELECT * FROM alerts"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY severity DESC, first_seen DESC LIMIT ?"
        params.append(max(1, min(limit, 5000)))
        with self._connect() as conn:
            return [self._from_row(r) for r in conn.execute(sql, params)]

    def stats(self) -> dict[str, Any]:
        with self._connect() as conn:
            total = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
            by_sev = {s.label: 0 for s in Severity}
            for r in conn.execute("SELECT severity, COUNT(*) c FROM alerts GROUP BY severity"):
                by_sev[Severity(r["severity"]).label] = r["c"]
            top_ips = [
                {"src_ip": r["src_ip"], "alerts": r["c"]}
                for r in conn.execute(
                    "SELECT src_ip, COUNT(*) c FROM alerts GROUP BY src_ip ORDER BY c DESC, src_ip LIMIT 5"
                )
            ]
            tactics = [
                {"tactic": r["tactic"], "alerts": r["c"]}
                for r in conn.execute(
                    "SELECT tactic, COUNT(*) c FROM alerts GROUP BY tactic ORDER BY c DESC, tactic"
                )
            ]
            rules = [
                r["rule_id"] for r in conn.execute("SELECT DISTINCT rule_id FROM alerts ORDER BY 1")
            ]
        return {
            "total": total,
            "by_severity": by_sev,
            "top_ips": top_ips,
            "tactics": tactics,
            "rule_ids": rules,
        }
