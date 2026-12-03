"""Core data models shared across the pipeline."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls[value.strip().upper()]
        except KeyError as exc:
            valid = ", ".join(s.name.lower() for s in cls)
            raise ValueError(f"unknown severity {value!r} (choose from: {valid})") from exc

    @property
    def label(self) -> str:
        return self.name.lower()


@dataclass(frozen=True)
class Event:
    """A normalized log event. Parsers produce these; rules consume them."""

    timestamp: datetime
    source: str  # "ssh" | "web"
    action: str  # e.g. ssh_failed, ssh_accepted, ssh_invalid_user, http_request
    src_ip: str
    user: str | None = None
    raw: str = ""
    extra: dict[str, Any] = field(default_factory=dict, compare=False)


@dataclass
class Alert:
    """A detection produced by a rule, enriched with MITRE ATT&CK context."""

    rule_id: str
    title: str
    severity: Severity
    src_ip: str
    first_seen: datetime
    last_seen: datetime
    count: int
    tactic: str
    technique_id: str
    technique_name: str
    description: str
    evidence: list[str] = field(default_factory=list)

    @property
    def id(self) -> str:
        """Stable ID so re-analysing the same logs does not create duplicates."""
        key = f"{self.rule_id}|{self.title}|{self.src_ip}|{self.first_seen.isoformat()}"
        return hashlib.sha256(key.encode()).hexdigest()[:12]

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.label,
            "src_ip": self.src_ip,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "count": self.count,
            "tactic": self.tactic,
            "technique_id": self.technique_id,
            "technique_name": self.technique_name,
            "description": self.description,
            "evidence": list(self.evidence),
        }
