"""Pipeline orchestration: parse -> normalize -> detect -> prioritize."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path

from .models import Alert, Event
from .parsers import parse_file
from .rules import Rule, default_rules


@dataclass
class AnalysisResult:
    alerts: list[Alert]
    events: int
    lines: int
    skipped: int


def analyze_events(events: Iterable[Event], rules: Sequence[Rule] | None = None) -> list[Alert]:
    """Run every rule over the events and return alerts, most severe first."""
    active = list(rules) if rules is not None else default_rules()
    ordered = sorted(events, key=lambda e: e.timestamp)
    alerts = [alert for rule in active for alert in rule.evaluate(ordered)]
    alerts.sort(key=lambda a: (-int(a.severity), a.first_seen, a.src_ip))
    return alerts


def analyze_files(
    paths: Iterable[str | Path],
    year: int | None = None,
    rules: Sequence[Rule] | None = None,
) -> AnalysisResult:
    events: list[Event] = []
    lines = skipped = 0
    for path in paths:
        parsed = parse_file(path, year)
        events.extend(parsed.events)
        lines += parsed.lines
        skipped += parsed.skipped
    return AnalysisResult(analyze_events(events, rules), len(events), lines, skipped)
