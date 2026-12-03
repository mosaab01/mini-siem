"""Log parsers that normalize raw lines into :class:`~minisiem.models.Event` objects.

Supported formats:
  * OpenSSH ``sshd`` messages in syslog format (e.g. ``/var/log/auth.log``)
  * Apache / Nginx *combined* access log format

Timestamps are normalized to naive UTC. Syslog lines carry no year or timezone,
so the caller supplies the year and the clock is assumed to be UTC.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .models import Event

_SSH_LINE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+\S+\s+sshd(?:\[\d+\])?:\s+(?P<msg>.*)$"
)
_SSH_FAILED = re.compile(
    r"^Failed (?:password|publickey) for (?P<invalid>invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\S+) port \d+"
)
_SSH_ACCEPTED = re.compile(r"^Accepted (?P<method>\w+) for (?P<user>\S+) from (?P<ip>\S+) port \d+")
_SSH_INVALID = re.compile(r"^Invalid user (?P<user>\S*) from (?P<ip>\S+)")

_WEB_LINE = re.compile(
    r"^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "
    r'"(?P<method>[A-Z]+) (?P<path>\S+)(?: [^"]*)?" '
    r'(?P<status>\d{3}) (?P<size>\S+)(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?'
)


@dataclass
class ParseResult:
    events: list[Event] = field(default_factory=list)
    lines: int = 0
    skipped: int = 0


def _parse_ssh(line: str, year: int) -> Event | None:
    m = _SSH_LINE.match(line)
    if not m:
        return None
    try:
        ts = datetime.strptime(f"{year} {' '.join(m['ts'].split())}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None
    msg = m["msg"]

    if f := _SSH_FAILED.match(msg):
        return Event(
            ts,
            "ssh",
            "ssh_failed",
            f["ip"],
            f["user"],
            line,
            {"invalid_user": bool(f["invalid"])},
        )
    if a := _SSH_ACCEPTED.match(msg):
        return Event(ts, "ssh", "ssh_accepted", a["ip"], a["user"], line, {"method": a["method"]})
    if i := _SSH_INVALID.match(msg):
        return Event(ts, "ssh", "ssh_invalid_user", i["ip"], i["user"] or None, line)
    return None


def _parse_web(line: str) -> Event | None:
    m = _WEB_LINE.match(line)
    if not m:
        return None
    try:
        ts = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return None
    ts = ts.astimezone(timezone.utc).replace(tzinfo=None)
    extra = {
        "method": m["method"],
        "path": m["path"],
        "status": int(m["status"]),
        "user_agent": m["ua"] or "",
    }
    return Event(ts, "web", "http_request", m["ip"], None, line, extra)


def parse_line(line: str, year: int | None = None) -> Event | None:
    """Parse one log line. Returns ``None`` if the line is not a recognised format."""
    line = line.rstrip("\r\n")
    if not line.strip():
        return None
    year = year or datetime.now(timezone.utc).year
    return _parse_ssh(line, year) or _parse_web(line)


def parse_lines(lines: Iterable[str], year: int | None = None) -> ParseResult:
    result = ParseResult()
    for line in lines:
        if not line.strip():
            continue
        result.lines += 1
        event = parse_line(line, year)
        if event is None:
            result.skipped += 1
        else:
            result.events.append(event)
    return result


def parse_file(path: str | Path, year: int | None = None) -> ParseResult:
    # errors="replace": logs are untrusted input and may contain invalid bytes
    with open(path, encoding="utf-8", errors="replace") as fh:
        return parse_lines(fh, year)
