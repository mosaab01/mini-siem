"""Small factories for building events in tests."""

from datetime import datetime, timedelta

from minisiem.models import Event

T0 = datetime(2026, 11, 30, 8, 0, 0)


def ssh(action: str, ip: str, offset: float, user: str = "root", **extra) -> Event:
    return Event(
        T0 + timedelta(seconds=offset),
        "ssh",
        action,
        ip,
        user,
        f"{action} {ip} {user} @{offset}",
        extra,
    )


def failed(ip: str, offset: float, user: str = "root") -> Event:
    return ssh("ssh_failed", ip, offset, user)


def accepted(ip: str, offset: float, user: str = "root") -> Event:
    return ssh("ssh_accepted", ip, offset, user)


def invalid(ip: str, offset: float, user: str) -> Event:
    return ssh("ssh_invalid_user", ip, offset, user)


def http(
    ip: str, offset: float, path: str = "/", status: int = 200, ua: str = "Mozilla/5.0"
) -> Event:
    return Event(
        T0 + timedelta(seconds=offset),
        "web",
        "http_request",
        ip,
        None,
        f"{ip} GET {path} {status}",
        {"method": "GET", "path": path, "status": status, "user_agent": ua},
    )
