"""Deterministic sample-log generator so the project can be demoed with zero setup.

The generated logs mix benign background noise with scripted attack scenarios
(documentation-range IPs only), so every detection rule has something to find
and the benign traffic exercises false-positive behaviour.
"""

from __future__ import annotations

import random
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import quote

BASE = datetime(2026, 11, 30, 8, 0, 0)
YEAR = BASE.year


def _syslog(dt: datetime, msg: str, pid: int) -> str:
    return f"{dt:%b} {dt.day:>2} {dt:%H:%M:%S} web-01 sshd[{pid}]: {msg}"


def generate_ssh_lines(seed: int = 42) -> list[str]:
    rng = random.Random(seed)
    rows: list[tuple[datetime, str]] = []

    def add(dt: datetime, msg: str) -> None:
        rows.append((dt, msg))

    # Benign: key-based logins from the internal network plus a few isolated typos.
    for _ in range(25):
        t = BASE + timedelta(seconds=rng.randint(0, 6 * 3600))
        user = rng.choice(["alice", "bob", "deploy"])
        add(
            t,
            f"Accepted publickey for {user} from 10.0.0.{rng.randint(10, 40)} port {rng.randint(40000, 60000)} ssh2",
        )
    for hours in (1, 3, 5):
        t = BASE + timedelta(hours=hours, minutes=7)
        add(t, "Failed password for alice from 10.0.0.15 port 51234 ssh2")

    # Scenario 1: classic brute force against root/admin (SSH-001).
    ip, start = "203.0.113.45", BASE + timedelta(hours=2)
    for i in range(40):
        t = start + timedelta(seconds=3 * i)
        user = ["root", "admin", "root", "oracle"][i % 4]
        port = 30000 + i
        if user in ("admin", "oracle"):
            add(t, f"Invalid user {user} from {ip} port {port}")
            add(t, f"Failed password for invalid user {user} from {ip} port {port} ssh2")
        else:
            add(t, f"Failed password for root from {ip} port {port} ssh2")

    # Scenario 2: brute force that SUCCEEDS (SSH-001 + SSH-002 critical).
    ip, start = "198.51.100.23", BASE + timedelta(hours=4)
    for i in range(12):
        add(
            start + timedelta(seconds=4 * i),
            f"Failed password for root from {ip} port {41000 + i} ssh2",
        )
    add(start + timedelta(seconds=53), f"Accepted password for root from {ip} port 41013 ssh2")

    # Scenario 3: slow username enumeration, deliberately below the brute-force threshold (SSH-003).
    ip, start = "192.0.2.77", BASE + timedelta(hours=5)
    names = ["postgres", "git", "jenkins", "svc_backup", "test1", "ftpuser", "guest", "mysql"]
    for i, name in enumerate(names):
        t = start + timedelta(seconds=20 * i)
        add(t, f"Invalid user {name} from {ip} port {52000 + i}")
        add(t, f"Failed password for invalid user {name} from {ip} port {52000 + i} ssh2")

    rows.sort(key=lambda r: r[0])
    return [_syslog(dt, msg, 1000 + i) for i, (dt, msg) in enumerate(rows)]


_BROWSER_UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"


def _web(
    dt: datetime, ip: str, path: str, status: int, ua: str = _BROWSER_UA, method: str = "GET"
) -> str:
    size = 512 if status == 200 else 162
    return f'{ip} - - [{dt:%d/%b/%Y:%H:%M:%S} +0000] "{method} {path} HTTP/1.1" {status} {size} "-" "{ua}"'


def generate_web_lines(seed: int = 42) -> list[str]:
    rng = random.Random(seed)
    rows: list[tuple[datetime, str]] = []

    # Benign traffic, including a handful of stray 404s spread over many clients.
    pages = [
        "/",
        "/about",
        "/products",
        "/contact",
        "/static/app.css",
        "/static/app.js",
        "/api/items",
    ]
    for _ in range(300):
        t = BASE + timedelta(seconds=rng.randint(0, 8 * 3600))
        ip = f"198.18.0.{rng.randint(1, 60)}"
        status = rng.choices([200, 304, 404], weights=[90, 8, 2])[0]
        rows.append(
            (t, _web(t, ip, rng.choice(pages) if status != 404 else "/favicon.ico", status))
        )

    # Scenario 1: Nikto-style scanner (WEB-001, WEB-003, WEB-004).
    ip, start = "203.0.113.99", BASE + timedelta(hours=3)
    ua = "Mozilla/5.00 (Nikto/2.1.6) (Evasions:None) (Test:Port Check)"
    probes = [
        f"/{w}"
        for w in (
            "admin",
            "login.php",
            "test",
            "backup",
            "old",
            "dev",
            "staging",
            "cgi-bin/test.cgi",
        )
    ]
    probes += [
        f"/{w}/"
        for w in ("uploads", "files", "tmp", "data", "private", "api/v1", "console", "manager")
    ]
    probes += [f"/page{i}.php" for i in range(20)]
    for i, path in enumerate(probes):
        t = start + timedelta(milliseconds=700 * i)
        rows.append((t, _web(t, ip, path, 404, ua)))
    for j, (path, status) in enumerate(
        [("/.env", 403), ("/.git/config", 404), ("/phpmyadmin/", 404), ("/server-status", 403)]
    ):
        t = start + timedelta(seconds=40 + j)
        rows.append((t, _web(t, ip, path, status, ua)))

    # Scenario 2: sqlmap exploiting a vulnerable parameter (WEB-002 SQLi, WEB-003).
    ip, start = "198.51.100.7", BASE + timedelta(hours=1, minutes=30)
    ua = "sqlmap/1.7.2#stable (https://sqlmap.org)"
    payloads = [
        "1' OR 1=1-- ",
        "1 UNION SELECT username,password FROM users--",
        "1; DROP TABLE users--",
        "1' AND SLEEP(5)--",
        "1 AND 1=(SELECT COUNT(*) FROM information_schema.tables)",
    ]
    for i in range(20):
        t = start + timedelta(seconds=2 * i)
        path = "/products.php?id=" + quote(payloads[i % len(payloads)], safe="")
        rows.append((t, _web(t, ip, path, 200 if i % 3 else 500, ua)))

    # Scenario 3: reflected XSS attempt from a normal-looking browser (WEB-002 XSS).
    ip, start = "192.0.2.150", BASE + timedelta(hours=6)
    for i in range(3):
        t = start + timedelta(seconds=15 * i)
        path = "/search?q=" + quote("<script>alert(document.cookie)</script>", safe="")
        rows.append((t, _web(t, ip, path, 200)))

    # Scenario 4: path traversal via curl (WEB-002 traversal, blocked with 400).
    ip, start = "192.0.2.201", BASE + timedelta(hours=7)
    for i, payload in enumerate(["../../../../etc/passwd", "..%2f..%2f..%2fetc%2fshadow"]):
        t = start + timedelta(seconds=5 * i)
        path = "/download?file=" + (payload if "%" in payload else quote(payload, safe="/."))
        rows.append((t, _web(t, ip, path, 400, "curl/8.4.0")))

    rows.sort(key=lambda r: r[0])
    return [line for _, line in rows]


def write_sample_logs(out_dir: str | Path, seed: int = 42) -> tuple[Path, Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    ssh_path, web_path = out / "auth.log", out / "access.log"
    ssh_path.write_text("\n".join(generate_ssh_lines(seed)) + "\n", encoding="utf-8")
    web_path.write_text("\n".join(generate_web_lines(seed)) + "\n", encoding="utf-8")
    return ssh_path, web_path
