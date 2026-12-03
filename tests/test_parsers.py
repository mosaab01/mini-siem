from datetime import datetime

from minisiem.parsers import parse_file, parse_line, parse_lines

SSH_FAIL = (
    "Nov 30 08:15:02 web-01 sshd[1234]: Failed password for root from 203.0.113.5 port 4242 ssh2"
)
SSH_FAIL_INVALID = (
    "Nov  3 08:15:02 web-01 sshd[1234]: Failed password for invalid user admin "
    "from 203.0.113.5 port 4242 ssh2"
)
SSH_OK = (
    "Nov 30 08:16:00 web-01 sshd[1235]: Accepted publickey for alice from 10.0.0.9 port 5000 ssh2"
)
SSH_INVALID = "Nov 30 08:15:01 web-01 sshd[1234]: Invalid user oracle from 203.0.113.5 port 4242"
WEB = '203.0.113.9 - - [30/Nov/2026:08:00:01 +0000] "GET /index.php?id=1 HTTP/1.1" 404 162 "-" "sqlmap/1.7"'


def test_ssh_failed():
    ev = parse_line(SSH_FAIL, year=2026)
    assert ev.action == "ssh_failed"
    assert (ev.src_ip, ev.user) == ("203.0.113.5", "root")
    assert ev.timestamp == datetime(2026, 11, 30, 8, 15, 2)
    assert ev.extra["invalid_user"] is False


def test_ssh_failed_invalid_user_and_padded_day():
    ev = parse_line(SSH_FAIL_INVALID, year=2026)
    assert ev.extra["invalid_user"] is True
    assert ev.user == "admin"
    assert ev.timestamp.day == 3


def test_ssh_accepted_and_invalid_user():
    ok = parse_line(SSH_OK, year=2026)
    assert (ok.action, ok.user, ok.extra["method"]) == ("ssh_accepted", "alice", "publickey")
    inv = parse_line(SSH_INVALID, year=2026)
    assert (inv.action, inv.user) == ("ssh_invalid_user", "oracle")


def test_web_line_normalizes_timezone_to_utc():
    ev = parse_line(WEB.replace("+0000", "+0200"))
    assert ev.timestamp == datetime(2026, 11, 30, 6, 0, 1)
    assert ev.extra["status"] == 404
    assert ev.extra["user_agent"] == "sqlmap/1.7"
    assert ev.extra["path"] == "/index.php?id=1"


def test_unrecognised_and_blank_lines():
    assert parse_line("totally not a log line") is None
    assert parse_line("   ") is None
    assert parse_line("Nov 30 08:15:02 web-01 sshd[1]: Connection closed by 1.2.3.4") is None


def test_invalid_date_is_skipped_not_crashed():
    line = "Feb 30 08:15:02 web-01 sshd[1]: Failed password for root from 1.2.3.4 port 1 ssh2"
    assert parse_line(line, year=2026) is None


def test_parse_lines_counts_skipped():
    res = parse_lines([SSH_FAIL, "garbage", "", WEB], year=2026)
    assert (res.lines, len(res.events), res.skipped) == (3, 2, 1)


def test_parse_file_tolerates_binary_garbage(tmp_path):
    p = tmp_path / "mixed.log"
    p.write_bytes(SSH_FAIL.encode() + b"\n\xff\xfe\x00bad bytes\n")
    res = parse_file(p, year=2026)
    assert len(res.events) == 1 and res.skipped == 1
