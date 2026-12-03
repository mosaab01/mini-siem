"""Command-line interface: ``minisiem analyze | demo | serve | rules``."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .engine import AnalysisResult, analyze_files
from .models import Alert, Severity
from .rules import RULE_CLASSES, Rule, default_rules
from .sample import YEAR, write_sample_logs
from .storage import AlertStore

_COLORS = {
    Severity.CRITICAL: "\033[1;41;97m",
    Severity.HIGH: "\033[1;31m",
    Severity.MEDIUM: "\033[33m",
    Severity.LOW: "\033[36m",
}
_RESET = "\033[0m"


def _load_rules(config_path: str | None) -> list[Rule]:
    if not config_path:
        return default_rules()
    with open(config_path, encoding="utf-8") as fh:
        return default_rules(json.load(fh))


def _print_table(alerts: Sequence[Alert], color: bool) -> None:
    if not alerts:
        print("No alerts.")
        return
    print(f"{'SEVERITY':<9} {'FIRST SEEN':<19} {'RULE':<8} {'SOURCE':<16} {'COUNT':>5}  TITLE")
    for a in alerts:
        sev = f"{a.severity.label.upper():<9}"
        if color:
            sev = f"{_COLORS[a.severity]}{sev}{_RESET}"
        print(
            f"{sev} {a.first_seen:%Y-%m-%d %H:%M:%S} {a.rule_id:<8} "
            f"{a.src_ip:<16} {a.count:>5}  {a.title}"
        )


def _summary(result: AnalysisResult) -> str:
    return (
        f"Parsed {result.events} events from {result.lines} lines "
        f"({result.skipped} skipped) -> {len(result.alerts)} alerts"
    )


def cmd_analyze(args: argparse.Namespace) -> int:
    rules = _load_rules(args.config)
    result = analyze_files(args.logs, year=args.year, rules=rules)
    alerts = [a for a in result.alerts if a.severity >= args.min_severity]

    if args.db:
        store = AlertStore(args.db)
        if args.reset:
            store.clear()
        store.add_alerts(result.alerts)

    if args.format == "json":
        print(json.dumps([a.to_dict() for a in alerts], indent=2))
    else:
        _print_table(alerts, color=sys.stdout.isatty())
        print(f"\n{_summary(result)}", file=sys.stderr)

    if args.fail_on and any(a.severity >= args.fail_on for a in result.alerts):
        return 2
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    ssh_log, web_log = write_sample_logs(args.out_dir)
    result = analyze_files([ssh_log, web_log], year=YEAR)
    store = AlertStore(args.db)
    store.clear()
    store.add_alerts(result.alerts)
    print(f"Wrote sample logs to {Path(args.out_dir).resolve()}")
    print(_summary(result))
    print(f"Alerts stored in {args.db}. Start the dashboard with: minisiem serve --db {args.db}")
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    from .dashboard import create_app

    app = create_app(args.db)
    app.run(host=args.host, port=args.port)
    return 0


def cmd_rules(_: argparse.Namespace) -> int:
    print(f"{'ID':<8} {'SEVERITY':<9} {'ATT&CK':<10} {'TITLE':<46} PARAMETERS")
    for cls in RULE_CLASSES:
        rule = cls()
        params = ", ".join(f"{k}={v}" for k, v in rule.params.items()) or "-"
        print(
            f"{rule.id:<8} {rule.severity.label:<9} {rule.technique_id:<10} "
            f"{rule.title:<46} {params}"
        )
    return 0


def _severity(value: str) -> Severity:
    try:
        return Severity.parse(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="minisiem", description="Lightweight SIEM-style log analysis pipeline."
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("analyze", help="analyze log files and report alerts")
    p.add_argument("logs", nargs="+", help="SSH auth logs and/or web access logs")
    p.add_argument("--db", help="also store alerts in this SQLite database")
    p.add_argument("--reset", action="store_true", help="clear stored alerts before saving")
    p.add_argument("--format", choices=["table", "json"], default="table")
    p.add_argument("--min-severity", type=_severity, default=Severity.LOW, metavar="LEVEL")
    p.add_argument("--year", type=int, help="year for syslog timestamps (default: current year)")
    p.add_argument("--config", help="JSON file of per-rule threshold overrides")
    p.add_argument(
        "--fail-on",
        type=_severity,
        metavar="LEVEL",
        help="exit with status 2 if any alert is at or above this severity (for CI use)",
    )
    p.set_defaults(func=cmd_analyze)

    p = sub.add_parser("demo", help="generate sample logs, analyze them and store the alerts")
    p.add_argument("--db", default="siem.db")
    p.add_argument("--out-dir", default="sample_logs")
    p.set_defaults(func=cmd_demo)

    p = sub.add_parser("serve", help="run the web dashboard")
    p.add_argument("--db", default="siem.db")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=5000)
    p.set_defaults(func=cmd_serve)

    p = sub.add_parser("rules", help="list detection rules and their parameters")
    p.set_defaults(func=cmd_rules)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (OSError, ValueError, TypeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
