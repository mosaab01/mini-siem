"""Flask dashboard and JSON API over the alert store."""

from __future__ import annotations

from flask import Flask, abort, jsonify, render_template, request
from flask.typing import ResponseReturnValue

from .models import Severity
from .storage import AlertStore


def technique_url(technique_id: str) -> str:
    base = "https://attack.mitre.org/techniques/"
    return base + technique_id.replace(".", "/") + "/"


def create_app(db_path: str) -> Flask:
    app = Flask(__name__)
    store = AlertStore(db_path)
    app.jinja_env.globals["technique_url"] = technique_url

    def read_filters() -> dict:
        sev = request.args.get("severity", "").strip()
        try:
            min_severity = Severity.parse(sev) if sev else None
        except ValueError:
            abort(400, description=f"invalid severity: {sev!r}")
        return {
            "min_severity": min_severity,
            "rule_id": request.args.get("rule", "").strip() or None,
            "src_ip": request.args.get("ip", "").strip() or None,
        }

    @app.after_request
    def security_headers(resp):  # type: ignore[no-untyped-def]
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'self'"
        )
        return resp

    @app.get("/")
    def index() -> ResponseReturnValue:
        filters = read_filters()
        stats = store.stats()
        return render_template(
            "dashboard.html",
            alerts=store.list_alerts(**filters),
            stats=stats,
            max_ip=max([i["alerts"] for i in stats["top_ips"]], default=1),
            max_tactic=max([t["alerts"] for t in stats["tactics"]], default=1),
            selected={
                "severity": request.args.get("severity", ""),
                "rule": request.args.get("rule", ""),
                "ip": request.args.get("ip", ""),
            },
            severities=[s.label for s in reversed(Severity)],
        )

    @app.get("/api/alerts")
    def api_alerts() -> ResponseReturnValue:
        filters = read_filters()
        limit = request.args.get("limit", default=500, type=int)
        return jsonify([a.to_dict() for a in store.list_alerts(limit=limit, **filters)])

    @app.get("/api/stats")
    def api_stats() -> ResponseReturnValue:
        return jsonify(store.stats())

    @app.get("/healthz")
    def healthz() -> ResponseReturnValue:
        return jsonify(status="ok")

    return app
