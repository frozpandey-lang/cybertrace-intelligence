"""Standalone HTTP microservice mode for containerized Docker Compose deployments."""

from __future__ import annotations

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .anomaly import detect_ip_anomalies
from .correlate import correlate_intelligence_findings
from .reports import generate_report_artifact
from .stats import analyze_historical_traffic


class AnalyticsHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path == "/health":
            self._send_json(200, {"status": "ok", "service": "cybertrace-python-analytics"})
        else:
            self._send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
        req = json.loads(body)

        connections = req.get("connections", [])
        ip_records = req.get("ip_records", [])
        security_events = req.get("security_events", [])
        sync_sources = req.get("sync_sources", [])

        stats_summary = analyze_historical_traffic(connections, ip_records, security_events)
        anomalies = detect_ip_anomalies(connections)
        correlated = correlate_intelligence_findings(ip_records, anomalies)

        if self.path == "/v1/report":
            meta = generate_report_artifact(
                output_dir=Path(req.get("output_dir", "/tmp/cybertrace-reports")),
                report_id=req["report_id"],
                title=req["title"],
                report_type=req.get("report_type", "executive_soc"),
                time_range=req.get("time_range", "24h"),
                fmt=req.get("format", "html"),
                stats_summary=stats_summary,
                correlated_findings=correlated,
                security_events=security_events,
                sync_sources=sync_sources,
            )
            self._send_json(200, {"ok": True, "report": meta})
            return

        self._send_json(
            200,
            {
                "ok": True,
                "summary": stats_summary,
                "anomalies": anomalies,
                "correlated_findings": correlated,
                "risk_trend": stats_summary.get("risk_trend", []),
            },
        )

    def log_message(self, format: str, *args: object) -> None:
        return

    def _send_json(self, code: int, payload: dict[str, object]) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


def main() -> None:
    host = os.environ.get("ANALYTICS_BIND_HOST", "0.0.0.0")
    port = int(os.environ.get("ANALYTICS_BIND_PORT", "8090"))
    srv = ThreadingHTTPServer((host, port), AnalyticsHandler)
    print(f"CyberTrace Python Analytics listening on http://{host}:{port}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
