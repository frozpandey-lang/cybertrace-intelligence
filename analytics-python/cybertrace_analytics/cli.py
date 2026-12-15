"""CLI & IPC entry point invoked by the Rust Scheduler and Report API."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from .anomaly import detect_ip_anomalies
from .correlate import correlate_intelligence_findings
from .reports import generate_report_artifact
from .stats import analyze_historical_traffic


def run_cli() -> int:
    raw = sys.stdin.read()
    if not raw.strip():
        print(json.dumps({"error": "Empty JSON stdin payload"}))
        return 1

    req = json.loads(raw)
    cmd = req.get("command", "analyze")
    connections = req.get("connections", [])
    ip_records = req.get("ip_records", [])
    security_events = req.get("security_events", [])
    sync_sources = req.get("sync_sources", [])

    stats_summary = analyze_historical_traffic(connections, ip_records, security_events)
    anomalies = detect_ip_anomalies(connections)
    correlated = correlate_intelligence_findings(ip_records, anomalies)

    if cmd == "report":
        meta = generate_report_artifact(
            output_dir=Path(req["output_dir"]),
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
        print(json.dumps({"ok": True, "report": meta}))
        return 0

    print(
        json.dumps(
            {
                "ok": True,
                "summary": stats_summary,
                "anomalies": anomalies,
                "correlated_findings": correlated,
                "risk_trend": stats_summary.get("risk_trend", []),
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(run_cli())
