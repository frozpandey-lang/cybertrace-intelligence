"""Executive and Technical Forensic Report Generator (HTML, Markdown, JSON with SHA-256 integrity)."""

from __future__ import annotations

import hashlib
import html
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def generate_report_artifact(
    output_dir: Path,
    report_id: str,
    title: str,
    report_type: str,
    time_range: str,
    fmt: str,
    stats_summary: dict[str, Any],
    correlated_findings: list[dict[str, Any]],
    security_events: list[dict[str, Any]],
    sync_sources: list[dict[str, Any]],
) -> dict[str, Any]:
    """Writes a verified forensic/executive intelligence report to disk and returns its metadata + SHA-256."""
    output_dir.mkdir(parents=True, exist_ok=True)
    generated_at = datetime.now(timezone.utc).isoformat()
    clean_fmt = fmt.lower().strip()
    ext = {"html": "html", "markdown": "md", "md": "md", "json": "json"}.get(clean_fmt, "html")
    out_path = output_dir / f"cybertrace-report-{report_id}.{ext}"

    payload_obj = {
        "report_id": report_id,
        "title": title,
        "report_type": report_type,
        "time_range": time_range,
        "generated_at": generated_at,
        "methodology_disclaimer": (
            "Geolocation reflects registered GeoIP/ASN network infrastructure allocation and does not identify "
            "threat actor identity. Public threat feed matches represent reported/historical indicator associations "
            "and require flow/host verification."
        ),
        "statistics": stats_summary,
        "correlated_findings": correlated_findings[:35],
        "recent_security_events": security_events[:35],
        "intelligence_sources": [
            {
                "id": s.get("id"),
                "name": s.get("name"),
                "status": s.get("current_status"),
                "dataset_version": s.get("dataset_version"),
                "last_success_at": s.get("last_success_at"),
                "attribution": s.get("attribution"),
            }
            for s in sync_sources
        ],
    }

    if ext == "json":
        content_bytes = json.dumps(payload_obj, indent=2).encode("utf-8")
    elif ext == "md":
        content_bytes = _render_markdown(payload_obj).encode("utf-8")
    else:
        content_bytes = _render_html(payload_obj).encode("utf-8")

    sha256_hex = hashlib.sha256(content_bytes).hexdigest()
    tmp_path = out_path.with_suffix(f".{ext}.tmp")
    tmp_path.write_bytes(content_bytes)
    tmp_path.replace(out_path)

    summary_line = (
        f"Analyzed {stats_summary.get('total_flows_analyzed', 0)} flows across "
        f"{stats_summary.get('total_unique_ips', 0)} unique IPs; "
        f"{len(correlated_findings)} correlated findings, "
        f"{stats_summary.get('total_security_events', 0)} security events."
    )

    return {
        "file_path": str(out_path),
        "checksum_sha256": sha256_hex,
        "summary": summary_line,
        "format": "markdown" if ext == "md" else ext,
    }


def _render_markdown(data: dict[str, Any]) -> str:
    st = data["statistics"]
    lines = [
        f"# {data['title']}",
        "",
        f"- **Report ID**: `{data['report_id']}`",
        f"- **Type**: `{data['report_type']}` | **Window**: `{data['time_range']}`",
        f"- **Generated (UTC)**: `{data['generated_at']}`",
        "",
        f"> **Forensic Attribution Notice**: {data['methodology_disclaimer']}",
        "",
        "## 1. Statistical Telemetry Summary",
        "",
        f"- **Total Flows Analyzed**: {st.get('total_flows_analyzed', 0)}",
        f"- **Unique Observed IPs**: {st.get('total_unique_ips', 0)}",
        f"- **Security Events**: {st.get('total_security_events', 0)}",
        f"- **Inbound / Outbound Bytes**: {st.get('inbound_bytes', 0)} / {st.get('outbound_bytes', 0)}",
        f"- **Protocol Entropy (bits)**: {st.get('protocol_entropy_bits', 0.0)}",
        f"- **Destination Port Entropy (bits)**: {st.get('destination_port_entropy_bits', 0.0)}",
        "",
        "## 2. Correlated IP Findings",
        "",
        "| IP Address | Country | ASN / Org | Reputation | Risk | Confidence | Reasons |",
        "| :--- | :--- | :--- | :--- | ---: | ---: | :--- |",
    ]
    for f in data["correlated_findings"]:
        reasons = "; ".join(f.get("reasons", []))
        lines.append(
            f"| `{f['ip']}` | {f.get('country_iso') or 'Unverified'} | "
            f"{f.get('asn_str') or 'N/A'} {f.get('organization') or ''} | "
            f"`{f['reputation_status']}` | {f['risk_score']} | {f['combined_confidence']}% | {reasons} |"
        )
    if not data["correlated_findings"]:
        lines.append("| _None_ | - | - | - | 0 | 0% | No elevated risk findings in window |")

    lines.extend(["", "## 3. Synchronized Intelligence Dataset Attribution", ""])
    for src in data["intelligence_sources"]:
        lines.append(
            f"- **{src.get('name')}** (`{src.get('status')}`, version: `{src.get('dataset_version') or 'N/A'}`): {src.get('attribution')}"
        )
    return "\n".join(lines) + "\n"


def _render_html(data: dict[str, Any]) -> str:
    st = data["statistics"]
    esc = html.escape
    rows_html = []
    for f in data["correlated_findings"]:
        reasons = "; ".join(f.get("reasons", []))
        rows_html.append(
            f"<tr>"
            f"<td><code>{esc(str(f['ip']))}</code></td>"
            f"<td>{esc(str(f.get('country_iso') or 'Unverified'))}</td>"
            f"<td>{esc(str(f.get('asn_str') or 'N/A'))} {esc(str(f.get('organization') or ''))}</td>"
            f"<td>{esc(str(f['reputation_status']))}</td>"
            f"<td>{int(f['risk_score'])}</td>"
            f"<td>{int(f['combined_confidence'])}%</td>"
            f"<td>{esc(reasons)}</td>"
            f"</tr>"
        )
    if not rows_html:
        rows_html.append(
            "<tr><td colspan='7'>No elevated risk findings recorded in the selected window.</td></tr>"
        )

    src_items = "".join(
        f"<li><strong>{esc(str(s.get('name')))}</strong> "
        f"(status: <code>{esc(str(s.get('status')))}</code>, "
        f"last sync: <code>{esc(str(s.get('last_success_at') or 'pending'))}</code>) — "
        f"{esc(str(s.get('attribution')))}</li>"
        for s in data["intelligence_sources"]
    )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{esc(data['title'])} — CyberTrace Intelligence</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background: #0b1120; color: #e2e8f0; margin: 2rem; line-height: 1.5; }}
  h1, h2 {{ color: #38bdf8; border-bottom: 1px solid #1e293b; padding-bottom: 0.4rem; }}
  .notice {{ background: #1e293b; border-left: 4px solid #f59e0b; padding: 0.9rem 1.2rem; margin: 1rem 0; font-size: 0.92rem; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 0.85rem; margin: 1.2rem 0; }}
  .card {{ background: #111827; border: 1px solid #1f2937; border-radius: 8px; padding: 0.9rem; }}
  .card .k {{ color: #94a3b8; font-size: 0.8rem; text-transform: uppercase; }}
  .card .v {{ font-size: 1.35rem; font-weight: 700; color: #f8fafc; margin-top: 0.25rem; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 1rem; font-size: 0.88rem; }}
  th, td {{ border: 1px solid #1e293b; padding: 0.55rem 0.7rem; text-align: left; }}
  th {{ background: #1e293b; color: #bae6fd; }}
  code {{ color: #7dd3fc; }}
</style>
</head>
<body>
  <h1>{esc(data['title'])}</h1>
  <p>Report ID: <code>{esc(data['report_id'])}</code> &bull; Type: <code>{esc(data['report_type'])}</code> &bull; Window: <code>{esc(data['time_range'])}</code> &bull; Generated: <code>{esc(data['generated_at'])}</code></p>
  <div class="notice"><strong>Forensic &amp; Attribution Accuracy Notice:</strong> {esc(data['methodology_disclaimer'])}</div>
  <h2>1. Executive Telemetry Metrics</h2>
  <div class="grid">
    <div class="card"><div class="k">Flows Analyzed</div><div class="v">{st.get('total_flows_analyzed', 0)}</div></div>
    <div class="card"><div class="k">Unique Observed IPs</div><div class="v">{st.get('total_unique_ips', 0)}</div></div>
    <div class="card"><div class="k">Security Events</div><div class="v">{st.get('total_security_events', 0)}</div></div>
    <div class="card"><div class="k">High-Risk IPs</div><div class="v">{st.get('high_risk_ip_count', 0)}</div></div>
    <div class="card"><div class="k">Protocol Entropy</div><div class="v">{st.get('protocol_entropy_bits', 0.0)} bits</div></div>
    <div class="card"><div class="k">Port Entropy</div><div class="v">{st.get('destination_port_entropy_bits', 0.0)} bits</div></div>
  </div>
  <h2>2. Correlated Threat &amp; Anomaly Findings</h2>
  <table>
    <thead><tr><th>IP</th><th>Country</th><th>ASN / Organization</th><th>Reputation</th><th>Risk</th><th>Confidence</th><th>Explainable Reasons</th></tr></thead>
    <tbody>{''.join(rows_html)}</tbody>
  </table>
  <h2>3. Intelligence Dataset Attribution</h2>
  <ul>{src_items}</ul>
</body>
</html>"""
