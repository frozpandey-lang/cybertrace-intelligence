"""Cross-source intelligence correlation and confidence calibration."""

from __future__ import annotations

from typing import Any


def correlate_intelligence_findings(
    ip_records: list[dict[str, Any]],
    anomalies: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Correlates statistical traffic anomalies with GeoIP, ASN, and threat feed reputation states."""
    anomaly_by_ip = {a["ip"]: a for a in anomalies}
    findings: list[dict[str, Any]] = []

    for rec in ip_records:
        ip = str(rec.get("ip") or "")
        rep = str(rec.get("reputation_status") or "unknown")
        risk = int(rec.get("risk_score") or 0)
        anom = anomaly_by_ip.get(ip)

        if risk < 35 and anom is None:
            continue

        reasons: list[str] = []
        if rep in ("feed_matched", "confirmed_blocklisted", "suspicious"):
            reasons.append(
                f"Reputation state '{rep}' (risk={risk}/100, feed matches={rec.get('threat_match_count', 0)})"
            )
        if anom is not None:
            reasons.extend(anom.get("reasons", []))

        combined_conf = min(
            96,
            max(
                risk,
                int(anom["confidence_score"]) if anom else 0,
            )
            + (10 if (risk >= 50 and anom is not None) else 0),
        )

        findings.append(
            {
                "ip": ip,
                "country_iso": rec.get("country_iso"),
                "country_name": rec.get("country_name"),
                "asn_str": rec.get("asn_str"),
                "organization": rec.get("organization"),
                "reputation_status": rep,
                "risk_score": risk,
                "combined_confidence": combined_conf,
                "has_behavioral_outlier": anom is not None,
                "reasons": reasons,
                "attribution_sources": rec.get("data_sources", []),
            }
        )

    findings.sort(key=lambda f: (f["combined_confidence"], f["risk_score"]), reverse=True)
    return findings[:100]
