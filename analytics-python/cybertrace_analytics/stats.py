"""Statistical traffic analytics, Shannon entropy, concentration metrics, and historical drift."""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from typing import Any


def shannon_entropy(counts: dict[str, int]) -> float:
    """Computes Shannon entropy H in bits over a frequency mapping."""
    total = sum(v for v in counts.values() if v > 0)
    if total <= 0:
        return 0.0
    entropy = 0.0
    for count in counts.values():
        if count > 0:
            p = count / total
            entropy -= p * math.log2(p)
    return round(entropy, 4)


def herfindahl_index(counts: dict[str, int]) -> float:
    """Computes normalized Herfindahl-Hirschman concentration index in [0, 1]."""
    total = sum(v for v in counts.values() if v > 0)
    if total <= 0:
        return 0.0
    return round(sum((v / total) ** 2 for v in counts.values() if v > 0), 4)


def analyze_historical_traffic(
    connections: list[dict[str, Any]],
    ip_records: list[dict[str, Any]],
    security_events: list[dict[str, Any]],
) -> dict[str, Any]:
    """Computes statistical summaries, protocol/country/ASN distributions, and risk trends."""
    proto_counts: Counter[str] = Counter()
    dst_port_counts: Counter[str] = Counter()
    country_bytes: defaultdict[str, int] = defaultdict(int)
    asn_bytes: defaultdict[str, int] = defaultdict(int)
    bucket_series: defaultdict[str, dict[str, int]] = defaultdict(
        lambda: {"connections": 0, "inbound_bytes": 0, "outbound_bytes": 0, "suspicious": 0}
    )

    inbound_bytes = 0
    outbound_bytes = 0

    for conn in connections:
        proto = str(conn.get("protocol") or "OTHER")
        proto_counts[proto] += 1
        dport = int(conn.get("dst_port") or 0)
        if dport > 0:
            dst_port_counts[str(dport)] += 1

        bcount = int(conn.get("byte_count") or 0)
        direction = str(conn.get("direction") or "outbound")
        if direction == "inbound":
            inbound_bytes += bcount
        else:
            outbound_bytes += bcount

        c_iso = conn.get("dst_country_iso") or conn.get("src_country_iso")
        if c_iso:
            country_bytes[str(c_iso)] += max(bcount, 1)

        asn = conn.get("dst_asn") or conn.get("src_asn")
        if asn:
            asn_bytes[str(asn)] += max(bcount, 1)

        ts = str(conn.get("observed_at") or "")
        bucket = ts[:13] + ":00Z" if len(ts) >= 13 else "unknown"
        bucket_series[bucket]["connections"] += 1
        if direction == "inbound":
            bucket_series[bucket]["inbound_bytes"] += bcount
        else:
            bucket_series[bucket]["outbound_bytes"] += bcount
        if conn.get("is_suspicious"):
            bucket_series[bucket]["suspicious"] += 1

    risk_scores = [int(r.get("risk_score") or 0) for r in ip_records]
    avg_risk = round(sum(risk_scores) / len(risk_scores), 2) if risk_scores else 0.0
    high_risk_ips = sum(1 for s in risk_scores if s >= 60)

    total_bytes = inbound_bytes + outbound_bytes
    asymmetry_ratio = (
        round(outbound_bytes / max(inbound_bytes, 1), 3) if total_bytes > 0 else 1.0
    )

    risk_trend = []
    for bucket_key in sorted(bucket_series.keys()):
        b = bucket_series[bucket_key]
        susp_ratio = (b["suspicious"] / max(b["connections"], 1)) * 100.0
        risk_trend.append(
            {
                "bucket": bucket_key,
                "connections": b["connections"],
                "inbound_bytes": b["inbound_bytes"],
                "outbound_bytes": b["outbound_bytes"],
                "suspicious_flows": b["suspicious"],
                "suspicious_pct": round(susp_ratio, 2),
            }
        )

    return {
        "total_flows_analyzed": len(connections),
        "total_unique_ips": len(ip_records),
        "total_security_events": len(security_events),
        "inbound_bytes": inbound_bytes,
        "outbound_bytes": outbound_bytes,
        "egress_ingress_ratio": asymmetry_ratio,
        "protocol_entropy_bits": shannon_entropy(dict(proto_counts)),
        "destination_port_entropy_bits": shannon_entropy(dict(dst_port_counts)),
        "country_concentration_hhi": herfindahl_index(dict(country_bytes)),
        "asn_concentration_hhi": herfindahl_index(dict(asn_bytes)),
        "average_ip_risk_score": avg_risk,
        "high_risk_ip_count": high_risk_ips,
        "protocol_breakdown": dict(proto_counts),
        "risk_trend": risk_trend,
    }
