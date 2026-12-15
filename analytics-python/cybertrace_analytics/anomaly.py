"""Robust statistical anomaly detection using Median Absolute Deviation (MAD) and multi-feature scoring."""

from __future__ import annotations

import statistics
from collections import defaultdict
from typing import Any


def modified_z_scores(values: list[float]) -> list[float]:
    """Computes Iglewicz and Hoaglin modified Z-scores using Median Absolute Deviation (MAD)."""
    if len(values) < 3:
        return [0.0 for _ in values]
    med = statistics.median(values)
    abs_devs = [abs(v - med) for v in values]
    mad = statistics.median(abs_devs)
    if mad == 0:
        mean_ad = sum(abs_devs) / len(abs_devs)
        if mean_ad == 0:
            return [0.0 for _ in values]
        return [round((v - med) / (1.253314 * mean_ad), 3) for v in values]
    return [round(0.6745 * (v - med) / mad, 3) for v in values]


def detect_ip_anomalies(
    connections: list[dict[str, Any]],
    z_threshold: float = 3.5,
) -> list[dict[str, Any]]:
    """Detects anomalous source/destination hosts across byte volume, flow frequency, and port fan-out."""
    per_ip: defaultdict[str, dict[str, Any]] = defaultdict(
        lambda: {"flows": 0, "bytes": 0, "ports": set(), "peers": set(), "dns_queries": 0}
    )

    for conn in connections:
        src = str(conn.get("src_ip") or "")
        dst = str(conn.get("dst_ip") or "")
        if not src or not dst:
            continue
        target = dst if conn.get("direction") == "outbound" else src
        entry = per_ip[target]
        entry["flows"] += 1
        entry["bytes"] += int(conn.get("byte_count") or 0)
        dport = int(conn.get("dst_port") or 0)
        if dport > 0:
            entry["ports"].add(dport)
        entry["peers"].add(src if target == dst else dst)
        if conn.get("protocol") == "DNS":
            entry["dns_queries"] += 1

    ips = list(per_ip.keys())
    if not ips:
        return []

    flow_vals = [float(per_ip[ip]["flows"]) for ip in ips]
    byte_vals = [float(per_ip[ip]["bytes"]) for ip in ips]
    port_vals = [float(len(per_ip[ip]["ports"])) for ip in ips]

    flow_z = modified_z_scores(flow_vals)
    byte_z = modified_z_scores(byte_vals)
    port_z = modified_z_scores(port_vals)

    anomalies: list[dict[str, Any]] = []
    for idx, ip in enumerate(ips):
        fz, bz, pz = flow_z[idx], byte_z[idx], port_z[idx]
        max_z = max(fz, bz, pz)
        port_count = len(per_ip[ip]["ports"])

        reasons = []
        if fz >= z_threshold:
            reasons.append(f"Flow rate outlier (MAD z={fz:.2f}, flows={per_ip[ip]['flows']})")
        if bz >= z_threshold:
            reasons.append(f"Byte transfer outlier (MAD z={bz:.2f}, bytes={per_ip[ip]['bytes']})")
        if pz >= z_threshold or port_count >= 12:
            reasons.append(f"Port fan-out anomaly (distinct ports={port_count}, MAD z={pz:.2f})")

        if reasons:
            severity = "high" if max_z >= 6.0 or port_count >= 20 else "medium"
            confidence = min(94, max(62, int(60 + max_z * 4)))
            anomalies.append(
                {
                    "ip": ip,
                    "flows": per_ip[ip]["flows"],
                    "bytes": per_ip[ip]["bytes"],
                    "distinct_ports": port_count,
                    "distinct_peers": len(per_ip[ip]["peers"]),
                    "max_modified_z": round(max_z, 3),
                    "severity": severity,
                    "confidence_score": confidence,
                    "reasons": reasons,
                }
            )

    anomalies.sort(key=lambda a: (a["max_modified_z"], a["bytes"]), reverse=True)
    return anomalies[:50]
