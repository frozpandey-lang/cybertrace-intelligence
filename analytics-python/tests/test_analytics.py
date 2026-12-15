from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from cybertrace_analytics.anomaly import detect_ip_anomalies
from cybertrace_analytics.correlate import correlate_intelligence_findings
from cybertrace_analytics.reports import generate_report_artifact
from cybertrace_analytics.stats import analyze_historical_traffic, shannon_entropy


class TestCyberTraceAnalytics(unittest.TestCase):
    def test_shannon_entropy_and_stats(self) -> None:
        self.assertAlmostEqual(shannon_entropy({"TCP": 50, "UDP": 50}), 1.0, places=3)
        self.assertEqual(shannon_entropy({}), 0.0)

        conns = [
            {
                "protocol": "TCP",
                "dst_port": 443,
                "byte_count": 1200,
                "direction": "outbound",
                "src_ip": "192.168.1.5",
                "dst_ip": "1.1.1.1",
                "dst_country_iso": "AU",
                "dst_asn": "AS13335",
                "observed_at": "2026-12-14T10:15:00Z",
                "is_suspicious": False,
            },
            {
                "protocol": "DNS",
                "dst_port": 53,
                "byte_count": 140,
                "direction": "outbound",
                "src_ip": "192.168.1.5",
                "dst_ip": "8.8.8.8",
                "dst_country_iso": "US",
                "dst_asn": "AS15169",
                "observed_at": "2026-12-14T10:16:00Z",
                "is_suspicious": False,
            },
        ]
        ips = [
            {"ip": "1.1.1.1", "risk_score": 0, "reputation_status": "observed_no_indicators"},
            {"ip": "198.51.100.99", "risk_score": 84, "reputation_status": "feed_matched", "threat_match_count": 2},
        ]
        summary = analyze_historical_traffic(conns, ips, [])
        self.assertEqual(summary["total_flows_analyzed"], 2)
        self.assertEqual(summary["high_risk_ip_count"], 1)
        self.assertGreater(summary["protocol_entropy_bits"], 0.9)

    def test_mad_anomaly_detection_and_report_checksum(self) -> None:
        conns = []
        for idx in range(1, 8):
            conns.append(
                {
                    "src_ip": "192.168.1.10",
                    "dst_ip": f"93.184.216.{idx}",
                    "dst_port": 443,
                    "byte_count": 500,
                    "direction": "outbound",
                    "protocol": "TCP",
                }
            )
        # Add port-scanning / high-volume outlier host
        for port in range(20, 42):
            conns.append(
                {
                    "src_ip": "192.168.1.10",
                    "dst_ip": "185.220.101.45",
                    "dst_port": port,
                    "byte_count": 50_000,
                    "direction": "outbound",
                    "protocol": "TCP",
                }
            )

        anomalies = detect_ip_anomalies(conns)
        self.assertTrue(any(a["ip"] == "185.220.101.45" for a in anomalies))

        correlated = correlate_intelligence_findings(
            [
                {
                    "ip": "185.220.101.45",
                    "country_iso": "DE",
                    "asn_str": "AS205100",
                    "reputation_status": "feed_matched",
                    "risk_score": 82,
                    "threat_match_count": 1,
                }
            ],
            anomalies,
        )
        self.assertEqual(len(correlated), 1)
        self.assertGreaterEqual(correlated[0]["combined_confidence"], 82)

        with tempfile.TemporaryDirectory() as tmpdir:
            rep = generate_report_artifact(
                output_dir=Path(tmpdir),
                report_id="test-001",
                title="Unit Test SOC Report",
                report_type="executive_soc",
                time_range="24h",
                fmt="html",
                stats_summary={"total_flows_analyzed": len(conns), "total_unique_ips": 8},
                correlated_findings=correlated,
                security_events=[],
                sync_sources=[{"id": "feed-feodo", "name": "Feodo", "current_status": "succeeded", "attribution": "abuse.ch"}],
            )
            self.assertEqual(len(rep["checksum_sha256"]), 64)
            self.assertTrue(Path(rep["file_path"]).exists())


if __name__ == "__main__":
    unittest.main()
