use crate::config::AppConfig;
use crate::db::Database;
use crate::models::{AnalyticsSnapshot, GeneratedReport, SecurityEvent};
use anyhow::{anyhow, bail, Context, Result};
use chrono::Utc;
use serde_json::json;
use std::process::Stdio;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use uuid::Uuid;

#[derive(Clone)]
pub struct PythonAnalyticsBridge {
    pub python_bin: String,
    pub analytics_dir: std::path::PathBuf,
    pub reports_dir: std::path::PathBuf,
    pub remote_url: Option<String>,
}

impl PythonAnalyticsBridge {
    pub fn from_config(cfg: &AppConfig) -> Self {
        Self {
            python_bin: cfg.python_bin.clone(),
            analytics_dir: cfg.analytics_dir.clone(),
            reports_dir: cfg.reports_dir.clone(),
            remote_url: std::env::var("PYTHON_ANALYTICS_URL")
                .ok()
                .filter(|s| !s.trim().is_empty()),
        }
    }

    async fn execute_payload(&self, endpoint: &str, payload: serde_json::Value) -> Result<serde_json::Value> {
        if let Some(base) = &self.remote_url {
            let client = reqwest::Client::new();
            let url = format!("{}{}", base.trim_end_matches('/'), endpoint);
            if let Ok(resp) = client.post(&url).json(&payload).send().await {
                if resp.status().is_success() {
                    return Ok(resp.json().await?);
                }
            }
        }

        let mut child = Command::new(&self.python_bin)
            .arg("-m")
            .arg("cybertrace_analytics.cli")
            .current_dir(&self.analytics_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .with_context(|| {
                format!(
                    "Failed launching Python analytics worker in {}",
                    self.analytics_dir.display()
                )
            })?;

        let raw_in = serde_json::to_vec(&payload)?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(&raw_in).await?;
        }

        let output = child.wait_with_output().await?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!("Python analytics engine exited with error: {stderr}");
        }

        let parsed: serde_json::Value = serde_json::from_slice(&output.stdout)
            .map_err(|e| anyhow!("Invalid JSON from Python analytics engine: {e}"))?;
        if parsed.get("ok").and_then(|v| v.as_bool()) != Some(true) {
            bail!("Python analytics returned error: {parsed}");
        }
        Ok(parsed)
    }

    /// Runs statistical traffic analysis & MAD outlier detection and stores an `AnalyticsSnapshot`.
    pub async fn run_scheduled_analysis(&self, db: &Database, window_label: &str) -> Result<AnalyticsSnapshot> {
        let connections = db.list_connections(None, None, None, None, None, 2500).await?;
        let ip_records = db.list_ip_records(None, None, None, 2000).await?;
        let security_events = db.list_security_events(None, None, None, None, 500).await?;

        let payload = json!({
            "command": "analyze",
            "connections": connections,
            "ip_records": ip_records,
            "security_events": security_events,
        });

        let res = self.execute_payload("/v1/analyze", payload).await?;
        let snap = AnalyticsSnapshot {
            id: Uuid::new_v4().to_string(),
            computed_at: Utc::now().to_rfc3339(),
            window_label: window_label.to_string(),
            summary: res.get("summary").cloned().unwrap_or_else(|| json!({})),
            anomalies: res.get("anomalies").cloned().unwrap_or_else(|| json!([])),
            risk_trend: res.get("risk_trend").cloned().unwrap_or_else(|| json!([])),
        };
        db.save_analytics_snapshot(&snap).await?;

        // Promote high-confidence Python MAD statistical anomalies to explainable SecurityEvents
        if let Some(arr) = snap.anomalies.as_array() {
            for anom in arr.iter().take(5) {
                let Some(ip) = anom.get("ip").and_then(|v| v.as_str()) else {
                    continue;
                };
                let conf = anom
                    .get("confidence_score")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(70) as i32;
                let sev = anom
                    .get("severity")
                    .and_then(|v| v.as_str())
                    .unwrap_or("medium")
                    .to_string();
                let reasons: Vec<String> = anom
                    .get("reasons")
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str().map(|s| s.to_string()))
                            .collect()
                    })
                    .unwrap_or_default();

                let since = (Utc::now() - chrono::Duration::minutes(30)).to_rfc3339();
                if !db
                    .has_recent_open_event(ip, "python_statistical_anomaly", &since)
                    .await?
                {
                    let now = Utc::now().to_rfc3339();
                    let ev = SecurityEvent {
                        id: Uuid::new_v4().to_string(),
                        created_at: now.clone(),
                        updated_at: now,
                        event_type: "python_statistical_anomaly".to_string(),
                        severity: sev,
                        confidence_level: if conf >= 85 { "high" } else { "medium" }.to_string(),
                        confidence_score: conf,
                        primary_ip: ip.to_string(),
                        peer_ip: None,
                        country_iso: None,
                        asn_str: None,
                        protocol: None,
                        dst_port: None,
                        direction: None,
                        title: format!("Statistical Traffic Outlier Detected: {ip}"),
                        detection_reason: format!(
                            "Python MAD statistical engine flagged host {} across historical baseline: {}.",
                            ip,
                            reasons.join("; ")
                        ),
                        matched_sources: vec![],
                        match_timestamps: vec![Utc::now().to_rfc3339()],
                        related_event_ids: vec![],
                        recommended_steps: vec![
                            "Inspect Historical Analytics & Network Forensics for flow volume and port spread changes.".to_string(),
                            "Cross-reference host activity with scheduled backups, CDN transfers, or authorized scans.".to_string(),
                        ],
                        status: "open".to_string(),
                        assigned_to: None,
                        resolution_notes: None,
                    };
                    let _ = db.insert_security_event(&ev).await;
                }
            }
        }

        Ok(snap)
    }

    pub async fn generate_forensic_report(
        &self,
        db: &Database,
        title: &str,
        report_type: &str,
        time_range: &str,
        format: &str,
        created_by: &str,
    ) -> Result<GeneratedReport> {
        let report_id = Uuid::new_v4().to_string();
        let connections = db.list_connections(None, None, None, None, None, 2500).await?;
        let ip_records = db.list_ip_records(None, None, None, 2000).await?;
        let security_events = db.list_security_events(None, None, None, None, 500).await?;
        let sync_sources = db.list_sync_sources().await?;

        let payload = json!({
            "command": "report",
            "output_dir": self.reports_dir.display().to_string(),
            "report_id": report_id,
            "title": title,
            "report_type": report_type,
            "time_range": time_range,
            "format": format,
            "connections": connections,
            "ip_records": ip_records,
            "security_events": security_events,
            "sync_sources": sync_sources,
        });

        let res = self.execute_payload("/v1/report", payload).await?;
        let meta = res
            .get("report")
            .ok_or_else(|| anyhow!("Missing report metadata from Python generator"))?;

        let rep = GeneratedReport {
            id: report_id,
            title: title.to_string(),
            report_type: report_type.to_string(),
            time_range: time_range.to_string(),
            format: meta
                .get("format")
                .and_then(|v| v.as_str())
                .unwrap_or(format)
                .to_string(),
            file_path: meta
                .get("file_path")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            checksum_sha256: meta
                .get("checksum_sha256")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            summary: meta
                .get("summary")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            created_by: created_by.to_string(),
            created_at: Utc::now().to_rfc3339(),
        };
        db.insert_report(&rep).await?;
        Ok(rep)
    }
}
