use anyhow::{anyhow, bail, Context, Result};
use flate2::read::GzDecoder;
use rand::Rng;
use reqwest::header::{ETAG, IF_MODIFIED_SINCE, IF_NONE_MATCH, LAST_MODIFIED, RETRY_AFTER, USER_AGENT};
use reqwest::StatusCode;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::Path;
use std::time::Duration;
use tracing::{info, warn};

const PLATFORM_USER_AGENT: &str = "CyberTrace-Intelligence/2.0 (automated-public-feed-sync)";

/// Hard ceiling on any single downloaded dataset body (compressed), protecting memory.
pub const MAX_DOWNLOAD_BYTES: usize = 256 * 1024 * 1024;

/// A fetch failure that will not be fixed by retrying soon (bad credentials, removed endpoint,
/// missing resource). The scheduler uses this to avoid hammering upstream providers.
#[derive(Debug, Clone)]
pub struct PermanentFetchError {
    pub http_status: u16,
    pub requires_credentials: bool,
    pub message: String,
}

impl std::fmt::Display for PermanentFetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for PermanentFetchError {}

/// Removes secrets embedded in URL paths (e.g. abuse.ch `/exports/<AUTH-KEY>/`) before logging.
pub fn redact_url(url: &str, secret: Option<&str>) -> String {
    match secret {
        Some(sec) if !sec.is_empty() => url.replace(sec, "***"),
        _ => url.to_string(),
    }
}

#[derive(Debug, Clone)]
pub struct FetchRequest {
    pub url: String,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub expected_sha256: Option<String>,
    pub sha256_sidecar_url: Option<String>,
    pub optional_auth_header: Option<(String, String)>,
    /// Secret material embedded in `url` that must never be logged or persisted.
    pub redact_secret: Option<String>,
    pub max_retries: u32,
    pub base_backoff_ms: u64,
    pub max_backoff_ms: u64,
    pub timeout_secs: u64,
}

impl FetchRequest {
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            etag: None,
            last_modified: None,
            expected_sha256: None,
            sha256_sidecar_url: None,
            optional_auth_header: None,
            redact_secret: None,
            max_retries: 4,
            base_backoff_ms: 750,
            max_backoff_ms: 20_000,
            timeout_secs: 45,
        }
    }
}

#[derive(Debug, Clone)]
pub enum FetchOutcome {
    NotModified {
        http_status: u16,
    },
    Downloaded {
        bytes: Vec<u8>,
        sha256_hex: String,
        etag: Option<String>,
        last_modified: Option<String>,
        http_status: u16,
        verified_sidecar_checksum: bool,
    },
}

#[derive(Clone)]
pub struct DataCollector {
    client: reqwest::Client,
}

impl DataCollector {
    pub fn new() -> Result<Self> {
        let client = reqwest::Client::builder()
            .user_agent(PLATFORM_USER_AGENT)
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(60))
            .build()
            .context("Failed to initialize HTTPS collector client")?;
        Ok(Self { client })
    }

    /// Computes exponential backoff with jitter: min(max_ms, base_ms * 2^attempt) + random jitter.
    pub fn compute_backoff_delay(attempt: u32, base_ms: u64, max_ms: u64) -> Duration {
        let shift = attempt.min(10);
        let exp = base_ms.saturating_mul(1u64 << shift).min(max_ms);
        let jitter_cap = (exp / 4).max(1);
        let jitter = rand::thread_rng().gen_range(0..=jitter_cap);
        Duration::from_millis((exp + jitter).min(max_ms))
    }

    /// Fetches a public dataset respecting conditional HTTP headers, rate limits, exponential backoff,
    /// and cryptographic SHA-256 verification. Never bypasses authentication or access controls.
    pub async fn fetch(&self, req: &FetchRequest) -> Result<FetchOutcome> {
        let mut last_err: Option<anyhow::Error> = None;
        let log_url = redact_url(&req.url, req.redact_secret.as_deref());

        for attempt in 0..=req.max_retries {
            if attempt > 0 {
                let delay =
                    Self::compute_backoff_delay(attempt - 1, req.base_backoff_ms, req.max_backoff_ms);
                warn!(
                    url = %log_url,
                    attempt,
                    delay_ms = delay.as_millis(),
                    "Retrying public dataset download after transient failure"
                );
                tokio::time::sleep(delay).await;
            }

            let mut builder = self
                .client
                .get(&req.url)
                .header(USER_AGENT, PLATFORM_USER_AGENT)
                .timeout(Duration::from_secs(req.timeout_secs));

            if let Some(etag) = &req.etag {
                builder = builder.header(IF_NONE_MATCH, etag);
            }
            if let Some(lm) = &req.last_modified {
                builder = builder.header(IF_MODIFIED_SINCE, lm);
            }
            if let Some((header_name, header_val)) = &req.optional_auth_header {
                if let Ok(hname) = reqwest::header::HeaderName::from_bytes(header_name.as_bytes()) {
                    if let Ok(hval) = reqwest::header::HeaderValue::from_str(header_val) {
                        builder = builder.header(hname, hval);
                    }
                }
            }

            match builder.send().await {
                Ok(resp) => {
                    let status = resp.status();
                    if status == StatusCode::NOT_MODIFIED {
                        info!(url = %log_url, "Dataset unmodified (HTTP 304 Not Modified)");
                        return Ok(FetchOutcome::NotModified {
                            http_status: status.as_u16(),
                        });
                    }

                    // Strictly respect authentication / access controls without retrying unauthorized endpoints
                    if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
                        return Err(PermanentFetchError {
                            http_status: status.as_u16(),
                            requires_credentials: true,
                            message: format!(
                                "Upstream rejected credentials (HTTP {status}). Verify the configured API key for this provider."
                            ),
                        }
                        .into());
                    }

                    // Respect feed rate limits (HTTP 429) using Retry-After header if present
                    if status == StatusCode::TOO_MANY_REQUESTS {
                        let retry_secs = resp
                            .headers()
                            .get(RETRY_AFTER)
                            .and_then(|v| v.to_str().ok())
                            .and_then(|s| s.parse::<u64>().ok())
                            .unwrap_or(30)
                            .min(120);
                        warn!(
                            url = %log_url,
                            retry_secs,
                            "Upstream feed rate limit encountered (HTTP 429); honoring Retry-After"
                        );
                        if attempt < req.max_retries {
                            tokio::time::sleep(Duration::from_secs(retry_secs)).await;
                            last_err = Some(anyhow!("HTTP 429 Too Many Requests"));
                            continue;
                        } else {
                            bail!("Upstream feed rate limit persisted after retries (HTTP 429)");
                        }
                    }

                    if status.is_server_error() {
                        last_err = Some(anyhow!("Upstream server error HTTP {}", status));
                        continue;
                    }

                    if !status.is_success() {
                        let body = resp.text().await.unwrap_or_default();
                        let snippet: String = body.chars().take(240).collect();
                        return Err(PermanentFetchError {
                            http_status: status.as_u16(),
                            requires_credentials: false,
                            message: format!(
                                "Upstream returned non-retryable HTTP {status}: {}",
                                snippet.trim()
                            ),
                        }
                        .into());
                    }

                    if let Some(len) = resp.content_length() {
                        if len as usize > MAX_DOWNLOAD_BYTES {
                            bail!("Dataset exceeds {MAX_DOWNLOAD_BYTES} byte safety limit ({len} bytes announced)");
                        }
                    }

                    let etag = resp
                        .headers()
                        .get(ETAG)
                        .and_then(|v| v.to_str().ok())
                        .map(|s| s.to_string());
                    let last_modified = resp
                        .headers()
                        .get(LAST_MODIFIED)
                        .and_then(|v| v.to_str().ok())
                        .map(|s| s.to_string());

                    match read_body_capped(resp, MAX_DOWNLOAD_BYTES).await {
                        Ok(bytes) => {
                            let sha256_hex = compute_sha256_hex(&bytes);

                            if let Some(expected) = &req.expected_sha256 {
                                verify_sha256_digest(&bytes, expected)?;
                            }

                            let mut verified_sidecar = req.expected_sha256.is_some();
                            if let Some(sidecar_url) = &req.sha256_sidecar_url {
                                if let Ok(sidecar_resp) = self.client.get(sidecar_url).send().await {
                                    if sidecar_resp.status().is_success() {
                                        if let Ok(text) = sidecar_resp.text().await {
                                            if let Some(expected_tok) =
                                                extract_sha256_from_sidecar(&text)
                                            {
                                                verify_sha256_digest(&bytes, &expected_tok)?;
                                                verified_sidecar = true;
                                            }
                                        }
                                    }
                                }
                            }

                            return Ok(FetchOutcome::Downloaded {
                                bytes,
                                sha256_hex,
                                etag,
                                last_modified,
                                http_status: status.as_u16(),
                                verified_sidecar_checksum: verified_sidecar,
                            });
                        }
                        Err(err) => {
                            last_err = Some(anyhow!("Body read failure: {err}"));
                            continue;
                        }
                    }
                }
                Err(err) => {
                    last_err = Some(anyhow!("Network transport error: {err}"));
                    continue;
                }
            }
        }

        Err(last_err.unwrap_or_else(|| anyhow!("Download failed after {} retries", req.max_retries)))
    }
}

async fn read_body_capped(mut resp: reqwest::Response, cap: usize) -> Result<Vec<u8>> {
    let mut out: Vec<u8> = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if out.len() + chunk.len() > cap {
            bail!("Dataset body exceeded {cap} byte safety limit");
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// Transparently unwraps a GZIP or single-member ZIP container (as served by several threat-intel
/// providers); plain payloads are returned unchanged.
pub fn decode_feed_container(bytes: Vec<u8>) -> Result<Vec<u8>> {
    if bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b {
        return gunzip_bytes(&bytes);
    }
    if bytes.len() >= 4 && &bytes[..4] == b"PK\x03\x04" {
        let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes))
            .context("Invalid ZIP container")?;
        for idx in 0..archive.len() {
            let mut file = archive.by_index(idx).context("Unreadable ZIP member")?;
            if file.is_dir() {
                continue;
            }
            let mut out = Vec::new();
            (&mut file)
                .take(MAX_DOWNLOAD_BYTES as u64 * 4)
                .read_to_end(&mut out)
                .context("Failed to decompress ZIP member")?;
            return Ok(out);
        }
        bail!("ZIP container holds no files");
    }
    Ok(bytes)
}

pub fn compute_sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

pub fn verify_sha256_digest(data: &[u8], expected_hex: &str) -> Result<()> {
    let actual = compute_sha256_hex(data);
    let clean_expected = expected_hex.trim().to_ascii_lowercase();
    if actual != clean_expected {
        bail!(
            "SHA-256 checksum verification failed: expected {}, got {}",
            clean_expected,
            actual
        );
    }
    Ok(())
}

pub fn extract_sha256_from_sidecar(text: &str) -> Option<String> {
    for token in text.split_whitespace() {
        let trimmed = token.trim();
        if trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
            return Some(trimmed.to_ascii_lowercase());
        }
    }
    None
}

pub fn gunzip_bytes(compressed: &[u8]) -> Result<Vec<u8>> {
    if compressed.len() < 2 || compressed[0] != 0x1f || compressed[1] != 0x8b {
        bail!("Invalid GZIP header magic bytes");
    }
    let mut decoder = GzDecoder::new(compressed);
    let mut out = Vec::new();
    // Cap decompressed size at 256 MiB to prevent decompression bombs
    let mut handle = (&mut decoder).take(256 * 1024 * 1024);
    handle
        .read_to_end(&mut out)
        .context("Failed to decompress GZIP payload")?;
    Ok(out)
}

/// Validates MaxMind / DB-IP MMDB binary metadata marker (`\xab\xcd\xefMaxMind.com`)
/// and verifies `maxminddb::Reader` parses the metadata block cleanly before installation.
pub fn verify_mmdb_integrity(mmdb_bytes: &[u8]) -> Result<()> {
    const MARKER: &[u8] = b"\xab\xcd\xefMaxMind.com";
    if mmdb_bytes.len() < MARKER.len() + 16 {
        bail!("MMDB file too small to contain valid metadata");
    }
    let search_start = mmdb_bytes.len().saturating_sub(128 * 1024);
    let tail = &mmdb_bytes[search_start..];
    if !tail.windows(MARKER.len()).any(|w| w == MARKER) {
        bail!("MMDB binary metadata marker missing");
    }
    maxminddb::Reader::from_source(mmdb_bytes.to_vec())
        .map_err(|e| anyhow!("MMDB header parse validation failed: {e}"))?;
    Ok(())
}

/// Atomically writes verified dataset bytes to disk via temporary file rename.
pub fn atomic_write_file(dest: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp_path = dest.with_extension("tmp.download");
    std::fs::write(&tmp_path, bytes)
        .with_context(|| format!("Failed writing temporary file {}", tmp_path.display()))?;
    std::fs::rename(&tmp_path, dest)
        .with_context(|| format!("Failed atomic swap into {}", dest.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;

    #[test]
    fn test_exponential_backoff_bounds() {
        let d0 = DataCollector::compute_backoff_delay(0, 500, 10_000);
        assert!(d0.as_millis() >= 500 && d0.as_millis() <= 625);

        let d2 = DataCollector::compute_backoff_delay(2, 500, 10_000);
        assert!(d2.as_millis() >= 2000 && d2.as_millis() <= 2500);

        let capped = DataCollector::compute_backoff_delay(9, 500, 10_000);
        assert!(capped.as_millis() <= 10_000);
    }

    #[test]
    fn test_sha256_and_sidecar_verification() {
        let sample = b"cybertrace-verified-threat-dataset";
        let digest = compute_sha256_hex(sample);
        assert!(verify_sha256_digest(sample, &digest).is_ok());
        assert!(verify_sha256_digest(sample, "0000000000000000000000000000000000000000000000000000000000000000").is_err());

        let sidecar = format!("{digest}  ipblocklist.json\n");
        assert_eq!(extract_sha256_from_sidecar(&sidecar).as_deref(), Some(digest.as_str()));
    }

    #[test]
    fn test_gunzip_validation() {
        assert!(gunzip_bytes(b"not-gzip").is_err());
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(b"hello-geoip").unwrap();
        let gz = enc.finish().unwrap();
        let out = gunzip_bytes(&gz).unwrap();
        assert_eq!(out, b"hello-geoip");
    }
}
