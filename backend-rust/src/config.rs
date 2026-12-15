use std::env;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub bind_addr: String,
    pub database_url: Option<String>,
    pub sqlite_path: PathBuf,
    pub redis_url: Option<String>,
    pub data_dir: PathBuf,
    pub mmdb_dir: PathBuf,
    pub backup_dir: PathBuf,
    pub reports_dir: PathBuf,
    pub frontend_dist_dir: PathBuf,
    pub python_bin: String,
    pub analytics_dir: PathBuf,
    pub monitor_interfaces: Vec<String>,
    pub monitor_poll_ms: u64,
    pub monitor_queue_capacity: usize,
    pub auto_sync_on_startup: bool,
    /// `CYBERTRACE_AUTH_DISABLED=1`: the UI signs in as the local admin without a password.
    /// Honoured only when `bind_addr` is a loopback address.
    pub auth_disabled: bool,
    pub jwt_secret: String,
    pub vault_master_key: [u8; 32],
}

impl AppConfig {
    pub fn from_env() -> Self {
        let base_dir = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let workspace_root = if base_dir.ends_with("backend-rust") {
            base_dir.parent().unwrap_or(&base_dir).to_path_buf()
        } else {
            base_dir
        };

        let data_dir = env::var("CYBERTRACE_DATA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| workspace_root.join("data"));
        let mmdb_dir = data_dir.join("mmdb");
        let backup_dir = env::var("CYBERTRACE_BACKUP_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| workspace_root.join("backups"));
        let reports_dir = env::var("CYBERTRACE_REPORTS_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| workspace_root.join("reports_out"));
        let sqlite_path = env::var("CYBERTRACE_SQLITE_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|_| data_dir.join("cybertrace.db"));
        let frontend_dist_dir = env::var("CYBERTRACE_FRONTEND_DIST")
            .map(PathBuf::from)
            .unwrap_or_else(|_| workspace_root.join("frontend-react").join("dist"));
        let analytics_dir = env::var("CYBERTRACE_ANALYTICS_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| workspace_root.join("analytics-python"));

        let monitor_interfaces = env::var("CYBERTRACE_INTERFACES")
            .unwrap_or_else(|_| "auto".to_string())
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        // Secrets: explicit environment values win; otherwise a random 256-bit secret is generated
        // once and persisted (mode 0600) under <data_dir>/secrets. Nothing is hardcoded.
        let secrets_dir = data_dir.join("secrets");
        let jwt_secret = env::var("CYBERTRACE_JWT_SECRET")
            .ok()
            .filter(|v| v.trim().len() >= 32)
            .unwrap_or_else(|| load_or_create_secret(&secrets_dir.join("session-hmac.key")));
        let raw_vault = env::var("CYBERTRACE_VAULT_KEY")
            .ok()
            .filter(|v| v.trim().len() >= 32)
            .unwrap_or_else(|| load_or_create_secret(&secrets_dir.join("vault-aes256.key")));
        let vault_master_key = derive_key_32(raw_vault.as_bytes());

        Self {
            bind_addr: env::var("CYBERTRACE_BIND_ADDR")
                .unwrap_or_else(|_| "127.0.0.1:8080".to_string()),
            database_url: env::var("DATABASE_URL").ok().filter(|s| !s.trim().is_empty()),
            sqlite_path,
            redis_url: env::var("REDIS_URL").ok().filter(|s| !s.trim().is_empty()),
            data_dir,
            mmdb_dir,
            backup_dir,
            reports_dir,
            frontend_dist_dir,
            python_bin: env::var("CYBERTRACE_PYTHON_BIN").unwrap_or_else(|_| "python3".to_string()),
            analytics_dir,
            monitor_interfaces,
            monitor_poll_ms: env::var("CYBERTRACE_MONITOR_POLL_MS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(1000),
            monitor_queue_capacity: env::var("CYBERTRACE_QUEUE_CAPACITY")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(4096),
            auth_disabled: env::var("CYBERTRACE_AUTH_DISABLED")
                .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
                .unwrap_or(false),
            auto_sync_on_startup: env::var("CYBERTRACE_AUTO_SYNC")
                .map(|v| v != "0" && !v.eq_ignore_ascii_case("false"))
                .unwrap_or(true),
            jwt_secret,
            vault_master_key,
        }
    }

    pub fn ensure_dirs(&self) -> std::io::Result<()> {
        std::fs::create_dir_all(&self.data_dir)?;
        std::fs::create_dir_all(&self.mmdb_dir)?;
        std::fs::create_dir_all(&self.backup_dir)?;
        std::fs::create_dir_all(&self.reports_dir)?;
        Ok(())
    }
}

/// Reads a persisted secret, creating a fresh 256-bit random one (hex, file mode 0600) if absent.
pub fn load_or_create_secret(path: &std::path::Path) -> String {
    use rand::RngCore;
    if let Ok(existing) = std::fs::read_to_string(path) {
        let trimmed = existing.trim();
        if trimmed.len() >= 32 {
            return trimmed.to_string();
        }
    }
    let mut buf = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut buf);
    let secret = hex::encode(buf);
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Err(err) = write_private_file(path, secret.as_bytes()) {
        tracing::error!(path = %path.display(), "Failed to persist generated secret: {err}");
    }
    secret
}

/// Writes a file readable only by the service account (0600 on Unix).
pub fn write_private_file(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

pub fn derive_key_32(input: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(input);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

impl AppConfig {
    /// Password-less local sign-in is allowed only when explicitly enabled and the server listens
    /// on loopback, so it can never expose SOC data to the network.
    pub fn local_auth_bypass(&self) -> bool {
        self.auth_disabled
            && self
                .bind_addr
                .parse::<std::net::SocketAddr>()
                .map(|a| a.ip().is_loopback())
                .unwrap_or(false)
    }
}
