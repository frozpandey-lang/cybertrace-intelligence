use crate::collector::compute_sha256_hex;
use crate::db::{Database, DbPool};
use crate::models::UserAccount;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{anyhow, bail, Result};
use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD};
use base64::Engine;
use chrono::{Duration, Utc};
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use sqlx::Row;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Admin,
    Analyst,
    Viewer,
}

impl Role {
    pub fn from_str_role(s: &str) -> Self {
        match s.to_ascii_lowercase().as_str() {
            "admin" => Self::Admin,
            "analyst" => Self::Analyst,
            _ => Self::Viewer,
        }
    }

    pub fn can_write_analysis(self) -> bool {
        matches!(self, Self::Admin | Self::Analyst)
    }

    pub fn is_admin(self) -> bool {
        matches!(self, Self::Admin)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Analyst => "analyst",
            Self::Viewer => "viewer",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthClaims {
    pub sub: String,
    pub username: String,
    pub display_name: String,
    pub role: String,
    pub exp: i64,
}

/// Generates a 24-character password from an unambiguous alphabet using the OS CSPRNG.
pub fn generate_password() -> String {
    use rand::Rng;
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789-_!@#%";
    let mut rng = rand::rngs::OsRng;
    (0..24)
        .map(|_| ALPHABET[rng.gen_range(0..ALPHABET.len())] as char)
        .collect()
}

#[derive(Clone)]
pub struct SecurityService {
    jwt_secret: Vec<u8>,
    vault_key: [u8; 32],
}

impl SecurityService {
    pub fn new(jwt_secret: &str, vault_key: [u8; 32]) -> Self {
        Self {
            jwt_secret: jwt_secret.as_bytes().to_vec(),
            vault_key,
        }
    }

    ///Hashes a password with Argon2id and a cryptographic random salt.
    pub fn hash_password(plain: &str) -> Result<String> {
        let salt = SaltString::generate(&mut OsRng);
        let argon2 = Argon2::default();
        let hash = argon2
            .hash_password(plain.as_bytes(), &salt)
            .map_err(|e| anyhow!("Password hashing error: {e}"))?
            .to_string();
        Ok(hash)
    }

    pub fn verify_password(plain: &str, hash_str: &str) -> bool {
        let Ok(parsed) = PasswordHash::new(hash_str) else {
            return false;
        };
        Argon2::default()
            .verify_password(plain.as_bytes(), &parsed)
            .is_ok()
    }

    /// Issues an HMAC-SHA256 signed session token valid for 24 hours.
    pub fn issue_token(&self, user: &UserAccount) -> Result<String> {
        let claims = AuthClaims {
            sub: user.id.clone(),
            username: user.username.clone(),
            display_name: user.display_name.clone(),
            role: user.role.clone(),
            exp: (Utc::now() + Duration::hours(24)).timestamp(),
        };
        let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims)?);
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.jwt_secret)
            .map_err(|_| anyhow!("Invalid HMAC key"))?;
        mac.update(payload_b64.as_bytes());
        let sig_b64 = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
        Ok(format!("{payload_b64}.{sig_b64}"))
    }

    pub fn verify_token(&self, token: &str) -> Result<AuthClaims> {
        let (payload_b64, sig_b64) = token
            .split_once('.')
            .ok_or_else(|| anyhow!("Malformed session token"))?;
        let sig_bytes = URL_SAFE_NO_PAD.decode(sig_b64)?;

        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.jwt_secret)
            .map_err(|_| anyhow!("Invalid HMAC key"))?;
        mac.update(payload_b64.as_bytes());
        mac.verify_slice(&sig_bytes)
            .map_err(|_| anyhow!("Token signature verification failed"))?;

        let claims: AuthClaims = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload_b64)?)?;
        if claims.exp < Utc::now().timestamp() {
            bail!("Session token expired");
        }
        Ok(claims)
    }

    /// Encrypts sensitive API credentials using AES-256-GCM before database persistence.
    pub fn encrypt_secret(&self, plaintext: &str) -> Result<String> {
        let cipher = Aes256Gcm::new((&self.vault_key).into());
        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(nonce, plaintext.as_bytes())
            .map_err(|_| anyhow!("AES-256-GCM encryption failure"))?;
        let mut combined = Vec::with_capacity(12 + ciphertext.len());
        combined.extend_from_slice(&nonce_bytes);
        combined.extend_from_slice(&ciphertext);
        Ok(B64.encode(combined))
    }

    pub fn decrypt_secret(&self, encoded: &str) -> Result<String> {
        let raw = B64.decode(encoded.trim())?;
        if raw.len() < 13 {
            bail!("Encrypted credential payload truncated");
        }
        let cipher = Aes256Gcm::new((&self.vault_key).into());
        let nonce = Nonce::from_slice(&raw[..12]);
        let plain = cipher
            .decrypt(nonce, &raw[12..])
            .map_err(|_| anyhow!("AES-256-GCM decryption failure"))?;
        Ok(String::from_utf8(plain)?)
    }

    /// Bootstraps the first administrator. The password comes from `CYBERTRACE_ADMIN_PASSWORD`
    /// (minimum 12 characters) or is generated randomly and written once to
    /// `<data_dir>/initial-admin-password.txt` (mode 0600). No other accounts are created.
    ///
    /// Databases created by earlier releases shipped publicly documented default passwords; any
    /// account still using one is rotated to a random password written to the same file.
    pub async fn ensure_bootstrap_admin(&self, db: &Database, data_dir: &std::path::Path) -> Result<()> {
        let cred_path = data_dir.join("initial-admin-password.txt");
        let existing = Self::list_users(db).await?;

        if existing.is_empty() {
            let (password, generated) = match std::env::var("CYBERTRACE_ADMIN_PASSWORD") {
                Ok(p) if p.len() >= 12 => (p, false),
                Ok(_) => bail!("CYBERTRACE_ADMIN_PASSWORD must be at least 12 characters"),
                Err(_) => (generate_password(), true),
            };
            Self::create_user(db, "admin", "SOC Administrator", "admin", &password).await?;
            if generated {
                crate::config::write_private_file(
                    &cred_path,
                    format!("username: admin\npassword: {password}\n\nChange this password after first sign-in, then delete this file.\n").as_bytes(),
                )?;
                tracing::warn!(
                    path = %cred_path.display(),
                    "Created initial administrator 'admin' with a random password (see file)"
                );
            } else {
                tracing::info!("Created initial administrator 'admin' from CYBERTRACE_ADMIN_PASSWORD");
            }
            return Ok(());
        }

        const LEGACY_DEFAULTS: [(&str, &str); 3] = [
            ("admin", "CyberTraceAdmin!2026"),
            ("analyst", "CyberTraceAnalyst!2026"),
            ("viewer", "CyberTraceViewer!2026"),
        ];
        let mut rotated = Vec::new();
        for (uname, legacy_pw) in LEGACY_DEFAULTS {
            if let Some(hash) = Self::password_hash_for(db, uname).await? {
                if Self::verify_password(legacy_pw, &hash) {
                    let new_pw = generate_password();
                    Self::set_password(db, uname, &new_pw).await?;
                    rotated.push(format!("username: {uname}\npassword: {new_pw}\n"));
                }
            }
        }
        if !rotated.is_empty() {
            crate::config::write_private_file(
                &cred_path,
                format!(
                    "Accounts below still used publicly documented default passwords and were rotated.\n\n{}\nChange these after sign-in, then delete this file.\n",
                    rotated.join("\n")
                )
                .as_bytes(),
            )?;
            tracing::warn!(
                path = %cred_path.display(),
                count = rotated.len(),
                "Rotated accounts that used legacy default passwords (new credentials in file)"
            );
        }
        Ok(())
    }

    async fn password_hash_for(db: &Database, username: &str) -> Result<Option<String>> {
        let sql = "SELECT password_hash FROM users WHERE username = $1";
        Ok(match &db.pool {
            DbPool::Postgres(p) => sqlx::query_scalar(sql).bind(username).fetch_optional(p).await?,
            DbPool::Sqlite(p) => sqlx::query_scalar(sql).bind(username).fetch_optional(p).await?,
        })
    }

    pub async fn set_password(db: &Database, username: &str, password: &str) -> Result<()> {
        let hash = Self::hash_password(password)?;
        let sql = "UPDATE users SET password_hash = $1 WHERE username = $2";
        match &db.pool {
            DbPool::Postgres(p) => {
                sqlx::query(sql).bind(&hash).bind(username).execute(p).await?;
            }
            DbPool::Sqlite(p) => {
                sqlx::query(sql).bind(&hash).bind(username).execute(p).await?;
            }
        }
        Ok(())
    }

    pub async fn create_user(
        db: &Database,
        username: &str,
        display_name: &str,
        role: &str,
        password: &str,
    ) -> Result<UserAccount> {
        let clean_role = Role::from_str_role(role).as_str().to_string();
        let pw_hash = Self::hash_password(password)?;
        let api_key_plain = format!("ctk_{}", Uuid::new_v4().simple());
        let api_key_hash = compute_sha256_hex(api_key_plain.as_bytes());
        let id = Uuid::new_v4().to_string();
        let now = Utc::now().to_rfc3339();

        let sql = "INSERT INTO users (id, username, display_name, role, password_hash, api_key_hash, is_active, created_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8)";
        match &db.pool {
            DbPool::Postgres(p) => {
                sqlx::query(sql)
                    .bind(&id)
                    .bind(username)
                    .bind(display_name)
                    .bind(&clean_role)
                    .bind(&pw_hash)
                    .bind(&api_key_hash)
                    .bind(true)
                    .bind(&now)
                    .execute(p)
                    .await?;
            }
            DbPool::Sqlite(p) => {
                sqlx::query(sql)
                    .bind(&id)
                    .bind(username)
                    .bind(display_name)
                    .bind(&clean_role)
                    .bind(&pw_hash)
                    .bind(&api_key_hash)
                    .bind(true)
                    .bind(&now)
                    .execute(p)
                    .await?;
            }
        }

        Ok(UserAccount {
            id,
            username: username.to_string(),
            display_name: display_name.to_string(),
            role: clean_role,
            is_active: true,
            last_login_at: None,
            created_at: now,
        })
    }

    pub async fn authenticate(
        &self,
        db: &Database,
        username: &str,
        password: &str,
    ) -> Result<(UserAccount, String)> {
        let sql = "SELECT id, username, display_name, role, password_hash, is_active, last_login_at, created_at
            FROM users WHERE username = $1";

        let row_opt: Option<(String, String, String, String, String, bool, Option<String>, String)> =
            match &db.pool {
                DbPool::Postgres(p) => sqlx::query(sql).bind(username).fetch_optional(p).await?.map(|r| {
                    (
                        r.get("id"),
                        r.get("username"),
                        r.get("display_name"),
                        r.get("role"),
                        r.get("password_hash"),
                        r.get("is_active"),
                        r.get("last_login_at"),
                        r.get("created_at"),
                    )
                }),
                DbPool::Sqlite(p) => sqlx::query(sql).bind(username).fetch_optional(p).await?.map(|r| {
                    (
                        r.get("id"),
                        r.get("username"),
                        r.get("display_name"),
                        r.get("role"),
                        r.get("password_hash"),
                        r.get("is_active"),
                        r.get("last_login_at"),
                        r.get("created_at"),
                    )
                }),
            };

        let Some((id, uname, dname, role, pw_hash, is_active, _, created_at)) = row_opt else {
            bail!("Invalid username or password");
        };
        if !is_active || !Self::verify_password(password, &pw_hash) {
            bail!("Invalid username or password");
        }

        let now = Utc::now().to_rfc3339();
        let upd = "UPDATE users SET last_login_at = $1 WHERE id = $2";
        match &db.pool {
            DbPool::Postgres(p) => {
                let _ = sqlx::query(upd).bind(&now).bind(&id).execute(p).await;
            }
            DbPool::Sqlite(p) => {
                let _ = sqlx::query(upd).bind(&now).bind(&id).execute(p).await;
            }
        }

        let account = UserAccount {
            id,
            username: uname,
            display_name: dname,
            role,
            is_active,
            last_login_at: Some(now),
            created_at,
        };
        let token = self.issue_token(&account)?;
        Ok((account, token))
    }

    pub async fn list_users(db: &Database) -> Result<Vec<UserAccount>> {
        let sql = "SELECT id, username, display_name, role, is_active, last_login_at, created_at FROM users ORDER BY username ASC";
        match &db.pool {
            DbPool::Postgres(p) => {
                let rows = sqlx::query(sql).fetch_all(p).await?;
                Ok(rows
                    .into_iter()
                    .map(|r| UserAccount {
                        id: r.get("id"),
                        username: r.get("username"),
                        display_name: r.get("display_name"),
                        role: r.get("role"),
                        is_active: r.get("is_active"),
                        last_login_at: r.get("last_login_at"),
                        created_at: r.get("created_at"),
                    })
                    .collect())
            }
            DbPool::Sqlite(p) => {
                let rows = sqlx::query(sql).fetch_all(p).await?;
                Ok(rows
                    .into_iter()
                    .map(|r| UserAccount {
                        id: r.get("id"),
                        username: r.get("username"),
                        display_name: r.get("display_name"),
                        role: r.get("role"),
                        is_active: r.get("is_active"),
                        last_login_at: r.get("last_login_at"),
                        created_at: r.get("created_at"),
                    })
                    .collect())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::derive_key_32;

    #[tokio::test]
    async fn test_rbac_auth_and_aes256gcm_vault() {
        let db = Database::connect_sqlite_in_memory().await.unwrap();
        let sec = SecurityService::new("unit-test-hmac-secret", derive_key_32(b"vault-key"));
        let data_dir = std::env::temp_dir().join(format!("ct-sec-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&data_dir).unwrap();
        sec.ensure_bootstrap_admin(&db, &data_dir).await.unwrap();

        // Generated password is written to a 0600 file, never hardcoded.
        let cred_file = data_dir.join("initial-admin-password.txt");
        let content = std::fs::read_to_string(&cred_file).unwrap();
        let password = content
            .lines()
            .find_map(|l| l.strip_prefix("password: "))
            .unwrap()
            .to_string();
        assert!(password.len() >= 20);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&cred_file).unwrap().permissions().mode() & 0o777, 0o600);
        }
        assert!(sec.authenticate(&db, "admin", "CyberTraceAdmin!2026").await.is_err());
        let (user, token) = sec.authenticate(&db, "admin", &password).await.unwrap();
        assert_eq!(user.role, "admin");
        assert_eq!(SecurityService::list_users(&db).await.unwrap().len(), 1);

        // Legacy published default passwords are rotated on startup.
        SecurityService::create_user(&db, "viewer", "Legacy Viewer", "viewer", "CyberTraceViewer!2026")
            .await
            .unwrap();
        sec.ensure_bootstrap_admin(&db, &data_dir).await.unwrap();
        assert!(sec.authenticate(&db, "viewer", "CyberTraceViewer!2026").await.is_err());
        let rotated = std::fs::read_to_string(&cred_file).unwrap();
        assert!(rotated.contains("username: viewer"));
        std::fs::remove_dir_all(&data_dir).ok();

        let claims = sec.verify_token(&token).unwrap();
        assert_eq!(claims.username, "admin");
        assert!(Role::from_str_role(&claims.role).is_admin());

        assert!(sec.authenticate(&db, "admin", "wrong-pass").await.is_err());

        let ct = sec.encrypt_secret("maxmind-secret-license-123").unwrap();
        assert_ne!(ct, "maxmind-secret-license-123");
        let pt = sec.decrypt_secret(&ct).unwrap();
        assert_eq!(pt, "maxmind-secret-license-123");
    }
}
