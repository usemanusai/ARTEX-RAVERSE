//! Tamper-evident audit chain.
//!
//! Every decision the policy engine makes and every state-changing action the
//! harness performs is appended to a hash chain: each record commits to its own
//! fields and to the previous record's hash, keyed with HMAC-SHA256. Removing,
//! reordering or editing a record breaks verification from that point on, so an
//! operator can prove that the ledger they are reading is the ledger that was
//! written.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::{HarnessError, Result};

type HmacSha256 = Hmac<Sha256>;

/// Hash recorded before the first entry.
pub const GENESIS_HASH: &str = "genesis";

/// HMAC key protecting the audit chain.
#[derive(Clone)]
pub struct AuditKey {
    bytes: [u8; 32],
}

impl std::fmt::Debug for AuditKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AuditKey(<redacted>)")
    }
}

impl AuditKey {
    /// Load the audit key from `path`, creating it with a fresh random value
    /// when absent.
    ///
    /// Entropy comes from the operating system through UUIDv4 generation, which
    /// draws from the platform CSPRNG. The file is created exclusively so two
    /// processes racing to initialise cannot end up with different keys, and it
    /// is restricted to the owner's read/write permission on Unix.
    pub fn load_or_create(path: &Path) -> Result<Self> {
        if let Ok(bytes) = fs::read(path) {
            if bytes.len() == 32 {
                let mut key = [0u8; 32];
                key.copy_from_slice(&bytes);
                return Ok(AuditKey { bytes: key });
            }
            return Err(HarnessError::config(
                "security.audit_key",
                format!(
                    "audit key at {} has {} bytes, expected 32",
                    path.display(),
                    bytes.len()
                ),
            ));
        }
        let mut key = [0u8; 32];
        key[..16].copy_from_slice(Uuid::new_v4().as_bytes());
        key[16..].copy_from_slice(Uuid::new_v4().as_bytes());

        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|err| HarnessError::io(format!("creating {}", parent.display()), err))?;
        }
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
        {
            Ok(mut file) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let permissions = fs::Permissions::from_mode(0o600);
                    if let Err(err) = file.set_permissions(permissions) {
                        return Err(HarnessError::io(
                            format!("restricting permissions on {}", path.display()),
                            err,
                        ));
                    }
                }
                file.write_all(&key)
                    .map_err(|err| HarnessError::io(format!("writing {}", path.display()), err))?;
                file.sync_all()
                    .map_err(|err| HarnessError::io(format!("syncing {}", path.display()), err))?;
                Ok(AuditKey { bytes: key })
            }
            // Another process won the race; read what it wrote.
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                Self::load_or_create(path)
            }
            Err(err) => Err(HarnessError::io(
                format!("creating audit key {}", path.display()),
                err,
            )),
        }
    }

    /// Build a key from raw bytes, for tests and externally managed secrets.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        AuditKey { bytes }
    }

    /// Default location inside the harness data directory.
    pub fn default_path(data_dir: &Path) -> PathBuf {
        data_dir.join("audit.key")
    }
}

/// Fields that are chained together for one audit entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditFields {
    pub seq: i64,
    pub session_id: Option<String>,
    pub actor: String,
    pub action: String,
    pub capability: String,
    pub resource: String,
    pub decision: String,
    pub detail: String,
    pub created_at: DateTime<Utc>,
}

/// Compute the chain hash for one record.
///
/// Fields are length-prefixed before hashing so a value containing the
/// separator cannot produce the same digest as a different split of fields.
pub fn chain_hash(key: &AuditKey, prev_hash: &str, fields: &AuditFields) -> String {
    let mut mac = match <HmacSha256 as KeyInit>::new_from_slice(&key.bytes) {
        Ok(mac) => mac,
        Err(_) => return String::from("invalid-key"),
    };
    let parts: [&str; 9] = [
        prev_hash,
        &fields.seq.to_string(),
        fields.session_id.as_deref().unwrap_or(""),
        &fields.actor,
        &fields.action,
        &fields.capability,
        &fields.resource,
        &fields.decision,
        &fields.detail,
    ];
    for part in parts {
        mac.update(&(part.len() as u64).to_le_bytes());
        mac.update(part.as_bytes());
    }
    let stamp = fields
        .created_at
        .to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
    mac.update(&(stamp.len() as u64).to_le_bytes());
    mac.update(stamp.as_bytes());
    hex_lower(&mac.finalize().into_bytes())
}

/// Lowercase hexadecimal encoding.
pub fn hex_lower(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

/// SHA-256 of an arbitrary byte slice, hex encoded.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex_lower(&Sha256::digest(bytes))
}

/// Base64 (standard, padded) encoding used for binary payloads in JSON.
pub fn base64_encode(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// Base64 decoding with a structured error.
pub fn base64_decode(value: &str) -> Result<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(value)
        .map_err(|err| HarnessError::invalid("base64", err.to_string()))
}

/// Result of verifying a chain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainVerification {
    pub entries: u64,
    pub valid: bool,
    pub first_invalid_seq: Option<i64>,
    pub detail: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields(seq: i64, detail: &str) -> AuditFields {
        AuditFields {
            seq,
            session_id: Some("session-1".to_string()),
            actor: "agent".to_string(),
            action: "tool.invoke".to_string(),
            capability: "fs.read".to_string(),
            resource: "src/main.rs".to_string(),
            decision: "allow".to_string(),
            detail: detail.to_string(),
            created_at: Utc::now(),
        }
    }

    #[test]
    fn hash_is_stable_and_chain_sensitive() {
        let key = AuditKey::from_bytes([7u8; 32]);
        let record = fields(1, "read 120 bytes");
        let first = chain_hash(&key, GENESIS_HASH, &record);
        let second = chain_hash(&key, GENESIS_HASH, &record);
        assert_eq!(first, second);

        let mut tampered = record.clone();
        tampered.resource = "src/other.rs".to_string();
        assert_ne!(first, chain_hash(&key, GENESIS_HASH, &tampered));

        let mut changed_prev = record.clone();
        changed_prev.seq = 2;
        assert_ne!(first, chain_hash(&key, &first, &changed_prev));
    }

    #[test]
    fn field_boundaries_are_unambiguous() {
        let key = AuditKey::from_bytes([3u8; 32]);
        let mut a = fields(1, "ab");
        a.actor = "c".to_string();
        let mut b = fields(1, "a");
        b.actor = "bc".to_string();
        assert_ne!(
            chain_hash(&key, GENESIS_HASH, &a),
            chain_hash(&key, GENESIS_HASH, &b)
        );
    }

    #[test]
    fn key_round_trips_through_disk() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.key");
        let key = AuditKey::load_or_create(&path).expect("create");
        let reloaded = AuditKey::load_or_create(&path).expect("load");
        assert_eq!(key.bytes, reloaded.bytes);
    }

    #[test]
    fn wrong_length_key_is_rejected() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.key");
        fs::write(&path, b"short").expect("write");
        assert!(AuditKey::load_or_create(&path).is_err());
    }

    #[test]
    fn hex_and_base64_helpers_round_trip() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let encoded = base64_encode(b"hello");
        assert_eq!(base64_decode(&encoded).expect("decode"), b"hello");
        assert!(base64_decode("!!!").is_err());
    }
}
