use std::collections::{HashMap, VecDeque};
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::RngCore;
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;

use crate::config::{expand_tilde, resolve_home_dir};

const MAX_ACTIVE_UPLOAD_TOKENS: usize = 100;

/// Configuration governing which destination paths can receive binary uploads over `/upload/{token}`.
#[derive(Debug, Clone)]
pub struct UploadToolConfig {
    pub workspace_dir: PathBuf,
    pub extra_allowed_dirs: Vec<String>,
    pub max_bytes: u64,
    pub default_ttl_sec: u64,
}

/// Validated destination path ready for single-use signed upload URL issuance.
#[derive(Debug, Clone)]
pub struct PreparedUpload {
    pub target_path: PathBuf,
    pub overwrite: bool,
    pub max_bytes: u64,
}

/// Ephemeral single-use token mapping accepted by `PUT`/`POST /upload/{token}`.
#[derive(Debug, Clone)]
pub struct UploadTokenRecord {
    pub target_path: PathBuf,
    pub overwrite: bool,
    pub max_bytes: u64,
    pub expires_at_ms: u64,
}

/// Result metadata returned to the uploader after atomic write completion.
#[derive(Debug, Clone)]
pub struct UploadWriteOutcome {
    pub target_path: PathBuf,
    pub bytes: usize,
    pub sha256: String,
}

struct UploadTokenInner {
    records: HashMap<String, UploadTokenRecord>,
    insertion_order: VecDeque<String>,
}

/// Bounded in-memory store for short-lived, single-use signed binary upload URLs.
pub struct UploadTokenStore {
    inner: Mutex<UploadTokenInner>,
}

impl UploadTokenStore {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(UploadTokenInner {
                records: HashMap::new(),
                insertion_order: VecDeque::new(),
            }),
        }
    }

    /// Mint a random URL-safe single-use upload token and evict expired or oldest entries.
    pub fn create(&self, prepared: &PreparedUpload, ttl_sec: u64) -> (String, u64) {
        let now_ms = current_unix_ms();
        let mut guard = self.inner.lock().expect("upload store mutex poisoned");

        let inner = &mut *guard;
        inner.records.retain(|_, record| record.expires_at_ms > now_ms);
        let records_ref = &inner.records;
        inner
            .insertion_order
            .retain(|token| records_ref.contains_key(token));

        while guard.records.len() >= MAX_ACTIVE_UPLOAD_TOKENS {
            let Some(oldest_token) = guard.insertion_order.pop_front() else {
                break;
            };
            guard.records.remove(&oldest_token);
        }

        let mut raw_bytes = [0u8; 24];
        OsRng.fill_bytes(&mut raw_bytes);
        let token = URL_SAFE_NO_PAD.encode(raw_bytes);
        let expires_at_ms = now_ms.saturating_add(ttl_sec.saturating_mul(1000));

        guard.records.insert(
            token.clone(),
            UploadTokenRecord {
                target_path: prepared.target_path.clone(),
                overwrite: prepared.overwrite,
                max_bytes: prepared.max_bytes,
                expires_at_ms,
            },
        );
        guard.insertion_order.push_back(token.clone());
        (token, expires_at_ms)
    }

    /// Atomically consume a single-use upload token, returning `None` if missing or expired.
    pub fn take(&self, token: &str) -> Option<UploadTokenRecord> {
        let now_ms = current_unix_ms();
        let mut guard = self.inner.lock().expect("upload store mutex poisoned");
        let record = guard.records.remove(token)?;
        guard.insertion_order.retain(|item| item != token);
        if record.expires_at_ms <= now_ms {
            return None;
        }
        Some(record)
    }
}

/// Validate destination path boundaries, symlink safety, and overwrite policy before minting a URL.
pub async fn prepare_upload_target(
    input_path: &str,
    overwrite: bool,
    upload_config: &UploadToolConfig,
) -> Result<PreparedUpload, String> {
    let target_path = resolve_safe_upload_path(
        input_path,
        &upload_config.workspace_dir,
        &upload_config.extra_allowed_dirs,
    )
    .await?;

    if let Ok(meta) = tokio::fs::symlink_metadata(&target_path).await {
        if meta.is_dir() {
            return Err(format!("Upload destination is a directory: {input_path}"));
        }
        if meta.file_type().is_symlink() {
            // Ensure existing symlinks cannot redirect writes outside allowed roots.
            let real_target = tokio::fs::canonicalize(&target_path)
                .await
                .map_err(|_| format!("Cannot resolve destination symlink: {input_path}"))?;
            let allowed_roots =
                build_allowed_upload_roots(&upload_config.workspace_dir, &upload_config.extra_allowed_dirs).await;
            if !allowed_roots.iter().any(|root| real_target.starts_with(root)) {
                return Err(format!("Destination symlink escapes allowed directories: {input_path}"));
            }
        }
        if !overwrite {
            return Err(format!(
                "Destination file already exists and overwrite=false: {}",
                target_path.display()
            ));
        }
    }

    Ok(PreparedUpload {
        target_path,
        overwrite,
        max_bytes: upload_config.max_bytes,
    })
}

/// Atomically persist uploaded bytes into the validated destination via a sibling temp file.
pub async fn write_uploaded_bytes(
    record: &UploadTokenRecord,
    bytes: &[u8],
) -> Result<UploadWriteOutcome, String> {
    if (bytes.len() as u64) > record.max_bytes {
        return Err(format!(
            "Upload exceeds max size ({} bytes > {} bytes)",
            bytes.len(),
            record.max_bytes
        ));
    }

    if !record.overwrite && tokio::fs::try_exists(&record.target_path).await.unwrap_or(false) {
        return Err(format!(
            "Destination file already exists and overwrite=false: {}",
            record.target_path.display()
        ));
    }

    let parent_dir = record
        .target_path
        .parent()
        .ok_or_else(|| "Upload destination has no parent directory".to_string())?;
    tokio::fs::create_dir_all(parent_dir)
        .await
        .map_err(|err| format!("Failed to create parent directory {}: {err}", parent_dir.display()))?;

    let mut suffix = [0u8; 8];
    OsRng.fill_bytes(&mut suffix);
    let tmp_name = format!(".mcp-upload-{}.tmp", URL_SAFE_NO_PAD.encode(suffix));
    let tmp_path = parent_dir.join(tmp_name);

    // Write + flush to a sibling temp file first so readers never observe partial binary files.
    let write_res = async {
        let mut file = tokio::fs::File::create(&tmp_path).await?;
        file.write_all(bytes).await?;
        file.flush().await?;
        file.sync_data().await?;
        Ok::<(), std::io::Error>(())
    }
    .await;

    if let Err(err) = write_res {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(format!("Failed to write temporary upload file: {err}"));
    }

    if let Err(err) = tokio::fs::rename(&tmp_path, &record.target_path).await {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(format!(
            "Failed to move uploaded file into {}: {err}",
            record.target_path.display()
        ));
    }

    let digest = Sha256::digest(bytes);
    let sha256 = digest.iter().map(|b| format!("{b:02x}")).collect::<String>();
    Ok(UploadWriteOutcome {
        target_path: record.target_path.clone(),
        bytes: bytes.len(),
        sha256,
    })
}

async fn resolve_safe_upload_path(
    input_path: &str,
    workspace_dir: &Path,
    extra_allowed_dirs: &[String],
) -> Result<PathBuf, String> {
    let trimmed = input_path.trim();
    if trimmed.is_empty() {
        return Err("Upload path must not be empty".to_string());
    }

    let home_dir = resolve_home_dir();
    let expanded = expand_tilde(trimmed, &home_dir);
    let candidate = if expanded.is_absolute() {
        expanded
    } else {
        workspace_dir.join(expanded)
    };

    // Normalize lexical `..` segments before walking ancestors so traversal cannot slip past checks.
    let normalized = normalize_lexical(&candidate)?;
    let file_name = normalized
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty() && *n != "." && *n != "..")
        .ok_or_else(|| format!("Invalid upload file name: {input_path}"))?;

    // Canonicalize the deepest existing ancestor so symlinks in parent dirs are resolved truthfully.
    let mut existing_ancestor = normalized.clone();
    let mut pending_segments = Vec::new();
    while !tokio::fs::try_exists(&existing_ancestor).await.unwrap_or(false) {
        let Some(seg) = existing_ancestor.file_name() else {
            return Err(format!("Cannot resolve parent directory for: {input_path}"));
        };
        pending_segments.push(seg.to_os_string());
        let Some(parent) = existing_ancestor.parent() else {
            return Err(format!("Cannot resolve parent directory for: {input_path}"));
        };
        existing_ancestor = parent.to_path_buf();
    }

    let mut resolved = tokio::fs::canonicalize(&existing_ancestor)
        .await
        .map_err(|err| format!("Failed to resolve destination ancestor {input_path}: {err}"))?;
    for seg in pending_segments.into_iter().rev() {
        resolved.push(seg);
    }

    // Double-check the filename survived canonicalization cleanly.
    if resolved.file_name().and_then(|n| n.to_str()) != Some(file_name) && pending_segments_empty(&resolved, file_name) {
        return Err(format!("Invalid resolved upload path: {input_path}"));
    }

    let allowed_roots = build_allowed_upload_roots(workspace_dir, extra_allowed_dirs).await;
    if !allowed_roots.iter().any(|root| resolved.starts_with(root)) {
        let joined = allowed_roots
            .iter()
            .map(|root| root.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        return Err(format!(
            "Upload path must stay inside WORKSPACE_DIR or /tmp (allowed: {joined})"
        ));
    }

    Ok(resolved)
}

fn pending_segments_empty(resolved: &Path, expected_name: &str) -> bool {
    resolved.is_dir() && resolved.file_name().and_then(|n| n.to_str()) != Some(expected_name)
}

fn normalize_lexical(path: &Path) -> Result<PathBuf, String> {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(prefix) => out.push(prefix.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    return Err("Path traversal above root is not allowed".to_string());
                }
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    Ok(out)
}

async fn build_allowed_upload_roots(
    workspace_dir: &Path,
    extra_allowed_dirs: &[String],
) -> Vec<PathBuf> {
    let home_dir = resolve_home_dir();
    let mut raw_roots = vec![
        workspace_dir.to_path_buf(),
        PathBuf::from("/tmp"),
        std::env::temp_dir(),
    ];
    for extra_dir in extra_allowed_dirs {
        raw_roots.push(expand_tilde(extra_dir, &home_dir));
    }

    let mut unique_roots = Vec::new();
    for root in raw_roots {
        let resolved = tokio::fs::canonicalize(&root).await.unwrap_or(root);
        if !unique_roots.contains(&resolved) {
            unique_roots.push(resolved);
        }
    }
    unique_roots
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn single_use_upload_token_and_atomic_write() {
        let tmp_root = std::env::temp_dir().join(format!("mcp-upload-test-{}", current_unix_ms()));
        tokio::fs::create_dir_all(&tmp_root).await.unwrap();
        let cfg = UploadToolConfig {
            workspace_dir: tmp_root.clone(),
            extra_allowed_dirs: vec![],
            max_bytes: 1024 * 1024,
            default_ttl_sec: 300,
        };

        // Path traversal outside allowed roots must be rejected.
        let escaped = prepare_upload_target("../../etc/passwd", true, &cfg).await;
        assert!(escaped.is_err());

        // Nested relative destination inside workspace is accepted.
        let prepared = prepare_upload_target("nested/dir/test.bin", false, &cfg)
            .await
            .expect("valid relative target");
        let store = UploadTokenStore::new();
        let (token, _) = store.create(&prepared, 60);

        // First take succeeds, second take is rejected (single-use).
        let record = store.take(&token).expect("first take should succeed");
        assert!(store.take(&token).is_none());

        let payload = b"\x89PNG\r\n\x1a\nhello-binary";
        let outcome = write_uploaded_bytes(&record, payload)
            .await
            .expect("atomic write should succeed");
        assert_eq!(outcome.bytes, payload.len());
        assert_eq!(tokio::fs::read(&outcome.target_path).await.unwrap(), payload);

        // Overwrite=false must reject existing file.
        let dup = prepare_upload_target("nested/dir/test.bin", false, &cfg).await;
        assert!(dup.is_err());

        let _ = tokio::fs::remove_dir_all(&tmp_root).await;
    }
}
