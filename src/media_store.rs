use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::RngCore;
use rand::rngs::OsRng;
use tokio::io::AsyncReadExt;

use crate::config::{expand_tilde, resolve_home_dir};

const MAX_ACTIVE_MEDIA_TOKENS: usize = 200;

/// Configuration governing which local image files can be exposed over `/media/{token}`.
#[derive(Debug, Clone)]
pub struct ImageToolConfig {
    pub workspace_dir: PathBuf,
    pub extra_allowed_dirs: Vec<String>,
    pub max_bytes: u64,
    pub default_ttl_sec: u64,
}

/// Validated image metadata ready for temporary signed-URL issuance.
#[derive(Debug, Clone)]
pub struct PreparedImage {
    pub real_path: PathBuf,
    pub mime_type: &'static str,
    pub extension: &'static str,
    pub bytes: u64,
    pub width: Option<u32>,
    pub height: Option<u32>,
}

/// Ephemeral token mapping served by `GET /media/{token}`.
#[derive(Debug, Clone)]
pub struct MediaTokenRecord {
    pub real_path: PathBuf,
    pub mime_type: &'static str,
    pub bytes: u64,
    pub expires_at_ms: u64,
}

struct MediaTokenInner {
    records: HashMap<String, MediaTokenRecord>,
    insertion_order: VecDeque<String>,
}

/// Bounded in-memory store for short-lived signed image URLs.
pub struct MediaTokenStore {
    inner: Mutex<MediaTokenInner>,
}

impl MediaTokenStore {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(MediaTokenInner {
                records: HashMap::new(),
                insertion_order: VecDeque::new(),
            }),
        }
    }

    /// Mint a random URL-safe token pointing at `image` and evict expired or oldest entries.
    pub fn create(&self, image: &PreparedImage, ttl_sec: u64) -> (String, u64) {
        let now_ms = current_unix_ms();
        let mut guard = self.inner.lock().expect("media store mutex poisoned");

        // Split mutable borrow across struct fields to purge expired entries cleanly.
        let inner = &mut *guard;
        inner.records.retain(|_, record| record.expires_at_ms > now_ms);
        let records_ref = &inner.records;
        inner
            .insertion_order
            .retain(|token| records_ref.contains_key(token));

        while guard.records.len() >= MAX_ACTIVE_MEDIA_TOKENS {
            let Some(oldest_token) = guard.insertion_order.pop_front() else {
                break;
            };
            guard.records.remove(&oldest_token);
        }

        let mut raw_bytes = [0u8; 24];
        OsRng.fill_bytes(&mut raw_bytes);
        let token = format!("{}{}", URL_SAFE_NO_PAD.encode(raw_bytes), image.extension);
        let expires_at_ms = now_ms.saturating_add(ttl_sec.saturating_mul(1000));

        guard.records.insert(
            token.clone(),
            MediaTokenRecord {
                real_path: image.real_path.clone(),
                mime_type: image.mime_type,
                bytes: image.bytes,
                expires_at_ms,
            },
        );
        guard.insertion_order.push_back(token.clone());
        (token, expires_at_ms)
    }

    /// Look up an active media token, deleting it lazily if expired.
    pub fn resolve(&self, token: &str) -> Option<MediaTokenRecord> {
        let now_ms = current_unix_ms();
        let mut guard = self.inner.lock().expect("media store mutex poisoned");
        let record = guard.records.get(token)?.clone();
        if record.expires_at_ms <= now_ms {
            guard.records.remove(token);
            return None;
        }
        Some(record)
    }
}

/// Inspect file headers and path boundaries before minting a signed image URL.
pub async fn prepare_local_image(
    input_path: &str,
    image_config: &ImageToolConfig,
) -> Result<PreparedImage, String> {
    let real_path = resolve_safe_image_path(
        input_path,
        &image_config.workspace_dir,
        &image_config.extra_allowed_dirs,
    )
    .await?;

    let metadata = tokio::fs::metadata(&real_path)
        .await
        .map_err(|err| format!("Failed to stat image {input_path}: {err}"))?;
    let file_bytes = metadata.len();
    if file_bytes > image_config.max_bytes {
        return Err(format!(
            "Image exceeds max size ({file_bytes} bytes > {} bytes): {input_path}",
            image_config.max_bytes
        ));
    }

    // Read only the first 32 bytes to verify magic signatures and PNG IHDR dimensions.
    let mut file_handle = tokio::fs::File::open(&real_path)
        .await
        .map_err(|err| format!("Failed to open image {input_path}: {err}"))?;
    let header_len = (file_bytes as usize).min(32);
    let mut header_bytes = vec![0u8; header_len];
    file_handle
        .read_exact(&mut header_bytes)
        .await
        .map_err(|err| format!("Failed to read image header {input_path}: {err}"))?;

    let (mime_type, extension) = detect_image_mime(&header_bytes).ok_or_else(|| {
        format!("Unsupported image format (expected PNG, JPEG, WebP, or GIF): {input_path}")
    })?;

    let (width, height) = if mime_type == "image/png" {
        read_png_dimensions(&header_bytes)
            .map(|(w, h)| (Some(w), Some(h)))
            .unwrap_or((None, None))
    } else {
        (None, None)
    };

    Ok(PreparedImage {
        real_path,
        mime_type,
        extension,
        bytes: file_bytes,
        width,
        height,
    })
}

async fn resolve_safe_image_path(
    input_path: &str,
    workspace_dir: &Path,
    extra_allowed_dirs: &[String],
) -> Result<PathBuf, String> {
    let trimmed = input_path.trim();
    if trimmed.is_empty() {
        return Err("Image path must not be empty".to_string());
    }

    let home_dir = resolve_home_dir();
    let expanded = expand_tilde(trimmed, &home_dir);
    let candidate = if expanded.is_absolute() {
        expanded
    } else {
        workspace_dir.join(expanded)
    };

    // Canonicalize target first so symlinks pointing outside allowed roots are rejected.
    let real_target = tokio::fs::canonicalize(&candidate)
        .await
        .map_err(|_| format!("Image file not found: {input_path}"))?;
    let metadata = tokio::fs::metadata(&real_target)
        .await
        .map_err(|_| format!("Image file not found: {input_path}"))?;
    if !metadata.is_file() {
        return Err(format!("Path is not a regular file: {input_path}"));
    }

    let allowed_roots = build_allowed_image_roots(workspace_dir, extra_allowed_dirs).await;
    if !allowed_roots.iter().any(|root| real_target.starts_with(root)) {
        let joined = allowed_roots
            .iter()
            .map(|root| root.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        return Err(format!(
            "Image path must stay inside WORKSPACE_DIR or /tmp (allowed: {joined})"
        ));
    }

    Ok(real_target)
}

async fn build_allowed_image_roots(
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

/// Detect PNG, JPEG, WebP, or GIF purely from file magic bytes rather than trusting filenames.
pub fn detect_image_mime(header: &[u8]) -> Option<(&'static str, &'static str)> {
    if header.len() >= 8 && header[..8] == [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a] {
        return Some(("image/png", ".png"));
    }
    if header.len() >= 3 && header[..3] == [0xff, 0xd8, 0xff] {
        return Some(("image/jpeg", ".jpg"));
    }
    if header.len() >= 12 && &header[..4] == b"RIFF" && &header[8..12] == b"WEBP" {
        return Some(("image/webp", ".webp"));
    }
    if header.len() >= 6 && (&header[..6] == b"GIF87a" || &header[..6] == b"GIF89a") {
        return Some(("image/gif", ".gif"));
    }
    None
}

fn read_png_dimensions(header: &[u8]) -> Option<(u32, u32)> {
    if header.len() < 24 {
        return None;
    }
    let width = u32::from_be_bytes([header[16], header[17], header[18], header[19]]);
    let height = u32::from_be_bytes([header[20], header[21], header[22], header[23]]);
    Some((width, height))
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}
