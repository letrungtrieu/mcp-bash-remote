use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use url::Url;

use crate::config::StaticOAuthClientConfig;

pub const DEFAULT_SCOPES: &[&str] = &["mcp:bash"];
pub const CONSENT_COOKIE_NAME: &str = "mcp_oauth_csrf";
pub const CONSENT_TTL_MS: u64 = 5 * 60 * 1000;
pub const AUTH_CODE_TTL_MS: u64 = 60 * 1000;
pub const MAX_CONSENT_ATTEMPTS: u32 = 5;
pub const MAX_DCR_REDIRECT_URIS: usize = 32;

const GOOGLE_REDIRECT_HOSTS: &[&str] = &[
    "oauth-redirect.googleusercontent.com",
    "oauth-redirect-sandbox.googleusercontent.com",
    "oauth-redirect-test.googleusercontent.com",
];
const LOOPBACK_HOSTS: &[&str] = &["localhost", "127.0.0.1", "[::1]"];

/// Registered OAuth 2.1 client persisted in `.oauth-state.json` (compatible with TS schema).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthClientRecord {
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id_issued_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret_expires_at: Option<u64>,
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_endpoint_auth_method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_types: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_types: Option<Vec<String>>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Persisted Bearer access token record (camelCase to preserve `.oauth-state.json` drop-in compatibility).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredAccessToken {
    pub token: String,
    pub client_id: String,
    pub scopes: Vec<String>,
    pub resource: String,
    pub expires_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
}

/// Persisted refresh token record (camelCase to preserve `.oauth-state.json` drop-in compatibility).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredRefreshToken {
    pub token: String,
    pub client_id: String,
    pub scopes: Vec<String>,
    pub resource: String,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedOAuthState {
    version: u32,
    #[serde(default)]
    clients: HashMap<String, OAuthClientRecord>,
    #[serde(default)]
    access_tokens: HashMap<String, StoredAccessToken>,
    #[serde(default)]
    refresh_tokens: HashMap<String, StoredRefreshToken>,
}

/// Ephemeral in-memory consent session waiting for password or terminal OTP approval.
#[derive(Debug, Clone)]
pub struct PendingConsent {
    pub request_id: String,
    pub csrf_token: String,
    pub otp_code: Option<String>,
    pub client: OAuthClientRecord,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub state_param: Option<String>,
    pub resolved_scopes: Vec<String>,
    pub resolved_resource: String,
    pub expires_at_ms: u64,
    pub attempts: u32,
}

/// Short-lived authorization code awaiting PKCE exchange at `/token`.
#[derive(Debug, Clone)]
pub struct AuthCodeRecord {
    pub code: String,
    pub client_id: String,
    pub code_challenge: String,
    pub redirect_uri: String,
    pub scopes: Vec<String>,
    pub resource: String,
    pub expires_at_ms: u64,
}

/// Thread-safe persistent OAuth store plus ephemeral consent/auth-code tables.
pub struct LocalOAuthStateStore {
    file_path: PathBuf,
    access_token_grace_sec: u64,
    static_client: Option<OAuthClientRecord>,
    persisted: RwLock<PersistedOAuthState>,
    pending_consents: RwLock<HashMap<String, PendingConsent>>,
    auth_codes: RwLock<HashMap<String, AuthCodeRecord>>,
}

impl LocalOAuthStateStore {
    pub fn open(
        file_path: PathBuf,
        access_token_grace_sec: u64,
        static_client_cfg: Option<&StaticOAuthClientConfig>,
    ) -> Self {
        let persisted_state = load_state_file(&file_path);
        let static_client = static_client_cfg.map(|cfg| OAuthClientRecord {
            client_id: cfg.client_id.clone(),
            client_secret: cfg.client_secret.clone(),
            client_id_issued_at: Some(0),
            client_secret_expires_at: cfg.client_secret.as_ref().map(|_| 0),
            redirect_uris: cfg.redirect_uris.clone(),
            client_name: Some("Configured OAuth Client".to_string()),
            token_endpoint_auth_method: Some(if cfg.client_secret.is_some() {
                "client_secret_post".to_string()
            } else {
                "none".to_string()
            }),
            grant_types: Some(vec![
                "authorization_code".to_string(),
                "refresh_token".to_string(),
            ]),
            response_types: Some(vec!["code".to_string()]),
            extra: Map::new(),
        });

        let store = Self {
            file_path,
            access_token_grace_sec,
            static_client,
            persisted: RwLock::new(persisted_state),
            pending_consents: RwLock::new(HashMap::new()),
            auth_codes: RwLock::new(HashMap::new()),
        };
        store.prune_expired();
        store
    }

    pub fn get_client(&self, client_id: &str) -> Option<OAuthClientRecord> {
        if let Some(static_client) = &self.static_client
            && static_client.client_id == client_id
        {
            return Some(static_client.clone());
        }
        self.persisted
            .read()
            .expect("oauth lock poisoned")
            .clients
            .get(client_id)
            .cloned()
    }

    pub fn save_client(&self, client: OAuthClientRecord) {
        let mut guard = self.persisted.write().expect("oauth lock poisoned");
        guard.clients.insert(client.client_id.clone(), client);
        save_state_file(&self.file_path, &guard);
    }

    pub fn get_access_token(&self, token: &str) -> Option<StoredAccessToken> {
        self.persisted
            .read()
            .expect("oauth lock poisoned")
            .access_tokens
            .get(token)
            .cloned()
    }

    pub fn save_access_token(&self, record: StoredAccessToken) {
        let mut guard = self.persisted.write().expect("oauth lock poisoned");
        guard.access_tokens.insert(record.token.clone(), record);
        save_state_file(&self.file_path, &guard);
    }

    pub fn get_refresh_token(&self, token: &str) -> Option<StoredRefreshToken> {
        self.persisted
            .read()
            .expect("oauth lock poisoned")
            .refresh_tokens
            .get(token)
            .cloned()
    }

    pub fn save_refresh_token(&self, record: StoredRefreshToken) {
        let mut guard = self.persisted.write().expect("oauth lock poisoned");
        guard.refresh_tokens.insert(record.token.clone(), record);
        save_state_file(&self.file_path, &guard);
    }

    /// Revoke an access or refresh token (and any child access tokens linked to a revoked refresh token).
    pub fn revoke_token(&self, token: &str) {
        let mut guard = self.persisted.write().expect("oauth lock poisoned");
        let removed_access = guard.access_tokens.remove(token).is_some();
        let removed_refresh = guard.refresh_tokens.remove(token).is_some();
        if removed_refresh {
            guard
                .access_tokens
                .retain(|_, access| access.refresh_token.as_deref() != Some(token));
        }
        if removed_access || removed_refresh {
            save_state_file(&self.file_path, &guard);
        }
    }

    /// Remove expired tokens while honoring the configured access-token grace window.
    pub fn prune_expired(&self) {
        let now_sec = current_unix_sec();
        let grace = self.access_token_grace_sec;
        let mut guard = self.persisted.write().expect("oauth lock poisoned");
        let before_access = guard.access_tokens.len();
        let before_refresh = guard.refresh_tokens.len();
        guard
            .access_tokens
            .retain(|_, token| token.expires_at.saturating_add(grace) > now_sec);
        guard
            .refresh_tokens
            .retain(|_, token| token.expires_at > now_sec);
        if guard.access_tokens.len() != before_access
            || guard.refresh_tokens.len() != before_refresh
        {
            save_state_file(&self.file_path, &guard);
        }
    }

    pub fn insert_pending_consent(&self, consent: PendingConsent) {
        let now_ms = current_unix_ms();
        let mut guard = self.pending_consents.write().expect("consent lock poisoned");
        guard.retain(|_, item| item.expires_at_ms > now_ms);
        guard.insert(consent.request_id.clone(), consent);
    }

    pub fn get_pending_consent(&self, request_id: &str) -> Option<PendingConsent> {
        let now_ms = current_unix_ms();
        let mut guard = self.pending_consents.write().expect("consent lock poisoned");
        let existing = guard.get(request_id)?.clone();
        if existing.expires_at_ms <= now_ms {
            guard.remove(request_id);
            return None;
        }
        Some(existing)
    }

    pub fn update_pending_consent(&self, consent: PendingConsent) {
        let mut guard = self.pending_consents.write().expect("consent lock poisoned");
        guard.insert(consent.request_id.clone(), consent);
    }

    pub fn remove_pending_consent(&self, request_id: &str) {
        let mut guard = self.pending_consents.write().expect("consent lock poisoned");
        guard.remove(request_id);
    }

    pub fn insert_auth_code(&self, code_record: AuthCodeRecord) {
        let now_ms = current_unix_ms();
        let mut guard = self.auth_codes.write().expect("auth code lock poisoned");
        guard.retain(|_, item| item.expires_at_ms > now_ms);
        guard.insert(code_record.code.clone(), code_record);
    }

    pub fn take_auth_code(&self, code: &str) -> Option<AuthCodeRecord> {
        let now_ms = current_unix_ms();
        let mut guard = self.auth_codes.write().expect("auth code lock poisoned");
        let record = guard.remove(code)?;
        if record.expires_at_ms <= now_ms {
            return None;
        }
        Some(record)
    }
}

/// Generate a URL-safe random token with `byte_len` bytes of OS CSPRNG entropy.
pub fn random_urlsafe_token(byte_len: usize) -> String {
    let mut random_bytes = vec![0u8; byte_len];
    OsRng.fill_bytes(&mut random_bytes);
    URL_SAFE_NO_PAD.encode(random_bytes)
}

/// Generate an 8-character uppercase terminal OTP formatted as `XXXX-XXXX`.
pub fn generate_otp_code() -> String {
    let mut random_bytes = [0u8; 4];
    OsRng.fill_bytes(&mut random_bytes);
    let hex: String = random_bytes.iter().map(|b| format!("{b:02X}")).collect();
    format!("{}-{}", &hex[..4], &hex[4..8])
}

pub fn normalize_otp_input(raw_input: &str) -> String {
    raw_input
        .chars()
        .filter(|ch| !ch.is_whitespace() && *ch != '-')
        .collect::<String>()
        .to_uppercase()
}

/// Constant-time string comparison to prevent timing side channels on secrets and OTPs.
pub fn constant_time_eq(left: &str, right: &str) -> bool {
    left.as_bytes().ct_eq(right.as_bytes()).into()
}

/// Verify PKCE S256 (`BASE64URL(SHA256(verifier)) == challenge`).
pub fn verify_pkce_s256(code_verifier: &str, expected_challenge: &str) -> bool {
    let digest = Sha256::digest(code_verifier.as_bytes());
    let computed = URL_SAFE_NO_PAD.encode(digest);
    constant_time_eq(&computed, expected_challenge)
}

pub fn normalize_resource_url(raw_url: &str) -> String {
    let without_hash = raw_url.split('#').next().unwrap_or(raw_url);
    without_hash.trim_end_matches('/').to_string()
}

/// Allow official Google Gemini/Vertex redirect URIs, loopback dev URIs, and configured origins.
pub fn is_allowed_redirect_uri(uri: &str, extra_allowed_origins: &[String]) -> bool {
    let Ok(parsed) = Url::parse(uri) else {
        return false;
    };
    let host = parsed.host_str().unwrap_or_default();

    if parsed.scheme() == "https"
        && GOOGLE_REDIRECT_HOSTS.contains(&host)
        && (parsed.path().starts_with("/r/")
            || parsed.path().starts_with("/a/")
            || parsed.path() == "/r"
            || parsed.path() == "/a")
    {
        return true;
    }

    if parsed.scheme() == "https"
        && host == "vertexaisearch.cloud.google.com"
        && parsed.path() == "/oauth-redirect"
    {
        return true;
    }

    if (parsed.scheme() == "http" || parsed.scheme() == "https") && LOOPBACK_HOSTS.contains(&host) {
        return true;
    }

    for entry in extra_allowed_origins {
        let Ok(allowed) = Url::parse(entry.trim()) else {
            continue;
        };
        let allowed_host = allowed.host_str().unwrap_or_default();
        if allowed.scheme() != "https" && !LOOPBACK_HOSTS.contains(&allowed_host) {
            continue;
        }
        if parsed.origin() != allowed.origin() {
            continue;
        }
        if allowed.path() == "/" || allowed.path().is_empty() {
            return true;
        }
        let prefix = if allowed.path().ends_with('/') {
            allowed.path().to_string()
        } else {
            format!("{}/", allowed.path())
        };
        if parsed.path() == allowed.path() || parsed.path().starts_with(&prefix) {
            return true;
        }
    }

    false
}

/// Exact redirect URI match, allowing arbitrary ephemeral port numbers on loopback hosts (RFC 8252).
pub fn redirect_uri_matches(requested: &str, registered: &str) -> bool {
    if requested == registered {
        return true;
    }
    let (Ok(req), Ok(reg)) = (Url::parse(requested), Url::parse(registered)) else {
        return false;
    };
    let req_host = req.host_str().unwrap_or_default();
    let reg_host = reg.host_str().unwrap_or_default();
    if !LOOPBACK_HOSTS.contains(&req_host) || !LOOPBACK_HOSTS.contains(&reg_host) {
        return false;
    }
    req.scheme() == reg.scheme()
        && req_host == reg_host
        && req.path() == reg.path()
        && req.query() == reg.query()
}

pub fn current_unix_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

pub fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

fn empty_persisted_state() -> PersistedOAuthState {
    PersistedOAuthState {
        version: 1,
        clients: HashMap::new(),
        access_tokens: HashMap::new(),
        refresh_tokens: HashMap::new(),
    }
}

fn load_state_file(file_path: &Path) -> PersistedOAuthState {
    let Ok(raw_json) = fs::read_to_string(file_path) else {
        return empty_persisted_state();
    };
    serde_json::from_str::<PersistedOAuthState>(&raw_json).unwrap_or_else(|_| empty_persisted_state())
}

fn save_state_file(file_path: &Path, state: &PersistedOAuthState) {
    if let Some(parent_dir) = file_path.parent() {
        let _ = fs::create_dir_all(parent_dir);
    }
    let tmp_path = file_path.with_extension(format!("json.tmp.{}", std::process::id()));
    let Ok(serialized) = serde_json::to_string_pretty(state) else {
        return;
    };
    // Write atomically with 0600 permissions so OAuth secrets are never world-readable.
    if fs::write(&tmp_path, serialized).is_ok() {
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
        let _ = fs::rename(&tmp_path, file_path);
    }
}
