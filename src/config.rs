use std::env;
use std::path::{Path, PathBuf};

use rand::RngCore;
use rand::rngs::OsRng;

/// Authentication strategy protecting the MCP endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMode {
    OAuth,
    Secret,
}

/// Optional pre-registered static OAuth client loaded from environment variables.
#[derive(Debug, Clone)]
pub struct StaticOAuthClientConfig {
    pub client_id: String,
    pub client_secret: Option<String>,
    pub redirect_uris: Vec<String>,
}

/// Self-healing tunnel watchdog settings shared by Tailscale Funnel and Cloudflare Tunnel.
#[derive(Debug, Clone)]
pub struct WatchdogConfig {
    pub enabled: bool,
    pub interval_sec: u64,
    pub probe_timeout_sec: u64,
    pub failure_threshold: u32,
    pub rebind_cooldown_sec: u64,
}

/// Locally-managed Cloudflare Tunnel settings (auto-created & DNS-routed via `cloudflared`).
#[derive(Debug, Clone)]
pub struct CloudflareTunnelConfig {
    pub enabled: bool,
    pub hostname: Option<String>,
    pub tunnel_name: String,
    pub config_file: PathBuf,
    pub metrics_port: u16,
}

impl CloudflareTunnelConfig {
    /// Return the HTTPS origin for Cloudflare Tunnel when enabled and configured.
    pub fn public_origin(&self) -> Option<String> {
        if !self.enabled {
            return None;
        }
        self.hostname
            .as_ref()
            .map(|host| format!("https://{host}"))
    }
}

/// Runtime configuration parsed from `.env` and process environment.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub port: u16,
    pub workspace_dir: PathBuf,
    pub cmd_timeout_ms: u64,
    pub image_allowed_dirs: Vec<String>,
    pub image_max_bytes: u64,
    pub image_url_ttl_sec: u64,
    pub upload_allowed_dirs: Vec<String>,
    pub upload_max_bytes: u64,
    pub upload_url_ttl_sec: u64,
    pub log_output: bool,
    pub tailscale_funnel: bool,
    pub tailscale_https_port: u16,
    pub cloudflare: CloudflareTunnelConfig,
    pub auth_mode: AuthMode,
    pub mcp_secret: String,
    pub public_origin: Option<String>,
    pub oauth_password: Option<String>,
    pub oauth_state_file: PathBuf,
    pub oauth_allowed_redirect_origins: Vec<String>,
    pub oauth_access_token_ttl_sec: u64,
    pub oauth_access_token_grace_sec: u64,
    pub oauth_refresh_token_ttl_sec: u64,
    pub static_client: Option<StaticOAuthClientConfig>,
    pub watchdog: WatchdogConfig,
}

impl ServerConfig {
    /// Load `.env` if present, then parse all server settings with safe defaults.
    pub fn from_env() -> Result<Self, String> {
        // Ignore missing `.env` so shell-exported env vars work standalone.
        let _ = dotenvy::dotenv();

        let port = env_u16("PORT", 8767);
        let home_dir = resolve_home_dir();
        let workspace_dir = match env_trimmed("WORKSPACE_DIR") {
            Some(raw_dir) => expand_tilde(&raw_dir, &home_dir),
            None => home_dir.clone(),
        };
        let workspace_dir = canonicalize_or_abs(&workspace_dir);

        let raw_auth_mode = env_trimmed("AUTH_MODE")
            .unwrap_or_else(|| "oauth".to_string())
            .to_lowercase();
        let auth_mode = match raw_auth_mode.as_str() {
            "oauth" => AuthMode::OAuth,
            "secret" => AuthMode::Secret,
            other => {
                return Err(format!(
                    "Invalid AUTH_MODE=\"{other}\". Expected \"oauth\" or \"secret\"."
                ));
            }
        };

        // Generate an ephemeral high-entropy token when secret mode lacks MCP_SECRET.
        let mcp_secret = env_trimmed("MCP_SECRET").unwrap_or_else(|| generate_hex_secret(24));
        let public_origin =
            env_trimmed("PUBLIC_ORIGIN").map(|origin| origin.trim_end_matches('/').to_string());

        let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let oauth_state_file = match env_trimmed("OAUTH_STATE_FILE") {
            Some(raw_path) => canonicalize_or_abs(&expand_tilde(&raw_path, &home_dir)),
            None => cwd.join(".oauth-state.json"),
        };

        let static_client = env_trimmed("OAUTH_CLIENT_ID").map(|client_id| {
            let redirect_uris = env_csv("OAUTH_CLIENT_REDIRECT_URIS");
            StaticOAuthClientConfig {
                client_id,
                client_secret: env_trimmed("OAUTH_CLIENT_SECRET"),
                redirect_uris,
            }
        });

        let cloudflare_enabled = env_bool_default_false("CLOUDFLARE_TUNNEL");
        // Disable Tailscale Funnel automatically when Cloudflare Tunnel is enabled unless explicitly opted in.
        let tailscale_funnel = match env_trimmed("TAILSCALE_FUNNEL") {
            Some(_) => env_bool_default_true("TAILSCALE_FUNNEL"),
            None => !cloudflare_enabled,
        };
        let cloudflare_hostname = env_trimmed("CLOUDFLARE_HOSTNAME")
            .map(|raw_host| normalize_cloudflare_hostname(&raw_host))
            .filter(|host| !host.is_empty());

        // Fail fast at startup so a typo or missing hostname does not silently leave Cloudflare inactive.
        if cloudflare_enabled && cloudflare_hostname.is_none() {
            return Err(
                "CLOUDFLARE_TUNNEL=1 requires CLOUDFLARE_HOSTNAME (e.g. mcp.letrieu97.site)."
                    .to_string(),
            );
        }

        let cloudflare_config_file = match env_trimmed("CLOUDFLARE_CONFIG_FILE") {
            Some(raw_path) => canonicalize_or_abs(&expand_tilde(&raw_path, &home_dir)),
            None => cwd.join(".cloudflared.yml"),
        };

        let cloudflare = CloudflareTunnelConfig {
            enabled: cloudflare_enabled,
            hostname: cloudflare_hostname,
            tunnel_name: env_trimmed("CLOUDFLARE_TUNNEL_NAME")
                .unwrap_or_else(|| "mcp-bash-remote".to_string()),
            config_file: cloudflare_config_file,
            metrics_port: env_u16("CLOUDFLARE_METRICS_PORT", 28767),
        };

        let watchdog = WatchdogConfig {
            enabled: env_bool_default_true("WATCHDOG_ENABLED"),
            interval_sec: env_u64_positive("WATCHDOG_INTERVAL_SEC", 60),
            probe_timeout_sec: env_u64_positive("WATCHDOG_TIMEOUT_SEC", 8),
            failure_threshold: env_u64_positive("WATCHDOG_FAIL_THRESHOLD", 2) as u32,
            rebind_cooldown_sec: env_u64_positive("WATCHDOG_COOLDOWN_SEC", 30),
        };

        Ok(Self {
            port,
            workspace_dir,
            cmd_timeout_ms: env_u64_positive("CMD_TIMEOUT_MS", 15_000),
            image_allowed_dirs: env_csv("IMAGE_ALLOWED_DIRS"),
            image_max_bytes: env_u64_positive("IMAGE_MAX_BYTES", 15 * 1024 * 1024),
            image_url_ttl_sec: env_u64_positive("IMAGE_URL_TTL_SEC", 300),
            upload_allowed_dirs: env_csv("UPLOAD_ALLOWED_DIRS"),
            upload_max_bytes: env_u64_positive("UPLOAD_MAX_BYTES", 50 * 1024 * 1024),
            upload_url_ttl_sec: env_u64_positive("UPLOAD_URL_TTL_SEC", 300),
            log_output: env_trimmed("LOG_OUTPUT").as_deref() == Some("1"),
            tailscale_funnel,
            tailscale_https_port: env_u16("TAILSCALE_HTTPS_PORT", 443),
            cloudflare,
            auth_mode,
            mcp_secret,
            public_origin,
            oauth_password: env_trimmed("OAUTH_PASSWORD"),
            oauth_state_file,
            oauth_allowed_redirect_origins: env_csv("OAUTH_ALLOWED_REDIRECT_ORIGINS"),
            oauth_access_token_ttl_sec: env_u64_positive("OAUTH_ACCESS_TOKEN_TTL_SEC", 3600),
            oauth_access_token_grace_sec: env_u64_non_negative("OAUTH_ACCESS_TOKEN_GRACE_SEC", 120),
            oauth_refresh_token_ttl_sec: env_u64_positive(
                "OAUTH_REFRESH_TOKEN_TTL_SEC",
                30 * 24 * 60 * 60,
            ),
            static_client,
            watchdog,
        })
    }

    /// Return the mounted MCP HTTP path for the active authentication mode.
    pub fn mcp_path(&self) -> String {
        match self.auth_mode {
            AuthMode::OAuth => "/mcp".to_string(),
            AuthMode::Secret => format!("/mcp/{}", self.mcp_secret),
        }
    }
}

/// Strip optional URL scheme and trailing slashes so users can write either `mcp.example.com` or `https://mcp.example.com/`.
fn normalize_cloudflare_hostname(raw_host: &str) -> String {
    let without_scheme = raw_host
        .trim()
        .strip_prefix("https://")
        .or_else(|| raw_host.trim().strip_prefix("http://"))
        .unwrap_or(raw_host.trim());
    without_scheme
        .split('/')
        .next()
        .unwrap_or("")
        .trim()
        .to_lowercase()
}

/// Expand a leading `~` or `~/` using the current user's home directory.
pub fn expand_tilde(raw_path: &str, home_dir: &Path) -> PathBuf {
    if raw_path == "~" {
        return home_dir.to_path_buf();
    }
    if let Some(rest) = raw_path.strip_prefix("~/") {
        return home_dir.join(rest);
    }
    PathBuf::from(raw_path)
}

/// Resolve the user's home directory from `HOME`, falling back to `.`.
pub fn resolve_home_dir() -> PathBuf {
    env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Canonicalize existing paths while still returning absolute paths for not-yet-created files.
fn canonicalize_or_abs(target: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(target) {
        return canon;
    }
    if target.is_absolute() {
        target.to_path_buf()
    } else {
        env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(target)
    }
}

fn env_trimmed(name: &str) -> Option<String> {
    env::var(name)
        .ok()
        .map(|raw| raw.trim().to_string())
        .filter(|trimmed| !trimmed.is_empty())
}

fn env_u16(name: &str, fallback: u16) -> u16 {
    env_trimmed(name)
        .and_then(|raw| raw.parse::<u16>().ok())
        .filter(|parsed| *parsed > 0)
        .unwrap_or(fallback)
}

fn env_u64_positive(name: &str, fallback: u64) -> u64 {
    env_trimmed(name)
        .and_then(|raw| raw.parse::<u64>().ok())
        .filter(|parsed| *parsed > 0)
        .unwrap_or(fallback)
}

fn env_u64_non_negative(name: &str, fallback: u64) -> u64 {
    env_trimmed(name)
        .and_then(|raw| raw.parse::<u64>().ok())
        .unwrap_or(fallback)
}

fn env_bool_default_true(name: &str) -> bool {
    !matches!(
        env_trimmed(name).as_deref(),
        Some("0") | Some("false") | Some("FALSE")
    )
}

fn env_bool_default_false(name: &str) -> bool {
    matches!(
        env_trimmed(name).as_deref(),
        Some("1") | Some("true") | Some("TRUE")
    )
}

fn env_csv(name: &str) -> Vec<String> {
    env_trimmed(name)
        .map(|raw| {
            raw.split(',')
                .map(|part| part.trim().to_string())
                .filter(|part| !part.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

fn generate_hex_secret(byte_len: usize) -> String {
    let mut random_bytes = vec![0u8; byte_len];
    OsRng.fill_bytes(&mut random_bytes);
    random_bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_cloudflare_hostname_variants() {
        assert_eq!(
            normalize_cloudflare_hostname("https://MCP.Letrieu97.site/mcp"),
            "mcp.letrieu97.site"
        );
        assert_eq!(
            normalize_cloudflare_hostname("  mcp.letrieu97.site/  "),
            "mcp.letrieu97.site"
        );
    }
}
