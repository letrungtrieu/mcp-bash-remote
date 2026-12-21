mod bash_runner;
mod cloudflare_monitor;
mod cloudflare_setup;
mod config;
mod funnel_probe;
mod mcp_protocol;
mod media_store;
mod oauth_consent;
mod oauth_routes;
mod oauth_store;
mod tailscale_monitor;
mod upload_store;

use std::net::SocketAddr;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, RwLock};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path as AxumPath, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::Json;
use chrono::Local;
use tokio::sync::watch;
use url::Url;

use crate::cloudflare_monitor::{CloudflareMonitorState, run_cloudflare_supervisor};
use crate::config::{AuthMode, ServerConfig};
use crate::mcp_protocol::{mcp_method_not_allowed, mcp_options, mcp_post};
use crate::media_store::{ImageToolConfig, MediaTokenStore};
use crate::oauth_consent::{authorize_get, consent_post};
use crate::oauth_routes::{
    authorization_server_metadata, protected_resource_metadata, register_client, revoke_post,
    token_post,
};
use crate::oauth_store::LocalOAuthStateStore;
use crate::tailscale_monitor::{MonitorState, run_tailscale_supervisor};
use crate::upload_store::{UploadTokenStore, UploadToolConfig, write_uploaded_bytes};

/// Shared runtime state passed to all Axum handlers and tunnel supervisors.
pub struct AppState {
    pub config: ServerConfig,
    pub mcp_path: String,
    pub image_config: ImageToolConfig,
    pub media_store: MediaTokenStore,
    pub upload_config: UploadToolConfig,
    pub upload_store: UploadTokenStore,
    pub oauth_store: LocalOAuthStateStore,
    pub monitor: MonitorState,
    pub cloudflare_monitor: CloudflareMonitorState,
    pub call_seq: AtomicU64,
    tailscale_origin: RwLock<Option<String>>,
}

impl AppState {
    /// Return all currently active public origins in priority order (manual override, Cloudflare, Tailscale, or local).
    pub fn allowed_public_origins(&self) -> Vec<String> {
        let mut origins = Vec::new();
        let mut push_unique = |candidate: String| {
            if !origins.iter().any(|existing| existing == &candidate) {
                origins.push(candidate);
            }
        };

        if let Some(manual_origin) = &self.config.public_origin {
            push_unique(manual_origin.clone());
        }
        if let Some(cf_origin) = self.config.cloudflare.public_origin() {
            push_unique(cf_origin);
        }
        if let Some(ts_origin) = self
            .tailscale_origin
            .read()
            .expect("origin lock poisoned")
            .clone()
        {
            push_unique(ts_origin);
        }
        drop(push_unique);
        if origins.is_empty() && !self.config.tailscale_funnel && !self.config.cloudflare.enabled {
            origins.push(format!("http://127.0.0.1:{}", self.config.port));
        }
        origins
    }

    /// Return the default public origin when no request-specific Host header matches.
    pub fn active_public_origin(&self) -> Option<String> {
        self.allowed_public_origins().into_iter().next()
    }

    /// Return the discovered Tailscale Funnel origin specifically for Funnel watchdog probes.
    pub fn tailscale_public_origin(&self) -> Option<String> {
        if let Some(ts_origin) = self
            .tailscale_origin
            .read()
            .expect("origin lock poisoned")
            .clone()
        {
            return Some(ts_origin);
        }
        self.config
            .public_origin
            .as_ref()
            .filter(|origin| origin.contains(".ts.net"))
            .cloned()
    }

    /// Match incoming `X-Forwarded-Host`/`Host` against whitelisted origins so parallel tunnels return their own issuer and signed URLs safely.
    pub fn resolve_request_origin(&self, headers: &HeaderMap) -> Option<String> {
        let allowed = self.allowed_public_origins();
        if let Some(req_host) = extract_request_host_header(headers)
            && let Some(matched) = match_allowed_origin_for_host(&req_host, &allowed)
        {
            return Some(matched);
        }
        allowed.into_iter().next()
    }

    pub fn set_discovered_public_origin(&self, discovered: String) {
        let normalized = discovered.trim_end_matches('/').to_string();
        let mut guard = self.tailscale_origin.write().expect("origin lock poisoned");
        let was_unset = guard.is_none();
        *guard = Some(normalized.clone());
        drop(guard);

        if was_unset {
            self.log_ok("✓ Tailscale Funnel ready");
            println!("Public URL: {normalized}{}", self.mcp_path);
        }
    }

    pub fn log_info(&self, msg: &str) {
        println!("\x1b[2m[{}]\x1b[0m \x1b[36m{msg}\x1b[0m", now_hms());
    }

    pub fn log_ok(&self, msg: &str) {
        println!("\x1b[2m[{}]\x1b[0m \x1b[32m{msg}\x1b[0m", now_hms());
    }

    pub fn log_warn(&self, msg: &str) {
        eprintln!("\x1b[2m[{}]\x1b[0m \x1b[31m{msg}\x1b[0m", now_hms());
    }

    pub fn log_dim(&self, msg: &str) {
        println!("\x1b[2m[{}] {msg}\x1b[0m", now_hms());
    }
}

fn extract_request_host_header(headers: &HeaderMap) -> Option<String> {
    let raw_header = headers
        .get("x-forwarded-host")
        .or_else(|| headers.get(header::HOST))
        .and_then(|val| val.to_str().ok())?;
    let first_host = raw_header.split(',').next()?.trim().to_lowercase();
    if first_host.is_empty() {
        None
    } else {
        Some(first_host)
    }
}

/// Only return an origin from the known allowlist to prevent Host header injection on OAuth metadata and signed links.
fn match_allowed_origin_for_host(request_host: &str, allowed_origins: &[String]) -> Option<String> {
    let normalized_req = request_host.trim().to_lowercase();
    for candidate in allowed_origins {
        let Ok(parsed) = Url::parse(candidate) else {
            continue;
        };
        let Some(host) = parsed.host_str() else {
            continue;
        };
        let candidate_authority = match parsed.port() {
            Some(port) => format!("{host}:{port}").to_lowercase(),
            None => host.to_lowercase(),
        };
        let default_port_authority = match (parsed.scheme(), parsed.port()) {
            ("https", None) => Some(format!("{host}:443").to_lowercase()),
            ("http", None) => Some(format!("{host}:80").to_lowercase()),
            _ => None,
        };
        if normalized_req == candidate_authority
            || default_port_authority.as_deref() == Some(normalized_req.as_str())
        {
            return Some(candidate.clone());
        }
    }
    None
}

fn now_hms() -> String {
    Local::now().format("%H:%M:%S").to_string()
}

async fn healthz_handler(State(app): State<Arc<AppState>>) -> Response {
    let snapshot = app.monitor.snapshot(&app).await;
    (StatusCode::OK, Json(snapshot)).into_response()
}

/// Serve short-lived signed image URLs without requiring OAuth bearer headers.
async fn media_handler(
    State(app): State<Arc<AppState>>,
    AxumPath(token): AxumPath<String>,
) -> Response {
    let Some(record) = app.media_store.resolve(&token) else {
        return (StatusCode::NOT_FOUND, "Image link not found or expired.").into_response();
    };
    let Ok(bytes) = tokio::fs::read(&record.real_path).await else {
        return (StatusCode::NOT_FOUND, "Image file no longer available.").into_response();
    };

    let mut headers = HeaderMap::new();
    if let Ok(val) = HeaderValue::from_str(record.mime_type) {
        headers.insert(header::CONTENT_TYPE, val);
    }
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    (StatusCode::OK, headers, bytes).into_response()
}

/// Accept raw binary uploads on short-lived single-use signed URLs (`PUT`/`POST /upload/{token}`).
async fn upload_handler(
    State(app): State<Arc<AppState>>,
    AxumPath(token): AxumPath<String>,
    body: Bytes,
) -> Response {
    let Some(record) = app.upload_store.take(&token) else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "ok": false, "error": "Upload link not found, expired, or already used." })),
        )
            .into_response();
    };
    if (body.len() as u64) > record.max_bytes {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(serde_json::json!({
                "ok": false,
                "error": format!("Upload exceeds max size ({} > {} bytes)", body.len(), record.max_bytes)
            })),
        )
            .into_response();
    }

    match write_uploaded_bytes(&record, &body).await {
        Ok(outcome) => {
            let kb = (outcome.bytes as f64) / 1024.0;
            app.log_ok(&format!(
                "✓ upload OK ({kb:.1} KB -> {})",
                outcome.target_path.display()
            ));
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ok": true,
                    "path": outcome.target_path.display().to_string(),
                    "bytes": outcome.bytes,
                    "sha256": outcome.sha256
                })),
            )
                .into_response()
        }
        Err(err_msg) => {
            app.log_warn(&format!("✗ upload ERR {err_msg}"));
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": err_msg })),
            )
                .into_response()
        }
    }
}

#[tokio::main]
async fn main() {
    let config = match ServerConfig::from_env() {
        Ok(cfg) => cfg,
        Err(err_msg) => {
            eprintln!("{err_msg}");
            std::process::exit(1);
        }
    };

    let mcp_path = config.mcp_path();

    let image_config = ImageToolConfig {
        workspace_dir: config.workspace_dir.clone(),
        extra_allowed_dirs: config.image_allowed_dirs.clone(),
        max_bytes: config.image_max_bytes,
        default_ttl_sec: config.image_url_ttl_sec,
    };

    let upload_config = UploadToolConfig {
        workspace_dir: config.workspace_dir.clone(),
        extra_allowed_dirs: config.upload_allowed_dirs.clone(),
        max_bytes: config.upload_max_bytes,
        default_ttl_sec: config.upload_url_ttl_sec,
    };

    let oauth_store = LocalOAuthStateStore::open(
        config.oauth_state_file.clone(),
        config.oauth_access_token_grace_sec,
        config.static_client.as_ref(),
    );

    let app_state = Arc::new(AppState {
        config: config.clone(),
        mcp_path: mcp_path.clone(),
        image_config,
        media_store: MediaTokenStore::new(),
        upload_config,
        upload_store: UploadTokenStore::new(),
        oauth_store,
        monitor: MonitorState::new(),
        cloudflare_monitor: CloudflareMonitorState::new(),
        call_seq: AtomicU64::new(0),
        tailscale_origin: RwLock::new(None),
    });

    let mut router = Router::new()
        .route("/healthz", get(healthz_handler))
        .route("/media/{token}", get(media_handler))
        .route(
            &mcp_path,
            post(mcp_post)
                .options(mcp_options)
                .get(mcp_method_not_allowed)
                .delete(mcp_method_not_allowed),
        );

    if config.auth_mode == AuthMode::OAuth {
        router = router
            .route(
                "/.well-known/oauth-protected-resource",
                get(protected_resource_metadata),
            )
            .route(
                "/.well-known/oauth-protected-resource/{*rest}",
                get(protected_resource_metadata),
            )
            .route(
                "/.well-known/oauth-authorization-server",
                get(authorization_server_metadata),
            )
            .route("/register", post(register_client))
            .route("/authorize", get(authorize_get))
            .route("/oauth/consent", post(consent_post))
            .route("/token", post(token_post))
            .route("/revoke", post(revoke_post));
    }

    // Keep 1 MiB body limit on MCP/OAuth routes while allowing larger binary payloads on /upload/{token}.
    let upload_limit = usize::try_from(config.upload_max_bytes).unwrap_or(50 * 1024 * 1024);
    let upload_router = Router::new()
        .route("/upload/{token}", put(upload_handler).post(upload_handler))
        .layer(DefaultBodyLimit::max(upload_limit));

    let router = router
        .layer(DefaultBodyLimit::max(1024 * 1024))
        .merge(upload_router)
        .with_state(app_state.clone());

    let bind_addr = SocketAddr::from(([127, 0, 0, 1], config.port));
    let listener = match tokio::net::TcpListener::bind(bind_addr).await {
        Ok(bound) => bound,
        Err(err) => {
            eprintln!("Failed to bind {bind_addr}: {err}");
            std::process::exit(1);
        }
    };

    println!("Workspace : {}", config.workspace_dir.display());
    match config.auth_mode {
        AuthMode::OAuth => {
            let consent_mode = if config.oauth_password.is_some() {
                "OAUTH_PASSWORD"
            } else {
                "Terminal OTP"
            };
            println!("Auth mode : oauth ({consent_mode})");
            println!("OAuth DB  : {}", config.oauth_state_file.display());
            println!(
                "OAuth TTL : access={}s (+{}s grace), refresh={}s",
                config.oauth_access_token_ttl_sec,
                config.oauth_access_token_grace_sec,
                config.oauth_refresh_token_ttl_sec
            );
        }
        AuthMode::Secret => println!("Auth mode : secret (URL path token)"),
    }
    println!("Local URL : http://127.0.0.1:{}{mcp_path}", config.port);
    if let Some(origin) = &config.public_origin {
        println!("Public URL: {origin}{mcp_path}");
    }
    if (config.tailscale_funnel || config.cloudflare.enabled) && config.watchdog.enabled {
        println!(
            "Watchdog  : every {}s (timeout {}s, threshold {}, cooldown {}s)",
            config.watchdog.interval_sec,
            config.watchdog.probe_timeout_sec,
            config.watchdog.failure_threshold,
            config.watchdog.rebind_cooldown_sec
        );
    }

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut supervisor_handles = Vec::new();

    if config.tailscale_funnel {
        let sup_state = app_state.clone();
        let ts_shutdown_rx = shutdown_rx.clone();
        supervisor_handles.push(tokio::spawn(async move {
            run_tailscale_supervisor(sup_state, ts_shutdown_rx).await;
        }));
    } else {
        app_state.log_dim("• Tailscale Funnel disabled (TAILSCALE_FUNNEL=0)");
    }

    if config.cloudflare.enabled {
        let sup_state = app_state.clone();
        let cf_shutdown_rx = shutdown_rx.clone();
        supervisor_handles.push(tokio::spawn(async move {
            run_cloudflare_supervisor(sup_state, cf_shutdown_rx).await;
        }));
    }

    let server_result = axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            wait_for_shutdown_signal().await;
            let _ = shutdown_tx.send(true);
        })
        .await;

    for handle in supervisor_handles {
        let _ = handle.await;
    }

    if let Err(err) = server_result {
        eprintln!("HTTP server error: {err}");
        std::process::exit(1);
    }
}

async fn wait_for_shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    let terminate = async {
        if let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sigterm.recv().await;
        }
    };
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    println!(
        "\n\x1b[2m[{}]\x1b[0m \x1b[33m• Shutting down...\x1b[0m",
        now_hms()
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_whitelisted_origin_and_blocks_injected_hosts() {
        let allowed = vec![
            "https://mcp.letrieu97.site".to_string(),
            "https://archlinux.tailffdd1f.ts.net".to_string(),
        ];
        assert_eq!(
            match_allowed_origin_for_host("mcp.letrieu97.site", &allowed).as_deref(),
            Some("https://mcp.letrieu97.site")
        );
        assert_eq!(
            match_allowed_origin_for_host("archlinux.tailffdd1f.ts.net:443", &allowed).as_deref(),
            Some("https://archlinux.tailffdd1f.ts.net")
        );
        assert_eq!(match_allowed_origin_for_host("evil.example.com", &allowed), None);
    }
}
