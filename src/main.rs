mod bash_runner;
mod config;
mod funnel_probe;
mod mcp_protocol;
mod media_store;
mod oauth_consent;
mod oauth_routes;
mod oauth_store;
mod tailscale_monitor;

use std::net::SocketAddr;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, RwLock};

use axum::Router;
use axum::extract::{DefaultBodyLimit, Path as AxumPath, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Json;
use chrono::Local;
use tokio::sync::watch;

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

/// Shared runtime state passed to all Axum handlers and the Tailscale watchdog.
pub struct AppState {
    pub config: ServerConfig,
    pub mcp_path: String,
    pub image_config: ImageToolConfig,
    pub media_store: MediaTokenStore,
    pub oauth_store: LocalOAuthStateStore,
    pub monitor: MonitorState,
    pub call_seq: AtomicU64,
    active_origin: RwLock<Option<String>>,
}

impl AppState {
    pub fn active_public_origin(&self) -> Option<String> {
        self.active_origin.read().expect("origin lock poisoned").clone()
    }

    pub fn set_discovered_public_origin(&self, discovered: String) {
        let normalized = discovered.trim_end_matches('/').to_string();
        let mut guard = self.active_origin.write().expect("origin lock poisoned");
        let was_unset = guard.is_none();
        if self.config.public_origin.is_none() {
            *guard = Some(normalized.clone());
        }
        drop(guard);

        if was_unset {
            self.log_ok("✓ Tailscale Funnel ready");
            if self.config.public_origin.is_none() {
                println!("Public URL: {normalized}{}", self.mcp_path);
            }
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
    let initial_origin = if let Some(origin) = &config.public_origin {
        Some(origin.clone())
    } else if !config.tailscale_funnel {
        Some(format!("http://127.0.0.1:{}", config.port))
    } else {
        None
    };

    let image_config = ImageToolConfig {
        workspace_dir: config.workspace_dir.clone(),
        extra_allowed_dirs: config.image_allowed_dirs.clone(),
        max_bytes: config.image_max_bytes,
        default_ttl_sec: config.image_url_ttl_sec,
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
        oauth_store,
        monitor: MonitorState::new(),
        call_seq: AtomicU64::new(0),
        active_origin: RwLock::new(initial_origin),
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

    let router = router
        .layer(DefaultBodyLimit::max(1024 * 1024))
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
    if config.tailscale_funnel && config.watchdog.enabled {
        println!(
            "Watchdog  : every {}s (timeout {}s, threshold {}, cooldown {}s)",
            config.watchdog.interval_sec,
            config.watchdog.probe_timeout_sec,
            config.watchdog.failure_threshold,
            config.watchdog.rebind_cooldown_sec
        );
    }

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let supervisor_handle = if config.tailscale_funnel {
        let sup_state = app_state.clone();
        Some(tokio::spawn(async move {
            run_tailscale_supervisor(sup_state, shutdown_rx).await;
        }))
    } else {
        app_state.log_dim("• Tailscale Funnel disabled (TAILSCALE_FUNNEL=0)");
        None
    };

    let server_result = axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            wait_for_shutdown_signal().await;
            let _ = shutdown_tx.send(true);
        })
        .await;

    if let Some(handle) = supervisor_handle {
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
    println!("\n\x1b[2m[{}]\x1b[0m \x1b[33m• Shutting down...\x1b[0m", now_hms());
}
