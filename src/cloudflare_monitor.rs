use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{Mutex, watch};

use crate::AppState;
use crate::cloudflare_setup::{ensure_locally_managed_tunnel, probe_cloudflared_ready};
use crate::funnel_probe::probe_direct_healthz;
use crate::oauth_store::current_unix_sec;

/// Live Cloudflare Tunnel health and self-healing telemetry exposed on `GET /healthz`.
#[derive(Debug, Clone, Serialize)]
pub struct CloudflareMonitorSnapshot {
    pub enabled: bool,
    pub hostname: Option<String>,
    pub tunnel_name: String,
    pub tunnel_id: Option<String>,
    pub ready: bool,
    pub metrics_ready: Option<bool>,
    pub public_probe_ok: Option<bool>,
    pub restarts: u64,
    pub consecutive_probe_failures: u32,
    pub last_probe_unix: Option<u64>,
    pub last_error: Option<String>,
}

/// Shared mutable metrics updated by the locally-managed Cloudflare Tunnel supervisor.
pub struct CloudflareMonitorState {
    inner: Mutex<CloudflareMetrics>,
}

struct CloudflareMetrics {
    tunnel_id: Option<String>,
    ready: bool,
    metrics_ready: Option<bool>,
    public_probe_ok: Option<bool>,
    restarts: u64,
    consecutive_probe_failures: u32,
    last_probe_unix: Option<u64>,
    last_error: Option<String>,
    last_restart_at: Option<Instant>,
}

impl CloudflareMonitorState {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(CloudflareMetrics {
                tunnel_id: None,
                ready: false,
                metrics_ready: None,
                public_probe_ok: None,
                restarts: 0,
                consecutive_probe_failures: 0,
                last_probe_unix: None,
                last_error: None,
                last_restart_at: None,
            }),
        }
    }

    pub async fn snapshot(&self, app: &AppState) -> CloudflareMonitorSnapshot {
        let metrics = self.inner.lock().await;
        CloudflareMonitorSnapshot {
            enabled: app.config.cloudflare.enabled,
            hostname: app.config.cloudflare.hostname.clone(),
            tunnel_name: app.config.cloudflare.tunnel_name.clone(),
            tunnel_id: metrics.tunnel_id.clone(),
            ready: metrics.ready,
            metrics_ready: metrics.metrics_ready,
            public_probe_ok: metrics.public_probe_ok,
            restarts: metrics.restarts,
            consecutive_probe_failures: metrics.consecutive_probe_failures,
            last_probe_unix: metrics.last_probe_unix,
            last_error: metrics.last_error.clone(),
        }
    }

    async fn set_tunnel_id(&self, tunnel_id: String) {
        let mut metrics = self.inner.lock().await;
        metrics.tunnel_id = Some(tunnel_id);
        metrics.last_error = None;
    }

    async fn mark_connection_ready(&self) -> bool {
        let mut metrics = self.inner.lock().await;
        let was_ready = metrics.ready;
        metrics.ready = true;
        metrics.last_error = None;
        !was_ready
    }

    async fn set_last_error(&self, reason: String) {
        let mut metrics = self.inner.lock().await;
        metrics.ready = false;
        metrics.last_error = Some(reason);
    }

    async fn record_probe(&self, metrics_ready: bool, public_probe_ok: bool) -> u32 {
        let mut metrics = self.inner.lock().await;
        let overall_ok = metrics_ready && public_probe_ok;
        metrics.metrics_ready = Some(metrics_ready);
        metrics.public_probe_ok = Some(public_probe_ok);
        metrics.last_probe_unix = Some(current_unix_sec());
        if overall_ok {
            metrics.ready = true;
            metrics.consecutive_probe_failures = 0;
            metrics.last_error = None;
        } else {
            metrics.consecutive_probe_failures =
                metrics.consecutive_probe_failures.saturating_add(1);
        }
        metrics.consecutive_probe_failures
    }

    async fn can_restart(&self, cooldown_sec: u64) -> bool {
        let metrics = self.inner.lock().await;
        match metrics.last_restart_at {
            Some(previous) => previous.elapsed() >= Duration::from_secs(cooldown_sec),
            None => true,
        }
    }

    async fn record_restart(&self, reason: &str) {
        let mut metrics = self.inner.lock().await;
        metrics.ready = false;
        metrics.restarts = metrics.restarts.saturating_add(1);
        metrics.consecutive_probe_failures = 0;
        metrics.last_error = Some(reason.to_string());
        metrics.last_restart_at = Some(Instant::now());
    }
}

/// Auto-provision a locally-managed Cloudflare Tunnel (create + DNS route + ingress YAML) and supervise `cloudflared`.
pub async fn run_cloudflare_supervisor(
    app: Arc<AppState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let Some(hostname) = app.config.cloudflare.hostname.clone() else {
        app.log_warn("✗ Cloudflare Tunnel enabled but CLOUDFLARE_HOSTNAME is empty");
        return;
    };
    let tunnel_name = app.config.cloudflare.tunnel_name.clone();
    let config_file = app.config.cloudflare.config_file.clone();
    let metrics_port = app.config.cloudflare.metrics_port;
    let public_origin = format!("https://{hostname}");
    let mut backoff_sec: u64 = 2;

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        // Provision idempotently on every launch so port or hostname changes in `.env` take effect without dashboard clicks.
        let tunnel_id = match ensure_locally_managed_tunnel(
            &app,
            &tunnel_name,
            &hostname,
            &config_file,
            app.config.port,
        )
        .await
        {
            Ok(id) => {
                app.cloudflare_monitor.set_tunnel_id(id.clone()).await;
                id
            }
            Err(err_msg) => {
                app.cloudflare_monitor.set_last_error(err_msg.clone()).await;
                app.log_warn(&format!("✗ Cloudflare setup: {err_msg}"));
                // Wait longer when origin cert is missing so the user has time to run `cloudflared tunnel login` without log spam.
                let retry_delay = if err_msg.contains("cert.pem") { 30 } else { backoff_sec };
                if wait_or_shutdown(&mut shutdown_rx, Duration::from_secs(retry_delay)).await {
                    break;
                }
                backoff_sec = (backoff_sec * 2).min(30);
                continue;
            }
        };

        app.log_info(&format!(
            "• Starting Cloudflare Tunnel \"{tunnel_name}\" ({hostname} -> 127.0.0.1:{})...",
            app.config.port
        ));

        let mut child = match spawn_cloudflared_child(
            app.clone(),
            &config_file,
            &tunnel_id,
            metrics_port,
            &public_origin,
        ) {
            Ok(proc_handle) => proc_handle,
            Err(err_msg) => {
                app.cloudflare_monitor.set_last_error(err_msg.clone()).await;
                app.log_warn(&format!(
                    "✗ Failed to spawn cloudflared ({err_msg}); retrying in {backoff_sec}s"
                ));
                if wait_or_shutdown(&mut shutdown_rx, Duration::from_secs(backoff_sec)).await {
                    break;
                }
                backoff_sec = (backoff_sec * 2).min(30);
                continue;
            }
        };

        let spawn_time = Instant::now();
        let probe_interval = Duration::from_secs(app.config.watchdog.interval_sec);
        let mut probe_ticker = tokio::time::interval(probe_interval);
        probe_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Skip tick 0 so cloudflared has time to register edge connections before the first watchdog check.
        probe_ticker.tick().await;

        let restart_reason: Option<String>;

        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        stop_cloudflared_child(&mut child).await;
                        return;
                    }
                }
                exit_status = child.wait() => {
                    let reason = match exit_status {
                        Ok(status) => format!("child-exit({status})"),
                        Err(err) => format!("child-wait-error({err})"),
                    };
                    app.log_warn(&format!("✗ Cloudflare Tunnel exited unexpectedly ({reason})"));
                    restart_reason = Some(reason);
                    break;
                }
                _ = probe_ticker.tick(), if app.config.watchdog.enabled => {
                    let metrics_ready = probe_cloudflared_ready(
                        metrics_port,
                        app.config.watchdog.probe_timeout_sec,
                    )
                    .await;
                    let public_ok = probe_direct_healthz(
                        &public_origin,
                        app.config.watchdog.probe_timeout_sec,
                    )
                    .await;
                    let failures = app
                        .cloudflare_monitor
                        .record_probe(metrics_ready, public_ok)
                        .await;

                    if metrics_ready && public_ok {
                        backoff_sec = 2;
                    } else {
                        let detail = if !metrics_ready {
                            "cloudflared /ready reported not ready"
                        } else {
                            "public Cloudflare /healthz probe failed"
                        };
                        app.log_warn(&format!(
                            "! Cloudflare watchdog failed ({failures}/{}): {detail}",
                            app.config.watchdog.failure_threshold
                        ));
                        if failures >= app.config.watchdog.failure_threshold
                            && app
                                .cloudflare_monitor
                                .can_restart(app.config.watchdog.rebind_cooldown_sec)
                                .await
                        {
                            app.log_warn("↻ Watchdog restarting Cloudflare Tunnel...");
                            stop_cloudflared_child(&mut child).await;
                            restart_reason = Some(detail.to_string());
                            break;
                        }
                    }
                }
            }
        }

        if let Some(reason) = restart_reason {
            app.cloudflare_monitor.record_restart(&reason).await;
            let delay = if spawn_time.elapsed() > Duration::from_secs(30) {
                backoff_sec = 2;
                Duration::from_millis(1500)
            } else {
                let wait_duration = Duration::from_secs(backoff_sec);
                backoff_sec = (backoff_sec * 2).min(30);
                wait_duration
            };
            if wait_or_shutdown(&mut shutdown_rx, delay).await {
                break;
            }
        }
    }
}

fn spawn_cloudflared_child(
    app: Arc<AppState>,
    config_file: &Path,
    tunnel_id: &str,
    metrics_port: u16,
    public_origin: &str,
) -> Result<Child, String> {
    let mut cmd = Command::new("cloudflared");
    cmd.args(["tunnel", "--no-autoupdate"])
        .arg("--metrics")
        .arg(format!("127.0.0.1:{metrics_port}"))
        .arg("--config")
        .arg(config_file)
        .arg("run")
        .arg(tunnel_id)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = cmd.spawn().map_err(|err| err.to_string())?;

    // `cloudflared` writes operational logs to stderr; watch both streams for registration readiness.
    if let Some(stdout) = child.stdout.take() {
        spawn_cloudflared_log_reader(app.clone(), stdout, public_origin.to_string());
    }
    if let Some(stderr) = child.stderr.take() {
        spawn_cloudflared_log_reader(app, stderr, public_origin.to_string());
    }

    Ok(child)
}

fn spawn_cloudflared_log_reader<R>(app: Arc<AppState>, reader: R, public_origin: String)
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut lines = BufReader::new(reader).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.contains("Registered tunnel connection") {
                if app.cloudflare_monitor.mark_connection_ready().await {
                    app.log_ok("✓ Cloudflare Tunnel ready");
                    println!("Public URL: {public_origin}{}", app.mcp_path);
                }
            }
            if trimmed.contains("ERR ") {
                app.log_warn(&format!("[cloudflare] {trimmed}"));
            } else {
                app.log_dim(&format!("[cloudflare] {trimmed}"));
            }
        }
    });
}

async fn stop_cloudflared_child(child: &mut Child) {
    // SIGTERM lets `cloudflared` unregister active edge connections gracefully before exiting.
    if let Some(pid) = child.id() {
        unsafe {
            libc::kill(pid as i32, libc::SIGTERM);
        }
    }
    if tokio::time::timeout(Duration::from_secs(3), child.wait())
        .await
        .is_err()
    {
        let _ = child.kill().await;
        let _ = tokio::time::timeout(Duration::from_secs(1), child.wait()).await;
    }
}

async fn wait_or_shutdown(shutdown_rx: &mut watch::Receiver<bool>, duration: Duration) -> bool {
    tokio::select! {
        _ = tokio::time::sleep(duration) => false,
        _ = shutdown_rx.changed() => *shutdown_rx.borrow(),
    }
}
