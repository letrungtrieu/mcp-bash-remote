use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{Mutex, watch};

use crate::AppState;
use crate::cloudflare_monitor::CloudflareMonitorSnapshot;
use crate::funnel_probe::{
    IngressProbeResult, check_tailscale_serve_funnel, extract_origin_host, extract_ts_net_origin,
    probe_direct_healthz, probe_funnel_ingress_ip, resolve_public_funnel_ips,
};
use crate::oauth_store::current_unix_sec;

/// Live Tailscale Funnel health and self-healing telemetry exposed on `GET /healthz`.
#[derive(Debug, Clone, Serialize)]
pub struct MonitorSnapshot {
    pub status: &'static str,
    pub uptime_sec: u64,
    pub public_origin: Option<String>,
    pub public_origins: Vec<String>,
    pub funnel_enabled: bool,
    pub serve_config_ok: Option<bool>,
    pub ingress_probes: Vec<IngressProbeResult>,
    pub funnel_restarts: u64,
    pub consecutive_probe_failures: u32,
    pub last_probe_ok: Option<bool>,
    pub last_probe_unix: Option<u64>,
    pub last_rebind_reason: Option<String>,
    pub cloudflare: CloudflareMonitorSnapshot,
}

/// Shared mutable metrics updated by the Tailscale Funnel supervisor and watchdog.
pub struct MonitorState {
    started_at: Instant,
    inner: Mutex<MonitorMetrics>,
}

struct MonitorMetrics {
    serve_config_ok: Option<bool>,
    ingress_probes: Vec<IngressProbeResult>,
    funnel_restarts: u64,
    consecutive_probe_failures: u32,
    consecutive_rebinds: u32,
    last_probe_ok: Option<bool>,
    last_probe_unix: Option<u64>,
    last_rebind_reason: Option<String>,
    last_rebind_at: Option<Instant>,
}

impl MonitorState {
    pub fn new() -> Self {
        Self {
            started_at: Instant::now(),
            inner: Mutex::new(MonitorMetrics {
                serve_config_ok: None,
                ingress_probes: Vec::new(),
                funnel_restarts: 0,
                consecutive_probe_failures: 0,
                consecutive_rebinds: 0,
                last_probe_ok: None,
                last_probe_unix: None,
                last_rebind_reason: None,
                last_rebind_at: None,
            }),
        }
    }

    pub async fn snapshot(&self, app: &AppState) -> MonitorSnapshot {
        let metrics = self.inner.lock().await;
        let cloudflare = app.cloudflare_monitor.snapshot(app).await;
        MonitorSnapshot {
            status: "ok",
            uptime_sec: self.started_at.elapsed().as_secs(),
            public_origin: app.active_public_origin(),
            public_origins: app.allowed_public_origins(),
            funnel_enabled: app.config.tailscale_funnel,
            serve_config_ok: metrics.serve_config_ok,
            ingress_probes: metrics.ingress_probes.clone(),
            funnel_restarts: metrics.funnel_restarts,
            consecutive_probe_failures: metrics.consecutive_probe_failures,
            last_probe_ok: metrics.last_probe_ok,
            last_probe_unix: metrics.last_probe_unix,
            last_rebind_reason: metrics.last_rebind_reason.clone(),
            cloudflare,
        }
    }

    async fn record_funnel_check(
        &self,
        serve_config_ok: bool,
        ingress_probes: Vec<IngressProbeResult>,
        overall_ok: bool,
    ) -> u32 {
        let mut metrics = self.inner.lock().await;
        metrics.serve_config_ok = Some(serve_config_ok);
        metrics.ingress_probes = ingress_probes;
        metrics.last_probe_ok = Some(overall_ok);
        metrics.last_probe_unix = Some(current_unix_sec());
        if overall_ok {
            metrics.consecutive_probe_failures = 0;
            metrics.consecutive_rebinds = 0;
        } else {
            metrics.consecutive_probe_failures =
                metrics.consecutive_probe_failures.saturating_add(1);
        }
        metrics.consecutive_probe_failures
    }

    async fn can_rebind(&self, cooldown_sec: u64) -> bool {
        let metrics = self.inner.lock().await;
        match metrics.last_rebind_at {
            Some(prev) => prev.elapsed() >= Duration::from_secs(cooldown_sec),
            None => true,
        }
    }

    async fn record_rebind(&self, reason: &str) -> u32 {
        let mut metrics = self.inner.lock().await;
        metrics.funnel_restarts = metrics.funnel_restarts.saturating_add(1);
        metrics.consecutive_rebinds = metrics.consecutive_rebinds.saturating_add(1);
        metrics.consecutive_probe_failures = 0;
        metrics.last_rebind_reason = Some(reason.to_string());
        metrics.last_rebind_at = Some(Instant::now());
        metrics.consecutive_rebinds
    }
}

/// Supervise `tailscale funnel` and self-heal when the child exits, serve-config drops, or external Funnel ingress stalls.
pub async fn run_tailscale_supervisor(
    app: Arc<AppState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut backoff_sec: u64 = 2;

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        app.log_info(&format!(
            "• Binding Tailscale Funnel (https:{} -> 127.0.0.1:{})...",
            app.config.tailscale_https_port, app.config.port
        ));

        let mut child = match spawn_funnel_child(app.clone()) {
            Ok(proc_handle) => proc_handle,
            Err(err_msg) => {
                app.log_warn(&format!(
                    "✗ Failed to spawn tailscale funnel ({err_msg}); retrying in {backoff_sec}s"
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
        // Skip tick 0 so tailscaled has time to publish the Funnel serve-config before first probe.
        probe_ticker.tick().await;

        let needs_rebind_reason: Option<String>;

        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        stop_funnel_child(&mut child).await;
                        return;
                    }
                }
                exit_res = child.wait() => {
                    let reason = match exit_res {
                        Ok(status) => format!("child-exit({status})"),
                        Err(err) => format!("child-wait-error({err})"),
                    };
                    app.log_warn(&format!("✗ Tailscale Funnel exited unexpectedly ({reason})"));
                    needs_rebind_reason = Some(reason);
                    break;
                }
                _ = probe_ticker.tick(), if app.config.watchdog.enabled => {
                    // Probe the discovered Tailscale origin specifically so Cloudflare doesn't mask Funnel health.
                    let Some(origin) = app.tailscale_public_origin() else {
                        continue;
                    };
                    let Some(host) = extract_origin_host(&origin) else {
                        continue;
                    };

                    let serve_ok = check_tailscale_serve_funnel(
                        &host,
                        app.config.tailscale_https_port,
                        app.config.port,
                    ).await;

                    // Resolve public Funnel ingress IPs via DoH so probes traverse real external Funnel, never local 100.x.x.x.
                    let ingress_ips = resolve_public_funnel_ips(&host).await;
                    let mut ingress_probes = Vec::with_capacity(ingress_ips.len());
                    for ingress_ip in &ingress_ips {
                        let probe = probe_funnel_ingress_ip(
                            &host,
                            app.config.tailscale_https_port,
                            ingress_ip,
                            app.config.watchdog.probe_timeout_sec,
                        ).await;
                        ingress_probes.push(probe);
                    }

                    let healthy_count = ingress_probes.iter().filter(|p| p.ok).count();
                    let total_count = ingress_probes.len();
                    let ingress_ok = if total_count > 0 {
                        healthy_count > 0
                    } else {
                        // Fall back to direct origin probe only if both public DoH resolvers were unreachable.
                        probe_direct_healthz(&origin, app.config.watchdog.probe_timeout_sec).await
                    };
                    let overall_ok = serve_ok && ingress_ok;

                    let failures = app
                        .monitor
                        .record_funnel_check(serve_ok, ingress_probes.clone(), overall_ok)
                        .await;

                    if overall_ok {
                        backoff_sec = 2;
                        if total_count > 1 && healthy_count < total_count {
                            let failed_ips: Vec<&str> = ingress_probes
                                .iter()
                                .filter(|p| !p.ok)
                                .map(|p| p.ip.as_str())
                                .collect();
                            app.log_dim(&format!(
                                "! Funnel partial ingress ({healthy_count}/{total_count} OK; timed out: {})",
                                failed_ips.join(", ")
                            ));
                        }
                    } else {
                        let detail = if !serve_ok {
                            "serve-config missing AllowFunnel"
                        } else {
                            "all public Funnel ingress probes failed"
                        };
                        app.log_warn(&format!(
                            "! Funnel watchdog failed ({failures}/{}): {detail}",
                            app.config.watchdog.failure_threshold
                        ));
                        if failures >= app.config.watchdog.failure_threshold
                            && app.monitor.can_rebind(app.config.watchdog.rebind_cooldown_sec).await
                        {
                            app.log_warn("↻ Watchdog triggering Tailscale Funnel self-heal rebind...");
                            stop_funnel_child(&mut child).await;
                            needs_rebind_reason = Some(detail.to_string());
                            break;
                        }
                    }
                }
            }
        }

        if let Some(reason) = needs_rebind_reason {
            let consecutive_rebinds = app.monitor.record_rebind(&reason).await;
            // Level 2 escalation: wipe any stuck serve-config in tailscaled if a clean rebind already failed.
            if consecutive_rebinds >= 2 {
                app.log_warn("↻ Escalating self-heal: resetting tailscale serve config before rebind...");
                let _ = Command::new("tailscale")
                    .args(["serve", "reset"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .await;
            }
            let delay = if spawn_time.elapsed() > Duration::from_secs(30) {
                backoff_sec = 2;
                Duration::from_millis(1500)
            } else {
                let d = Duration::from_secs(backoff_sec);
                backoff_sec = (backoff_sec * 2).min(30);
                d
            };
            if wait_or_shutdown(&mut shutdown_rx, delay).await {
                break;
            }
        }
    }
}

fn spawn_funnel_child(app: Arc<AppState>) -> Result<Child, String> {
    let mut cmd = Command::new("tailscale");
    cmd.arg("funnel")
        .arg("--yes")
        .arg(format!("--https={}", app.config.tailscale_https_port))
        .arg(format!("http://127.0.0.1:{}", app.config.port))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = cmd.spawn().map_err(|err| err.to_string())?;

    if let Some(stdout) = child.stdout.take() {
        let app_clone = app.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Some(origin) = extract_ts_net_origin(trimmed) {
                    app_clone.set_discovered_public_origin(origin);
                }
                app_clone.log_dim(&format!("[tailscale] {trimmed}"));
            }
        });
    }

    if let Some(stderr) = child.stderr.take() {
        let app_clone = app.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Some(origin) = extract_ts_net_origin(trimmed) {
                    app_clone.set_discovered_public_origin(origin);
                }
                app_clone.log_warn(&format!("[tailscale] {trimmed}"));
            }
        });
    }

    Ok(child)
}

async fn stop_funnel_child(child: &mut Child) {
    // SIGINT lets `tailscale funnel` cleanly post serve-config teardown to tailscaled.
    if let Some(pid) = child.id() {
        unsafe {
            libc::kill(pid as i32, libc::SIGINT);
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
