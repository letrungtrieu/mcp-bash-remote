use std::process::Stdio;
use std::time::Instant;

use serde::Serialize;
use serde_json::Value;
use tokio::process::Command;
use url::Url;

/// Result of probing one public Tailscale Funnel ingress IP end-to-end.
#[derive(Debug, Clone, Serialize)]
pub struct IngressProbeResult {
    pub ip: String,
    pub ok: bool,
    pub latency_ms: u64,
}

/// Confirm `tailscale serve status --json` still lists `AllowFunnel: true` and our local proxy target.
pub async fn check_tailscale_serve_funnel(host: &str, https_port: u16, local_port: u16) -> bool {
    let output = Command::new("tailscale")
        .args(["serve", "status", "--json"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .await;

    let Ok(res) = output else {
        return false;
    };
    if !res.status.success() {
        return false;
    }
    let Ok(json) = serde_json::from_slice::<Value>(&res.stdout) else {
        return false;
    };
    let host_port = format!("{host}:{https_port}");
    let expected_proxy = format!("http://127.0.0.1:{local_port}");
    serve_json_has_funnel(&json, &host_port, &expected_proxy)
}

fn serve_json_has_funnel(json: &Value, host_port: &str, expected_proxy: &str) -> bool {
    let check_section = |section: &Value| -> bool {
        let funnel_on = section
            .get("AllowFunnel")
            .and_then(|m| m.get(host_port))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let proxy_matches = section
            .get("Web")
            .and_then(|w| w.get(host_port))
            .and_then(|h| h.get("Handlers"))
            .and_then(|h| h.get("/"))
            .and_then(|r| r.get("Proxy"))
            .and_then(Value::as_str)
            == Some(expected_proxy);
        funnel_on && proxy_matches
    };

    if check_section(json) {
        return true;
    }
    if let Some(fg_map) = json.get("Foreground").and_then(Value::as_object) {
        return fg_map.values().any(check_section);
    }
    false
}

/// Query public DNS-over-HTTPS so we get Tailscale's public Funnel ingress IPs instead of local MagicDNS `100.x.x.x`.
pub async fn resolve_public_funnel_ips(host: &str) -> Vec<String> {
    let endpoints = [
        format!("https://cloudflare-dns.com/dns-query?name={host}&type=A"),
        format!("https://dns.google/resolve?name={host}&type=A"),
    ];
    for url in endpoints {
        let output = Command::new("curl")
            .args([
                "-fsS",
                "--max-time",
                "5",
                "-H",
                "accept: application/dns-json",
                &url,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .await;

        let Ok(res) = output else {
            continue;
        };
        if !res.status.success() {
            continue;
        }
        let Ok(parsed) = serde_json::from_slice::<Value>(&res.stdout) else {
            continue;
        };
        let ips: Vec<String> = parsed
            .get("Answer")
            .and_then(Value::as_array)
            .map(|answers| {
                answers
                    .iter()
                    .filter(|a| a.get("type").and_then(Value::as_u64) == Some(1))
                    .filter_map(|a| a.get("data").and_then(Value::as_str))
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default();
        if !ips.is_empty() {
            return ips;
        }
    }
    Vec::new()
}

/// Force `curl` to connect via a specific public Funnel ingress IP with full TLS SNI verification.
pub async fn probe_funnel_ingress_ip(
    host: &str,
    https_port: u16,
    ingress_ip: &str,
    timeout_sec: u64,
) -> IngressProbeResult {
    let started = Instant::now();
    let resolve_arg = format!("{host}:{https_port}:{ingress_ip}");
    let url = if https_port == 443 {
        format!("https://{host}/healthz")
    } else {
        format!("https://{host}:{https_port}/healthz")
    };
    let output = Command::new("curl")
        .args([
            "-fsS",
            "--max-time",
            &timeout_sec.to_string(),
            "--connect-timeout",
            &timeout_sec.min(5).to_string(),
            "--resolve",
            &resolve_arg,
            &url,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .await;

    let ok = match output {
        Ok(res) if res.status.success() => {
            String::from_utf8_lossy(&res.stdout).contains("\"status\":\"ok\"")
        }
        _ => false,
    };

    IngressProbeResult {
        ip: ingress_ip.to_string(),
        ok,
        latency_ms: started.elapsed().as_millis() as u64,
    }
}

pub async fn probe_direct_healthz(public_origin: &str, timeout_sec: u64) -> bool {
    let url = format!("{public_origin}/healthz");
    let output = Command::new("curl")
        .args(["-fsS", "--max-time", &timeout_sec.to_string(), &url])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .await;
    match output {
        Ok(res) if res.status.success() => {
            String::from_utf8_lossy(&res.stdout).contains("\"status\":\"ok\"")
        }
        _ => false,
    }
}

pub fn extract_origin_host(origin: &str) -> Option<String> {
    Url::parse(origin)
        .ok()
        .and_then(|parsed| parsed.host_str().map(ToString::to_string))
}

/// Extract `https://<name>.ts.net[:port]` from `tailscale funnel` output without a regex dependency.
pub fn extract_ts_net_origin(line: &str) -> Option<String> {
    let start = line.find("https://")?;
    let after_scheme = &line[start + "https://".len()..];
    let authority = after_scheme
        .split(|ch: char| ch.is_whitespace() || ch == '/' || ch == '"' || ch == '\'')
        .next()?;
    let host_only = authority.split(':').next().unwrap_or(authority);
    if host_only.ends_with(".ts.net") {
        Some(format!("https://{authority}"))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_tailscale_funnel_origin() {
        let sample = "https://archlinux.tailffdd1f.ts.net/  |-- proxy http://127.0.0.1:8767";
        assert_eq!(
            extract_ts_net_origin(sample).as_deref(),
            Some("https://archlinux.tailffdd1f.ts.net")
        );
    }

    #[test]
    fn detects_foreground_funnel_serve_config() {
        let status = json!({
            "Foreground": {
                "abc": {
                    "Web": { "archlinux.tailffdd1f.ts.net:443": { "Handlers": { "/": { "Proxy": "http://127.0.0.1:8767" } } } },
                    "AllowFunnel": { "archlinux.tailffdd1f.ts.net:443": true }
                }
            }
        });
        assert!(serve_json_has_funnel(
            &status,
            "archlinux.tailffdd1f.ts.net:443",
            "http://127.0.0.1:8767"
        ));
    }
}
