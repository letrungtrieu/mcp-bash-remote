use std::path::Path;
use std::process::Stdio;

use serde_json::Value;
use tokio::process::Command;

use crate::AppState;
use crate::config::resolve_home_dir;

/// Ensure origin cert, named tunnel, credentials JSON, DNS CNAME route, and local ingress YAML are ready.
pub async fn ensure_locally_managed_tunnel(
    app: &AppState,
    tunnel_name: &str,
    hostname: &str,
    config_file: &Path,
    local_port: u16,
) -> Result<String, String> {
    let cloudflared_dir = resolve_home_dir().join(".cloudflared");
    let origin_cert_path = cloudflared_dir.join("cert.pem");
    if !origin_cert_path.exists() {
        return Err(format!(
            "Missing {}. Run `cloudflared tunnel login` once in your terminal and authorize `{hostname}`'s domain.",
            origin_cert_path.display()
        ));
    }

    let tunnel_id = match lookup_tunnel_id(tunnel_name).await? {
        Some(existing_id) => existing_id,
        None => {
            app.log_info(&format!(
                "• Creating Cloudflare Tunnel \"{tunnel_name}\"..."
            ));
            create_named_tunnel(tunnel_name).await?;
            lookup_tunnel_id(tunnel_name)
                .await?
                .ok_or_else(|| format!("Tunnel \"{tunnel_name}\" was created but not found in `tunnel list`"))?
        }
    };

    let credentials_path = cloudflared_dir.join(format!("{tunnel_id}.json"));
    if !credentials_path.exists() {
        return Err(format!(
            "Tunnel \"{tunnel_name}\" ({tunnel_id}) exists on Cloudflare, but local credentials file {} is missing. Delete the old tunnel or choose a new CLOUDFLARE_TUNNEL_NAME.",
            credentials_path.display()
        ));
    }

    // `--overwrite-dns` keeps CNAME routing idempotent across restarts and subdomain changes.
    route_tunnel_dns(&tunnel_id, hostname).await?;

    let ingress_yaml = render_ingress_config_yaml(&tunnel_id, &credentials_path, hostname, local_port);
    write_private_config(config_file, &ingress_yaml).await?;

    Ok(tunnel_id)
}

/// Probe `cloudflared`'s local metrics `/ready` endpoint to verify active edge tunnel connections.
pub async fn probe_cloudflared_ready(metrics_port: u16, timeout_sec: u64) -> bool {
    let ready_url = format!("http://127.0.0.1:{metrics_port}/ready");
    let output = Command::new("curl")
        .args(["-fsS", "--max-time", &timeout_sec.min(5).to_string(), &ready_url])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .await;
    matches!(output, Ok(res) if res.status.success())
}

async fn lookup_tunnel_id(tunnel_name: &str) -> Result<Option<String>, String> {
    let output = Command::new("cloudflared")
        .args(["tunnel", "list", "--output", "json"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .map_err(|err| format!("Failed to run `cloudflared tunnel list`: {err}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(format!("`cloudflared tunnel list` failed: {stderr}"));
    }

    parse_tunnel_id_from_list_json(&output.stdout, tunnel_name)
}

async fn create_named_tunnel(tunnel_name: &str) -> Result<(), String> {
    let output = Command::new("cloudflared")
        .args(["tunnel", "create", tunnel_name])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .map_err(|err| format!("Failed to run `cloudflared tunnel create`: {err}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(format!("`cloudflared tunnel create {tunnel_name}` failed: {stderr}"));
    }
    Ok(())
}

async fn route_tunnel_dns(tunnel_id: &str, hostname: &str) -> Result<(), String> {
    let output = Command::new("cloudflared")
        .args([
            "tunnel",
            "route",
            "dns",
            "--overwrite-dns",
            tunnel_id,
            hostname,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .map_err(|err| format!("Failed to run `cloudflared tunnel route dns`: {err}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(format!(
            "`cloudflared tunnel route dns --overwrite-dns {tunnel_id} {hostname}` failed: {stderr}"
        ));
    }
    Ok(())
}

async fn write_private_config(config_file: &Path, yaml_content: &str) -> Result<(), String> {
    if let Some(parent) = config_file.parent()
        && !parent.as_os_str().is_empty()
    {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|err| format!("Failed to create directory for {}: {err}", config_file.display()))?;
    }
    tokio::fs::write(config_file, yaml_content)
        .await
        .map_err(|err| format!("Failed to write {}: {err}", config_file.display()))?;

    // Restrict local tunnel config to owner read/write since it references credentials-file.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(config_file, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// Parse the active (non-deleted) tunnel UUID matching `tunnel_name` from `cloudflared tunnel list --output json`.
fn parse_tunnel_id_from_list_json(raw_json: &[u8], tunnel_name: &str) -> Result<Option<String>, String> {
    let parsed: Value = serde_json::from_slice(raw_json)
        .map_err(|err| format!("Failed to parse `cloudflared tunnel list` JSON: {err}"))?;
    let Some(tunnels) = parsed.as_array() else {
        return Ok(None);
    };
    for tunnel_entry in tunnels {
        let name_matches = tunnel_entry
            .get("name")
            .and_then(Value::as_str)
            .is_some_and(|name| name == tunnel_name);
        // Go's zero time.Time serializes as "0001-01-01T00:00:00Z" for active tunnels.
        let is_deleted = tunnel_entry
            .get("deleted_at")
            .and_then(Value::as_str)
            .is_some_and(|ts| !ts.is_empty() && !ts.starts_with("0001-01-01"));
        if name_matches && !is_deleted {
            if let Some(id) = tunnel_entry.get("id").and_then(Value::as_str) {
                return Ok(Some(id.to_string()));
            }
        }
    }
    Ok(None)
}

/// Render a minimal locally-managed `cloudflared` ingress config forwarding `hostname` to `127.0.0.1:<local_port>`.
fn render_ingress_config_yaml(
    tunnel_id: &str,
    credentials_path: &Path,
    hostname: &str,
    local_port: u16,
) -> String {
    format!(
        "tunnel: {tunnel_id}\ncredentials-file: {}\ningress:\n  - hostname: {hostname}\n    service: http://127.0.0.1:{local_port}\n  - service: http_status:404\n",
        credentials_path.display()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn parses_active_tunnel_id_and_skips_deleted_entries() {
        let sample = br#"[
            {"id":"old-id","name":"mcp-bash-remote","deleted_at":"2026-01-01T00:00:00Z"},
            {"id":"live-id-123","name":"mcp-bash-remote","deleted_at":"0001-01-01T00:00:00Z"}
        ]"#;
        let resolved = parse_tunnel_id_from_list_json(sample, "mcp-bash-remote").unwrap();
        assert_eq!(resolved.as_deref(), Some("live-id-123"));
    }

    #[test]
    fn renders_expected_ingress_yaml() {
        let yaml = render_ingress_config_yaml(
            "abc-123",
            &PathBuf::from("/home/dev/.cloudflared/abc-123.json"),
            "mcp.letrieu97.site",
            8767,
        );
        assert!(yaml.contains("tunnel: abc-123"));
        assert!(yaml.contains("credentials-file: /home/dev/.cloudflared/abc-123.json"));
        assert!(yaml.contains("hostname: mcp.letrieu97.site"));
        assert!(yaml.contains("service: http://127.0.0.1:8767"));
        assert!(yaml.ends_with("  - service: http_status:404\n"));
    }
}
