use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::AppState;
use crate::bash_runner::{execute_workspace_bash, resolve_safe_workspace_dir};
use crate::config::AuthMode;
use crate::media_store::prepare_local_image;
use crate::upload_store::prepare_upload_target;
use crate::oauth_routes::verify_bearer_auth;

const DEFAULT_PROTOCOL_VERSION: &str = "2025-03-26";

#[derive(Debug, Deserialize)]
pub struct JsonRpcRequest {
    #[allow(dead_code)]
    pub jsonrpc: Option<String>,
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

/// Handle CORS preflight for browser-based MCP clients (e.g. MCP Inspector).
pub async fn mcp_options() -> Response {
    let mut headers = HeaderMap::new();
    apply_mcp_cors_headers(&mut headers);
    (StatusCode::NO_CONTENT, headers).into_response()
}

/// Reject GET/DELETE on the stateless Streamable HTTP MCP endpoint with 405 JSON-RPC.
pub async fn mcp_method_not_allowed() -> Response {
    let mut headers = HeaderMap::new();
    apply_mcp_cors_headers(&mut headers);
    (
        StatusCode::METHOD_NOT_ALLOWED,
        headers,
        Json(json!({
            "jsonrpc": "2.0",
            "error": { "code": -32000, "message": "Method not allowed." },
            "id": null
        })),
    )
        .into_response()
}

/// Stateless Streamable HTTP MCP JSON-RPC 2.0 handler supporting `bash` and `read_image`.
pub async fn mcp_post(
    State(app): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(rpc_req): Json<JsonRpcRequest>,
) -> Response {
    if app.config.auth_mode == AuthMode::OAuth
        && let Err(auth_err_response) = verify_bearer_auth(&app, &headers)
    {
        return auth_err_response;
    }

    if rpc_req.method != "tools/call" {
        app.log_info(&format!("• MCP {}", rpc_req.method));
    }

    // JSON-RPC notifications (no `id`) expect 202 Accepted with an empty body per MCP spec.
    let Some(req_id) = rpc_req.id else {
        let mut resp_headers = HeaderMap::new();
        apply_mcp_cors_headers(&mut resp_headers);
        return (StatusCode::ACCEPTED, resp_headers).into_response();
    };

    let rpc_body = match rpc_req.method.as_str() {
        "initialize" => handle_initialize(&app, req_id, &rpc_req.params),
        "ping" => json!({ "jsonrpc": "2.0", "id": req_id, "result": {} }),
        "tools/list" => handle_tools_list(&app, req_id),
        "tools/call" => handle_tools_call(&app, &headers, req_id, &rpc_req.params).await,
        other => json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "error": { "code": -32601, "message": format!("Method not found: {other}") }
        }),
    };

    let mut resp_headers = HeaderMap::new();
    apply_mcp_cors_headers(&mut resp_headers);
    (StatusCode::OK, resp_headers, Json(rpc_body)).into_response()
}

fn handle_initialize(app: &AppState, req_id: Value, params: &Value) -> Value {
    let negotiated_version = params
        .get("protocolVersion")
        .and_then(Value::as_str)
        .unwrap_or(DEFAULT_PROTOCOL_VERSION);
    let workspace = app.config.workspace_dir.display();
    let instructions = format!(
        "Remote bash workspace server anchored at {workspace}. Provides shell access inside the local workspace for inspecting files, searching code, checking git state, running developer commands, viewing local images/screenshots via read_image, and pushing binary files via prepare_upload (allowed in {workspace} and /tmp by default). Prefer read-only inspection commands unless the user explicitly asks to modify files or run mutating commands."
    );
    json!({
        "jsonrpc": "2.0",
        "id": req_id,
        "result": {
            "protocolVersion": negotiated_version,
            "capabilities": { "tools": {} },
            "serverInfo": { "name": "mcp-bash-remote", "version": env!("CARGO_PKG_VERSION") },
            "instructions": instructions
        }
    })
}

fn handle_tools_list(app: &AppState, req_id: Value) -> Value {
    let workspace = app.config.workspace_dir.display();
    let default_ttl = app.config.image_url_ttl_sec;
    let upload_ttl = app.config.upload_url_ttl_sec;
    let upload_max_mb = (app.config.upload_max_bytes as f64) / (1024.0 * 1024.0);
    json!({
        "jsonrpc": "2.0",
        "id": req_id,
        "result": {
            "tools": [
                {
                    "name": "bash",
                    "title": "Run Bash Command",
                    "description": format!("Run a bash command inside the local project workspace ({workspace}). Use this to inspect files, search with rg/grep, check git status, or execute build/test commands."),
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "command": { "type": "string", "minLength": 1, "description": "The bash command to execute" },
                            "subdir": { "type": "string", "description": "Optional relative subdirectory inside the workspace" }
                        },
                        "required": ["command"]
                    },
                    "annotations": {
                        "title": "Run Bash Command",
                        "readOnlyHint": false,
                        "destructiveHint": true,
                        "idempotentHint": false,
                        "openWorldHint": true
                    }
                },
                {
                    "name": "read_image",
                    "title": "Read Local Image URL",
                    "description": format!("Expose a local image (PNG, JPEG, WebP, GIF) from {workspace} or /tmp (and any IMAGE_ALLOWED_DIRS) via a temporary signed HTTPS URL on this server (default TTL {default_ttl}s) and return the link as plain text."),
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "path": { "type": "string", "minLength": 1, "description": "Image file path (relative to workspace or absolute path inside workspace or /tmp)" },
                            "ttl_sec": { "type": "integer", "minimum": 30, "maximum": 1800, "description": format!("Optional link lifetime in seconds (30..1800, default: {default_ttl})") }
                        },
                        "required": ["path"]
                    },
                    "annotations": {
                        "title": "Read Local Image URL",
                        "readOnlyHint": true,
                        "destructiveHint": false,
                        "idempotentHint": false,
                        "openWorldHint": false
                    }
                },
                {
                    "name": "prepare_upload",
                    "title": "Prepare Binary File Upload URL",
                    "description": format!("Create a temporary single-use signed HTTPS upload URL (PUT/POST /upload/{{token}}) to push any binary file (PNG, ZIP, GLB, WAV, PDF, etc., max {upload_max_mb:.1} MB) into {workspace} or /tmp (and any UPLOAD_ALLOWED_DIRS). Upload via `curl -sS -X PUT -T <local_file> <url>`."),
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "path": { "type": "string", "minLength": 1, "description": "Destination file path (relative to workspace or absolute path inside workspace or /tmp)" },
                            "overwrite": { "type": "boolean", "description": "Whether to overwrite an existing file (default: true)" },
                            "ttl_sec": { "type": "integer", "minimum": 30, "maximum": 1800, "description": format!("Optional link lifetime in seconds (30..1800, default: {upload_ttl})") }
                        },
                        "required": ["path"]
                    },
                    "annotations": {
                        "title": "Prepare Binary File Upload URL",
                        "readOnlyHint": false,
                        "destructiveHint": true,
                        "idempotentHint": false,
                        "openWorldHint": false
                    }
                }
            ]
        }
    })
}

async fn handle_tools_call(
    app: &AppState,
    headers: &HeaderMap,
    req_id: Value,
    params: &Value,
) -> Value {
    let tool_name = params.get("name").and_then(Value::as_str).unwrap_or("");
    let arguments = params.get("arguments").cloned().unwrap_or(Value::Null);

    match tool_name {
        "bash" => call_bash_tool(app, req_id, &arguments).await,
        "read_image" => call_read_image_tool(app, headers, req_id, &arguments).await,
        "prepare_upload" => call_prepare_upload_tool(app, headers, req_id, &arguments).await,
        unknown => json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "error": { "code": -32602, "message": format!("Unknown tool: {unknown}") }
        }),
    }
}

async fn call_bash_tool(app: &AppState, req_id: Value, arguments: &Value) -> Value {
    let call_id = app.call_seq.fetch_add(1, Ordering::Relaxed) + 1;
    let started_at = Instant::now();
    let Some(command_text) = arguments.get("command").and_then(Value::as_str).filter(|s| !s.is_empty()) else {
        return tool_error_result(req_id, "Missing required string parameter: command");
    };
    let subdir = arguments.get("subdir").and_then(Value::as_str);

    let working_dir = match resolve_safe_workspace_dir(&app.config.workspace_dir, subdir) {
        Ok(dir) => dir,
        Err(err_msg) => {
            app.log_warn(&format!("✗ #{call_id} BLOCKED subdir={subdir:?}"));
            return tool_error_result(req_id, &err_msg);
        }
    };

    let rel_cwd = working_dir
        .strip_prefix(&app.config.workspace_dir)
        .ok()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| ".".to_string());
    app.log_info(&format!("▶ #{call_id} bash (cwd: {rel_cwd})\n  $ {command_text}"));

    let outcome = execute_workspace_bash(command_text, &working_dir, app.config.cmd_timeout_ms).await;
    let elapsed_ms = started_at.elapsed().as_millis();

    if outcome.is_error {
        let status_label = if outcome.timed_out {
            "TIMEOUT".to_string()
        } else {
            format!(
                "EXIT {}",
                outcome
                    .exit_code
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "unknown".to_string())
            )
        };
        app.log_warn(&format!("✗ #{call_id} {status_label} ({elapsed_ms}ms)"));
        return tool_error_result(req_id, &outcome.rendered_text);
    }

    app.log_ok(&format!(
        "✓ #{call_id} OK ({elapsed_ms}ms, {} chars)",
        outcome.rendered_text.len()
    ));
    json!({
        "jsonrpc": "2.0",
        "id": req_id,
        "result": {
            "content": [{ "type": "text", "text": outcome.rendered_text }]
        }
    })
}

async fn call_read_image_tool(
    app: &AppState,
    headers: &HeaderMap,
    req_id: Value,
    arguments: &Value,
) -> Value {
    let call_id = app.call_seq.fetch_add(1, Ordering::Relaxed) + 1;
    let started_at = Instant::now();
    let Some(image_path) = arguments.get("path").and_then(Value::as_str).filter(|s| !s.is_empty()) else {
        return tool_error_result(req_id, "Missing required string parameter: path");
    };
    let ttl_sec = arguments
        .get("ttl_sec")
        .and_then(Value::as_u64)
        .map(|v| v.clamp(30, 1800))
        .unwrap_or(app.config.image_url_ttl_sec);

    app.log_info(&format!("▶ #{call_id} read_image {image_path}"));

    match prepare_local_image(image_path, &app.image_config).await {
        Ok(prepared) => {
            let (token, _) = app.media_store.create(&prepared, ttl_sec);
            let origin = app
                .resolve_request_origin(headers)
                .unwrap_or_else(|| format!("http://127.0.0.1:{}", app.config.port));
            let signed_url = format!("{origin}/media/{token}");
            let elapsed_ms = started_at.elapsed().as_millis();
            let dims = match (prepared.width, prepared.height) {
                (Some(w), Some(h)) => format!("{w}x{h}, "),
                _ => String::new(),
            };
            let kb = (prepared.bytes as f64) / 1024.0;
            app.log_ok(&format!(
                "✓ #{call_id} OK ({elapsed_ms}ms, {dims}{kb:.1} KB, ttl={ttl_sec}s)"
            ));
            let text = format!(
                "URL: {signed_url}\nPath: {}\nInfo: {dims}{kb:.1} KB, {}\nExpires in: {ttl_sec}s",
                prepared.real_path.display(),
                prepared.mime_type
            );
            json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": { "content": [{ "type": "text", "text": text }] }
            })
        }
        Err(err_msg) => {
            let elapsed_ms = started_at.elapsed().as_millis();
            app.log_warn(&format!("✗ #{call_id} ERR ({elapsed_ms}ms) {err_msg}"));
            tool_error_result(req_id, &err_msg)
        }
    }
}


async fn call_prepare_upload_tool(
    app: &AppState,
    headers: &HeaderMap,
    req_id: Value,
    arguments: &Value,
) -> Value {
    let call_id = app.call_seq.fetch_add(1, Ordering::Relaxed) + 1;
    let started_at = Instant::now();
    let Some(dest_path) = arguments.get("path").and_then(Value::as_str).filter(|s| !s.is_empty()) else {
        return tool_error_result(req_id, "Missing required string parameter: path");
    };
    let overwrite = arguments
        .get("overwrite")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let ttl_sec = arguments
        .get("ttl_sec")
        .and_then(Value::as_u64)
        .map(|v| v.clamp(30, 1800))
        .unwrap_or(app.config.upload_url_ttl_sec);

    app.log_info(&format!("▶ #{call_id} prepare_upload {dest_path} (overwrite={overwrite})"));

    match prepare_upload_target(dest_path, overwrite, &app.upload_config).await {
        Ok(prepared) => {
            let (token, _) = app.upload_store.create(&prepared, ttl_sec);
            let origin = app
                .resolve_request_origin(headers)
                .unwrap_or_else(|| format!("http://127.0.0.1:{}", app.config.port));
            let signed_url = format!("{origin}/upload/{token}");
            let elapsed_ms = started_at.elapsed().as_millis();
            let max_mb = (prepared.max_bytes as f64) / (1024.0 * 1024.0);
            app.log_ok(&format!(
                "✓ #{call_id} OK ({elapsed_ms}ms, ttl={ttl_sec}s -> {})",
                prepared.target_path.display()
            ));
            let text = format!(
                "URL: {signed_url}
Method: PUT (or POST) with raw binary body
Path: {}
Max bytes: {} ({max_mb:.1} MB)
Overwrite: {overwrite}
Single-use: yes
Expires in: {ttl_sec}s
Example: curl -sS -X PUT -T /path/to/local.bin \"{signed_url}\"",
                prepared.target_path.display(),
                prepared.max_bytes
            );
            json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": { "content": [{ "type": "text", "text": text }] }
            })
        }
        Err(err_msg) => {
            let elapsed_ms = started_at.elapsed().as_millis();
            app.log_warn(&format!("✗ #{call_id} ERR ({elapsed_ms}ms) {err_msg}"));
            tool_error_result(req_id, &err_msg)
        }
    }
}

fn tool_error_result(req_id: Value, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": req_id,
        "result": {
            "isError": true,
            "content": [{ "type": "text", "text": message }]
        }
    })
}

fn apply_mcp_cors_headers(headers: &mut HeaderMap) {
    headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("POST, GET, DELETE, OPTIONS"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Authorization, Content-Type, Accept, Mcp-Session-Id, Mcp-Protocol-Version"),
    );
    headers.insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static("WWW-Authenticate, Mcp-Session-Id"),
    );
}
