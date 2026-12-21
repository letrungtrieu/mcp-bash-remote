use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::{Form, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Map, Value, json};

use crate::AppState;
use crate::oauth_store::{
    DEFAULT_SCOPES, MAX_DCR_REDIRECT_URIS, OAuthClientRecord, StoredAccessToken,
    StoredRefreshToken, constant_time_eq, current_unix_sec, is_allowed_redirect_uri,
    normalize_resource_url, random_urlsafe_token, verify_pkce_s256,
};

/// RFC 9728 Protected Resource Metadata served at both root and resource-path suffixed URLs.
pub async fn protected_resource_metadata(
    State(app): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    let Some(origin) = app.resolve_request_origin(&headers) else {
        return waiting_for_origin_response();
    };
    let resource_url = format!("{origin}{}", app.mcp_path);
    let body = json!({
        "resource": resource_url,
        "authorization_servers": [origin],
        "scopes_supported": DEFAULT_SCOPES,
        "bearer_methods_supported": ["header"],
        "resource_name": "mcp-bash-remote"
    });
    cors_json(StatusCode::OK, body)
}

/// RFC 8414 OAuth 2.1 Authorization Server Metadata consumed by Gemini Web / MCP clients.
pub async fn authorization_server_metadata(
    State(app): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    let Some(origin) = app.resolve_request_origin(&headers) else {
        return waiting_for_origin_response();
    };
    let body = json!({
        "issuer": origin,
        "authorization_endpoint": format!("{origin}/authorize"),
        "token_endpoint": format!("{origin}/token"),
        "registration_endpoint": format!("{origin}/register"),
        "revocation_endpoint": format!("{origin}/revoke"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic", "none"],
        "scopes_supported": DEFAULT_SCOPES
    });
    cors_json(StatusCode::OK, body)
}

/// RFC 7591 Dynamic Client Registration validating redirect URIs against our allowlist.
pub async fn register_client(
    State(app): State<Arc<AppState>>,
    Json(payload): Json<Map<String, Value>>,
) -> Response {
    let redirect_uris: Vec<String> = payload
        .get("redirect_uris")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();

    if redirect_uris.is_empty() || redirect_uris.len() > MAX_DCR_REDIRECT_URIS {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            "redirect_uris must contain between 1 and 32 entries",
        );
    }

    for uri in &redirect_uris {
        if !is_allowed_redirect_uri(uri, &app.config.oauth_allowed_redirect_origins) {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_client_metadata",
                &format!("Redirect URI is not permitted: {uri}"),
            );
        }
    }

    let auth_method = payload
        .get("token_endpoint_auth_method")
        .and_then(Value::as_str)
        .unwrap_or("client_secret_post")
        .to_string();
    let is_public = auth_method == "none";

    let client_id = random_urlsafe_token(18);
    // Non-expiring client secrets prevent persistent Connected Apps links from breaking later.
    let client_secret = if is_public {
        None
    } else {
        Some(random_urlsafe_token(32))
    };
    let issued_at = current_unix_sec();
    let client_name = payload
        .get("client_name")
        .and_then(Value::as_str)
        .map(ToString::to_string);

    let client = OAuthClientRecord {
        client_id: client_id.clone(),
        client_secret: client_secret.clone(),
        client_id_issued_at: Some(issued_at),
        client_secret_expires_at: client_secret.as_ref().map(|_| 0),
        redirect_uris: redirect_uris.clone(),
        client_name: client_name.clone(),
        token_endpoint_auth_method: Some(auth_method),
        grant_types: Some(vec![
            "authorization_code".to_string(),
            "refresh_token".to_string(),
        ]),
        response_types: Some(vec!["code".to_string()]),
        extra: Map::new(),
    };

    app.oauth_store.save_client(client.clone());
    app.log_info(&format!(
        "• OAuth DCR registered client {} ({client_id}) with {} redirect_uri(s)",
        client_name.as_deref().unwrap_or("unnamed"),
        redirect_uris.len()
    ));

    cors_json(
        StatusCode::CREATED,
        serde_json::to_value(&client).unwrap_or_default(),
    )
}

/// Token endpoint handling `authorization_code` (PKCE S256) and `refresh_token` grants.
pub async fn token_post(
    State(app): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(params): Form<HashMap<String, String>>,
) -> Response {
    let Some(origin) = app.resolve_request_origin(&headers) else {
        return waiting_for_origin_response();
    };
    let (client_id, client_secret) = extract_client_credentials(&headers, &params);
    let Some(client_id) = client_id else {
        return oauth_error(StatusCode::UNAUTHORIZED, "invalid_client", "Missing client_id");
    };
    let Some(client) = app.oauth_store.get_client(&client_id) else {
        return oauth_error(StatusCode::UNAUTHORIZED, "invalid_client", "Unknown client_id");
    };
    if let Some(expected_secret) = &client.client_secret {
        let provided = client_secret.unwrap_or_default();
        if !constant_time_eq(&provided, expected_secret) {
            return oauth_error(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                "Invalid client_secret",
            );
        }
    }

    let grant_type = params.get("grant_type").map(String::as_str).unwrap_or("");
    let expected_resource = normalize_resource_url(&format!("{origin}{}", app.mcp_path));

    match grant_type {
        "authorization_code" => handle_auth_code_grant(&app, &client, &params),
        "refresh_token" => handle_refresh_grant(&app, &client, &params, expected_resource),
        _ => oauth_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "Unsupported grant_type",
        ),
    }
}

fn handle_auth_code_grant(
    app: &AppState,
    client: &OAuthClientRecord,
    params: &HashMap<String, String>,
) -> Response {
    let code = params.get("code").map(String::as_str).unwrap_or("");
    let verifier = params.get("code_verifier").map(String::as_str).unwrap_or("");
    let redirect_uri = params.get("redirect_uri").map(String::as_str).unwrap_or("");
    let Some(code_rec) = app.oauth_store.take_auth_code(code) else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "Invalid or expired code",
        );
    };
    if code_rec.client_id != client.client_id {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", "client_id mismatch");
    }
    if !redirect_uri.is_empty() && code_rec.redirect_uri != redirect_uri {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "redirect_uri mismatch",
        );
    }
    if !verify_pkce_s256(verifier, &code_rec.code_challenge) {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "PKCE verification failed",
        );
    }

    let now_sec = current_unix_sec();
    let refresh_token = random_urlsafe_token(32);
    let access_token = random_urlsafe_token(32);
    app.oauth_store.save_refresh_token(StoredRefreshToken {
        token: refresh_token.clone(),
        client_id: client.client_id.clone(),
        scopes: code_rec.scopes.clone(),
        resource: code_rec.resource.clone(),
        expires_at: now_sec + app.config.oauth_refresh_token_ttl_sec,
    });
    app.oauth_store.save_access_token(StoredAccessToken {
        token: access_token.clone(),
        client_id: client.client_id.clone(),
        scopes: code_rec.scopes.clone(),
        resource: code_rec.resource,
        expires_at: now_sec + app.config.oauth_access_token_ttl_sec,
        refresh_token: Some(refresh_token.clone()),
    });
    app.log_ok(&format!(
        "✓ OAuth issued tokens for {} (access TTL {}s)",
        client.client_name.as_deref().unwrap_or(&client.client_id),
        app.config.oauth_access_token_ttl_sec
    ));
    cors_json(
        StatusCode::OK,
        json!({
            "access_token": access_token,
            "token_type": "bearer",
            "expires_in": app.config.oauth_access_token_ttl_sec,
            "refresh_token": refresh_token,
            "scope": code_rec.scopes.join(" ")
        }),
    )
}

fn handle_refresh_grant(
    app: &AppState,
    client: &OAuthClientRecord,
    params: &HashMap<String, String>,
    expected_resource: String,
) -> Response {
    app.oauth_store.prune_expired();
    let refresh_token = params.get("refresh_token").map(String::as_str).unwrap_or("");
    let Some(existing) = app.oauth_store.get_refresh_token(refresh_token) else {
        app.log_warn(&format!(
            "✗ OAuth refresh failed: token not found (client={})",
            client.client_id
        ));
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", "Invalid refresh token");
    };
    let now_sec = current_unix_sec();
    if existing.expires_at <= now_sec || existing.client_id != client.client_id {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "Expired or mismatched refresh token",
        );
    }
    if let Some(requested_resource) = params.get("resource").filter(|s| !s.is_empty())
        && normalize_resource_url(requested_resource) != existing.resource
    {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_target", "resource mismatch");
    }

    // Preserve the same refresh token and extend expiry per Google Connected Apps persistent linking guidance.
    app.oauth_store.save_refresh_token(StoredRefreshToken {
        expires_at: now_sec + app.config.oauth_refresh_token_ttl_sec,
        ..existing.clone()
    });
    let new_access_token = random_urlsafe_token(32);
    app.oauth_store.save_access_token(StoredAccessToken {
        token: new_access_token.clone(),
        client_id: client.client_id.clone(),
        scopes: existing.scopes.clone(),
        resource: expected_resource,
        expires_at: now_sec + app.config.oauth_access_token_ttl_sec,
        refresh_token: Some(existing.token.clone()),
    });
    app.log_ok(&format!(
        "✓ OAuth refreshed access token for {} (access TTL {}s)",
        client.client_name.as_deref().unwrap_or(&client.client_id),
        app.config.oauth_access_token_ttl_sec
    ));
    cors_json(
        StatusCode::OK,
        json!({
            "access_token": new_access_token,
            "token_type": "bearer",
            "expires_in": app.config.oauth_access_token_ttl_sec,
            "refresh_token": existing.token,
            "scope": existing.scopes.join(" ")
        }),
    )
}

/// RFC 7009 token revocation endpoint.
pub async fn revoke_post(
    State(app): State<Arc<AppState>>,
    Form(params): Form<HashMap<String, String>>,
) -> Response {
    if let Some(token) = params.get("token").filter(|s| !s.is_empty()) {
        app.oauth_store.revoke_token(token);
        app.log_info("• OAuth revoked token");
    }
    StatusCode::OK.into_response()
}

/// Verify `Authorization: Bearer <token>` against the persistent OAuth store with grace window.
pub fn verify_bearer_auth(app: &AppState, headers: &HeaderMap) -> Result<(), Response> {
    let Some(origin) = app.resolve_request_origin(headers) else {
        return Err(waiting_for_origin_response());
    };
    let resource_metadata_url = format!(
        "{origin}/.well-known/oauth-protected-resource{}",
        app.mcp_path
    );

    let bearer_token = headers
        .get(header::AUTHORIZATION)
        .and_then(|val| val.to_str().ok())
        .and_then(|raw| raw.strip_prefix("Bearer ").or_else(|| raw.strip_prefix("bearer ")))
        .map(str::trim)
        .filter(|tok| !tok.is_empty());

    let Some(token) = bearer_token else {
        return Err(unauthorized_bearer_response(
            &resource_metadata_url,
            "Missing Bearer access token",
        ));
    };

    let Some(record) = app.oauth_store.get_access_token(token) else {
        app.log_warn("✗ OAuth bearer rejected: unknown or revoked access token");
        return Err(unauthorized_bearer_response(
            &resource_metadata_url,
            "Invalid or revoked access token",
        ));
    };

    let now_sec = current_unix_sec();
    let effective_expiry = record
        .expires_at
        .saturating_add(app.config.oauth_access_token_grace_sec);
    if effective_expiry <= now_sec {
        app.log_warn(&format!(
            "✗ OAuth bearer rejected: access token expired {}s ago (client={})",
            now_sec.saturating_sub(record.expires_at),
            record.client_id
        ));
        app.oauth_store.prune_expired();
        return Err(unauthorized_bearer_response(
            &resource_metadata_url,
            "Access token expired",
        ));
    }

    Ok(())
}

fn unauthorized_bearer_response(resource_metadata_url: &str, description: &str) -> Response {
    let mut headers = HeaderMap::new();
    let www_auth = format!(
        "Bearer error=\"invalid_token\", error_description=\"{description}\", resource_metadata=\"{resource_metadata_url}\""
    );
    if let Ok(val) = HeaderValue::from_str(&www_auth) {
        headers.insert(header::WWW_AUTHENTICATE, val);
    }
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static("WWW-Authenticate, Mcp-Session-Id"),
    );
    (
        StatusCode::UNAUTHORIZED,
        headers,
        Json(json!({ "error": "invalid_token", "error_description": description })),
    )
        .into_response()
}

fn extract_client_credentials(
    headers: &HeaderMap,
    params: &HashMap<String, String>,
) -> (Option<String>, Option<String>) {
    if let Some(raw_basic) = headers
        .get(header::AUTHORIZATION)
        .and_then(|val| val.to_str().ok())
        .and_then(|raw| raw.strip_prefix("Basic ").or_else(|| raw.strip_prefix("basic ")))
        && let Ok(decoded_bytes) = STANDARD.decode(raw_basic.trim())
        && let Ok(decoded) = String::from_utf8(decoded_bytes)
        && let Some((id, secret)) = decoded.split_once(':')
    {
        return (Some(id.to_string()), Some(secret.to_string()));
    }
    (
        params.get("client_id").cloned(),
        params.get("client_secret").cloned(),
    )
}

pub fn waiting_for_origin_response() -> Response {
    oauth_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "temporarily_unavailable",
        "Server is waiting for Tailscale Funnel public origin.",
    )
}

pub fn oauth_error(status: StatusCode, code: &str, description: &str) -> Response {
    cors_json(
        status,
        json!({ "error": code, "error_description": description }),
    )
}

fn cors_json(status: StatusCode, body: Value) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    (status, headers, Json(body)).into_response()
}
