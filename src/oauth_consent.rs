use std::sync::Arc;

use axum::extract::{Form, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use serde::Deserialize;
use url::Url;

use crate::AppState;
use crate::oauth_routes::{oauth_error, waiting_for_origin_response};
use crate::oauth_store::{
    AUTH_CODE_TTL_MS, CONSENT_COOKIE_NAME, CONSENT_TTL_MS, DEFAULT_SCOPES, MAX_CONSENT_ATTEMPTS,
    AuthCodeRecord, PendingConsent, constant_time_eq, current_unix_ms, generate_otp_code,
    normalize_otp_input, normalize_resource_url, random_urlsafe_token, redirect_uri_matches,
};

#[derive(Debug, Deserialize)]
pub struct AuthorizeQuery {
    pub client_id: Option<String>,
    pub redirect_uri: Option<String>,
    pub response_type: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub resource: Option<String>,
}

/// Render the local consent form and emit a terminal OTP when `OAUTH_PASSWORD` is unset.
pub async fn authorize_get(
    State(app): State<Arc<AppState>>,
    Query(query): Query<AuthorizeQuery>,
) -> Response {
    let Some(origin) = app.active_public_origin() else {
        return waiting_for_origin_response();
    };
    if query.response_type.as_deref() != Some("code") {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "unsupported_response_type",
            "Expected response_type=code",
        );
    }
    let Some(client_id) = query.client_id.as_deref().filter(|s| !s.is_empty()) else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", "Missing client_id");
    };
    let Some(client) = app.oauth_store.get_client(client_id) else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_client", "Unknown client_id");
    };
    let Some(redirect_uri) = query.redirect_uri.as_deref().filter(|s| !s.is_empty()) else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", "Missing redirect_uri");
    };
    if !client
        .redirect_uris
        .iter()
        .any(|registered| redirect_uri_matches(redirect_uri, registered))
    {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Unregistered redirect_uri",
        );
    }
    let Some(code_challenge) = query.code_challenge.as_deref().filter(|s| !s.is_empty()) else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Missing PKCE code_challenge",
        );
    };
    if query.code_challenge_method.as_deref().unwrap_or("S256") != "S256" {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Only PKCE S256 is supported",
        );
    }

    let expected_resource = normalize_resource_url(&format!("{origin}{}", app.mcp_path));
    if let Some(requested_resource) = query.resource.as_deref().filter(|s| !s.is_empty())
        && normalize_resource_url(requested_resource) != expected_resource
    {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_target", "resource mismatch");
    }

    let scopes: Vec<String> = query
        .scope
        .as_deref()
        .map(|s| s.split_whitespace().map(ToString::to_string).collect())
        .filter(|list: &Vec<String>| !list.is_empty())
        .unwrap_or_else(|| DEFAULT_SCOPES.iter().map(|s| (*s).to_string()).collect());

    let request_id = random_urlsafe_token(18);
    let csrf_token = random_urlsafe_token(24);
    let otp_code = if app.config.oauth_password.is_none() {
        let code = generate_otp_code();
        println!(
            "\n\x1b[33m┌──────────────────────────────────────────────────────────────┐\n│ OAuth Authorization Request — Terminal Approval Code         │\n│ Client : {:<52}│\n│ Code   : {:<52}│\n└──────────────────────────────────────────────────────────────┘\x1b[0m\n",
            client.client_name.as_deref().unwrap_or(&client.client_id),
            code
        );
        Some(code)
    } else {
        app.log_info(&format!(
            "• OAuth authorize requested by {} (awaiting OAUTH_PASSWORD consent)",
            client.client_name.as_deref().unwrap_or(&client.client_id)
        ));
        None
    };

    let pending = PendingConsent {
        request_id: request_id.clone(),
        csrf_token: csrf_token.clone(),
        otp_code,
        client: client.clone(),
        redirect_uri: redirect_uri.to_string(),
        code_challenge: code_challenge.to_string(),
        state_param: query.state,
        resolved_scopes: scopes,
        resolved_resource: expected_resource,
        expires_at_ms: current_unix_ms().saturating_add(CONSENT_TTL_MS),
        attempts: 0,
    };
    app.oauth_store.insert_pending_consent(pending);

    let client_label = escape_html(client.client_name.as_deref().unwrap_or(&client.client_id));
    let prompt_label = if app.config.oauth_password.is_some() {
        "OAuth Password"
    } else {
        "Terminal Approval Code (OTP)"
    };
    let html = render_consent_html(&request_id, &client_label, prompt_label, None);

    let mut headers = HeaderMap::new();
    // Bind consent submission to this browser via an HttpOnly SameSite=Lax CSRF cookie.
    let cookie_value = format!(
        "{CONSENT_COOKIE_NAME}={csrf_token}; HttpOnly; SameSite=Lax; Path=/oauth/consent; Max-Age=300"
    );
    if let Ok(val) = HeaderValue::from_str(&cookie_value) {
        headers.insert(header::SET_COOKIE, val);
    }
    (StatusCode::OK, headers, Html(html)).into_response()
}

#[derive(Debug, Deserialize)]
pub struct ConsentForm {
    pub request_id: String,
    pub decision: String,
    pub passcode: Option<String>,
}

/// Process approve/deny submission from the consent form and redirect with an authorization code.
pub async fn consent_post(
    State(app): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<ConsentForm>,
) -> Response {
    let Some(mut pending) = app.oauth_store.get_pending_consent(&form.request_id) else {
        return (
            StatusCode::BAD_REQUEST,
            Html("<h3>Authorization request expired.</h3>"),
        )
            .into_response();
    };

    let cookie_csrf = extract_cookie(&headers, CONSENT_COOKIE_NAME).unwrap_or_default();
    if !constant_time_eq(&cookie_csrf, &pending.csrf_token) {
        return (StatusCode::FORBIDDEN, Html("<h3>Invalid CSRF token.</h3>")).into_response();
    }

    if form.decision != "approve" {
        app.oauth_store.remove_pending_consent(&form.request_id);
        app.log_warn(&format!(
            "✗ OAuth authorization denied for {}",
            pending
                .client
                .client_name
                .as_deref()
                .unwrap_or(&pending.client.client_id)
        ));
        return redirect_with_params(
            &pending.redirect_uri,
            &[("error", "access_denied")],
            pending.state_param.as_deref(),
        );
    }

    let submitted = form.passcode.unwrap_or_default();
    let verified = match (&app.config.oauth_password, &pending.otp_code) {
        (Some(expected_pw), _) => constant_time_eq(submitted.trim(), expected_pw),
        (None, Some(expected_otp)) => constant_time_eq(
            &normalize_otp_input(&submitted),
            &normalize_otp_input(expected_otp),
        ),
        (None, None) => false,
    };

    if !verified {
        pending.attempts += 1;
        if pending.attempts >= MAX_CONSENT_ATTEMPTS {
            app.oauth_store.remove_pending_consent(&form.request_id);
            return (
                StatusCode::FORBIDDEN,
                Html("<h3>Too many failed attempts.</h3>"),
            )
                .into_response();
        }
        app.oauth_store.update_pending_consent(pending.clone());
        let client_label = escape_html(
            pending
                .client
                .client_name
                .as_deref()
                .unwrap_or(&pending.client.client_id),
        );
        let prompt_label = if app.config.oauth_password.is_some() {
            "OAuth Password"
        } else {
            "Terminal Approval Code (OTP)"
        };
        let html = render_consent_html(
            &pending.request_id,
            &client_label,
            prompt_label,
            Some("Invalid code or password. Try again."),
        );
        return (StatusCode::UNAUTHORIZED, Html(html)).into_response();
    }

    app.oauth_store.remove_pending_consent(&form.request_id);
    let auth_code = random_urlsafe_token(32);
    app.oauth_store.insert_auth_code(AuthCodeRecord {
        code: auth_code.clone(),
        client_id: pending.client.client_id.clone(),
        code_challenge: pending.code_challenge,
        redirect_uri: pending.redirect_uri.clone(),
        scopes: pending.resolved_scopes,
        resource: pending.resolved_resource,
        expires_at_ms: current_unix_ms().saturating_add(AUTH_CODE_TTL_MS),
    });

    app.log_ok(&format!(
        "✓ OAuth approved for {}",
        pending
            .client
            .client_name
            .as_deref()
            .unwrap_or(&pending.client.client_id)
    ));
    redirect_with_params(
        &pending.redirect_uri,
        &[("code", auth_code.as_str())],
        pending.state_param.as_deref(),
    )
}

fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        if let Some((key, value)) = part.split_once('=')
            && key.trim() == name
        {
            return Some(value.trim().to_string());
        }
    }
    None
}

fn redirect_with_params(base_uri: &str, pairs: &[(&str, &str)], state: Option<&str>) -> Response {
    let Ok(mut target) = Url::parse(base_uri) else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Malformed redirect_uri",
        );
    };
    {
        let mut query = target.query_pairs_mut();
        for (key, value) in pairs {
            query.append_pair(key, value);
        }
        if let Some(state_val) = state {
            query.append_pair("state", state_val);
        }
    }
    Redirect::to(target.as_str()).into_response()
}

fn render_consent_html(
    request_id: &str,
    client_label: &str,
    prompt_label: &str,
    error_message: Option<&str>,
) -> String {
    let err_html = error_message
        .map(|msg| format!("<p style=\"color:#f87171\">{}</p>", escape_html(msg)))
        .unwrap_or_default();
    format!(
        r#"<!doctype html><html><head><meta charset="utf-8"><title>Authorize mcp-bash-remote</title>
<style>body{{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;display:grid;place-items:center;min-height:100vh;margin:0}}
.card{{background:#1e293b;padding:24px;border-radius:12px;width:min(420px,92vw);box-shadow:0 12px 30px rgba(0,0,0,.35)}}
input{{width:100%;padding:10px;border-radius:8px;border:1px solid #475569;background:#0f172a;color:#f8fafc;box-sizing:border-box;margin:10px 0 16px}}
.row{{display:flex;gap:10px}}button{{flex:1;padding:10px;border:0;border-radius:8px;font-weight:600;cursor:pointer}}
.ok{{background:#22c55e;color:#052e16}}.no{{background:#334155;color:#e2e8f0}}</style></head>
<body><form class="card" method="post" action="/oauth/consent">
<h2>Authorize {client_label}</h2><p>Grant shell &amp; image access to <strong>mcp-bash-remote</strong>?</p>{err_html}
<input type="hidden" name="request_id" value="{request_id}"/>
<label>{prompt_label}</label><input type="password" name="passcode" autocomplete="off" autofocus required/>
<div class="row"><button class="ok" name="decision" value="approve" type="submit">Approve</button>
<button class="no" name="decision" value="deny" type="submit" formnovalidate>Deny</button></div></form></body></html>"#
    )
}

fn escape_html(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
