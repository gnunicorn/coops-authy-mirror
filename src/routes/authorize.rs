//! Authorization endpoint — the core of the OIDC flow.
//!
//! Handles both `GET /authorize` (show login form or SSO redirect) and
//! `POST /authorize` (process login, authenticate against coops.pt, issue auth code).
//!
//! ## Flow
//!
//! 1. OIDC client redirects user here with `response_type=code` and standard params.
//! 2. `GET` handler checks for an existing SSO session cookie:
//!    - Valid session → skip login, issue auth code, redirect back immediately.
//!    - No session → render login form with OIDC params as hidden fields.
//! 3. User submits credentials via `POST`.
//! 4. `POST` handler authenticates against coops.pt, fetches user profile,
//!    creates a signed auth code JWT, sets an SSO session cookie, and redirects
//!    back to the client with the code.

use axum::Form;
use axum::extract::{Query, State};
use axum::http::{StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use serde::Deserialize;

use crate::models::{AuthCodeClaims, SessionClaims, UpstreamClaims};
use crate::state::AppState;
use crate::upstream;

#[derive(Debug, Deserialize)]
pub struct AuthorizeParams {
    pub response_type: Option<String>,
    pub client_id: Option<String>,
    pub redirect_uri: Option<String>,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub nonce: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct LoginForm {
    pub email: String,
    pub password: String,
    pub response_type: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub nonce: Option<String>,
}

/// `GET /authorize` — entry point for the OIDC authorization code flow.
///
/// Validates the OIDC query parameters (`response_type`, `client_id`, `redirect_uri`),
/// then either issues an auth code immediately (if a valid SSO session cookie exists)
/// or renders the login form.
pub async fn get_authorize(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Query(params): Query<AuthorizeParams>,
) -> Response {
    let _client = match validate_authorize_params(&state, &params) {
        Err(resp) => return resp,
        Ok(client) => client,
    };

    // Check for existing SSO session cookie
    if let Some(session) = extract_session_from_cookie(&state, &headers) {
        // Valid session — skip login, issue auth code directly
        return issue_auth_code_and_redirect(&state, &session, &params);
    }

    let html = render_login_form(&params, None);
    Html(html).into_response()
}

/// `POST /authorize` — process the login form submission.
///
/// Authenticates the user against coops.pt (`POST /auth`), verifies the returned
/// JWT, fetches the full user profile (`GET /users/{id}`), then issues a signed
/// auth code and sets an SSO session cookie. On failure, re-renders the login
/// form with an error message.
pub async fn post_authorize(
    State(state): State<AppState>,
    Form(form): Form<LoginForm>,
) -> Response {
    let params = AuthorizeParams {
        response_type: Some(form.response_type.clone()),
        client_id: Some(form.client_id.clone()),
        redirect_uri: Some(form.redirect_uri.clone()),
        scope: form.scope.clone(),
        state: form.state.clone(),
        nonce: form.nonce.clone(),
    };

    tracing::debug!(?params, "authorizing");

    // Re-validate OIDC params
    let _client = match validate_authorize_params(&state, &params) {
        Err(resp) => return resp,
        Ok(client) => client,
    };

    // Authenticate against coops.pt
    let auth_result = match upstream::remote_login(
        &state.http_client,
        &state.config.coops_api_base_url,
        &form.email,
        &form.password,
    )
    .await
    {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!("upstream auth request failed: {e}");
            let html = render_login_form(&params, Some("Authentication service unavailable"));
            return Html(html).into_response();
        }
    };

    if !auth_result.success {
        let html = render_login_form(&params, Some("Invalid email or password"));
        return Html(html).into_response();
    }

    let access_token = auth_result.access_token.unwrap();

    // Verify upstream JWT and extract user info
    let upstream_claims: UpstreamClaims = match state.crypto.verify_upstream(&access_token) {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!("upstream JWT verification failed: {e}");
            let html = render_login_form(&params, Some("Authentication error, please try again"));
            return Html(html).into_response();
        }
    };

    let user_id = &upstream_claims.custom_user_info.id;

    // Fetch full user profile — also validates that COOPS_PT_API_KEY is correct
    let user_data = match upstream::get_user_details(
        &state.http_client,
        &state.config.coops_api_base_url,
        &state.config.coops_api_key,
        user_id,
    )
    .await
    {
        Ok(u) => u,
        Err(e) => {
            tracing::warn!("failed to fetch user profile for {user_id}: {e}");
            let html = render_login_form(&params, Some("Failed to fetch user profile"));
            return Html(html).into_response();
        }
    };

    let name = format!("{} {}", user_data.first_name, user_data.last_name);

    // Build session
    let now = chrono::Utc::now().timestamp();
    let session = SessionClaims {
        sub: user_data.id.clone(),
        email: user_data.email.clone(),
        name,
        role: upstream_claims.custom_user_info.role.clone(),
        exp: now + state.config.session_lifetime as i64,
        iat: now,
    };

    // Build auth code
    let auth_code_claims = AuthCodeClaims {
        sub: session.sub.clone(),
        email: session.email.clone(),
        name: session.name.clone(),
        role: session.role.clone(),
        client_id: form.client_id.clone(),
        redirect_uri: form.redirect_uri.clone(),
        nonce: form.nonce.clone(),
        exp: now + state.config.auth_code_lifetime as i64,
        iat: now,
    };

    let code = match state.crypto.sign(&auth_code_claims, "auth_code+jwt") {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!("failed to sign auth code: {e}");
            let html = render_login_form(&params, Some("Internal error, please try again"));
            return Html(html).into_response();
        }
    };

    // Sign session cookie
    let session_jwt = match state.crypto.sign(&session, "session+jwt") {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!("failed to sign session cookie: {e}");
            let html = render_login_form(&params, Some("Internal error, please try again"));
            return Html(html).into_response();
        }
    };

    let redirect_url = build_redirect_url(&form.redirect_uri, &code, form.state.as_deref());
    let cookie_header = build_session_cookie(&session_jwt, state.config.session_lifetime);

    (
        [(header::SET_COOKIE, cookie_header)],
        Redirect::to(&redirect_url),
    )
        .into_response()
}

/// Issue an auth code from an existing session and redirect.
fn issue_auth_code_and_redirect(
    state: &AppState,
    session: &SessionClaims,
    params: &AuthorizeParams,
) -> Response {
    let now = chrono::Utc::now().timestamp();
    let auth_code_claims = AuthCodeClaims {
        sub: session.sub.clone(),
        email: session.email.clone(),
        name: session.name.clone(),
        role: session.role.clone(),
        client_id: params.client_id.clone().unwrap_or_default(),
        redirect_uri: params.redirect_uri.clone().unwrap_or_default(),
        nonce: params.nonce.clone(),
        exp: now + state.config.auth_code_lifetime as i64,
        iat: now,
    };

    let code = match state.crypto.sign(&auth_code_claims, "auth_code+jwt") {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!("failed to sign auth code from session: {e}");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to generate auth code",
            )
                .into_response();
        }
    };

    let redirect_uri = params.redirect_uri.as_deref().unwrap_or("");
    let redirect_url = build_redirect_url(redirect_uri, &code, params.state.as_deref());
    Redirect::to(&redirect_url).into_response()
}

fn extract_session_from_cookie(
    state: &AppState,
    headers: &axum::http::HeaderMap,
) -> Option<SessionClaims> {
    let cookie_header = headers.get(header::COOKIE)?.to_str().ok()?;
    let session_value = cookie_header
        .split(';')
        .map(|c| c.trim())
        .find(|c| c.starts_with("__Host-session="))?
        .strip_prefix("__Host-session=")?;

    state
        .crypto
        .verify::<SessionClaims>(session_value, "session+jwt")
        .ok()
        .map(|td| td.claims)
}

fn build_redirect_url(redirect_uri: &str, code: &str, state: Option<&str>) -> String {
    let mut url = redirect_uri.to_string();
    url.push(if url.contains('?') { '&' } else { '?' });
    url.push_str(&format!("code={}", urlencoding::encode(code)));
    if let Some(st) = state {
        url.push_str(&format!("&state={}", urlencoding::encode(st)));
    }
    url
}

fn build_session_cookie(jwt: &str, max_age_secs: u64) -> String {
    format!("__Host-session={jwt}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age={max_age_secs}")
}

struct ValidatedClient<'a> {
    #[allow(dead_code)]
    config: &'a crate::config::ClientConfig,
}

fn validate_authorize_params<'a>(
    state: &'a AppState,
    params: &AuthorizeParams,
) -> Result<ValidatedClient<'a>, Response> {
    let response_type = params.response_type.as_deref().unwrap_or("");
    if response_type != "code" {
        return Err((
            StatusCode::BAD_REQUEST,
            "unsupported_response_type: only 'code' is supported",
        )
            .into_response());
    }

    let client_id = params.client_id.as_deref().unwrap_or("");
    let client = state.config.find_client(client_id).ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            format!("invalid_client: '{client_id}' unknown"),
        )
            .into_response()
    })?;

    let redirect_uri = params.redirect_uri.as_deref().unwrap_or("");
    if !client.redirect_uris.iter().any(|u| u == redirect_uri) {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("invalid_request: '{redirect_uri}' not registered"),
        )
            .into_response());
    }

    Ok(ValidatedClient { config: client })
}

// XSS safety contract for this template:
// - All dynamic values inserted into the HTML MUST pass through html_escape().
// - html_escape() handles & < > " ' which covers both element content and
//   double-quoted attribute contexts.
// - Hidden field values: user-controlled (from OIDC query params) — escaped.
// - Error messages: currently hardcoded strings, but escaped defensively.
// - If you add new dynamic content, it MUST be escaped. No raw interpolation.
fn render_login_form(params: &AuthorizeParams, error: Option<&str>) -> String {
    let error_html = error
        .map(|e| format!(r#"<div class="error">{}</div>"#, html_escape(e)))
        .unwrap_or_default();

    let hidden = |name: &str, value: &Option<String>| -> String {
        value
            .as_ref()
            .map(|v| {
                format!(
                    r#"<input type="hidden" name="{name}" value="{}" />"#,
                    html_escape(v)
                )
            })
            .unwrap_or_default()
    };

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Login</title>
  <style>
    body {{ font-family: system-ui, sans-serif; background: #f5f5f5; display: flex; justify-content: center; align-items: center; min-height: 100vh; margin: 0; }}
    .card {{ background: white; padding: 2rem; border-radius: 8px; box-shadow: 0 2px 8px rgba(0,0,0,0.1); width: 100%; max-width: 360px; }}
    h1 {{ margin: 0 0 1.5rem; font-size: 1.5rem; text-align: center; }}
    label {{ display: block; margin-bottom: 0.25rem; font-size: 0.875rem; font-weight: 500; }}
    input[type="email"], input[type="password"] {{ width: 100%; padding: 0.5rem; margin-bottom: 1rem; border: 1px solid #ddd; border-radius: 4px; box-sizing: border-box; font-size: 1rem; }}
    button {{ width: 100%; padding: 0.75rem; background: #2563eb; color: white; border: none; border-radius: 4px; font-size: 1rem; cursor: pointer; }}
    button:hover {{ background: #1d4ed8; }}
    .error {{ background: #fef2f2; color: #dc2626; padding: 0.75rem; border-radius: 4px; margin-bottom: 1rem; font-size: 0.875rem; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>Login</h1>
    {error_html}
    <form method="post" action="/authorize">
      {rt}
      {cid}
      {ruri}
      {scope}
      {st}
      {nonce}
      <label for="email">Email</label>
      <input type="email" id="email" name="email" required autofocus />
      <label for="password">Password</label>
      <input type="password" id="password" name="password" required />
      <button type="submit">Sign in</button>
    </form>
  </div>
</body>
</html>"#,
        rt = hidden("response_type", &params.response_type),
        cid = hidden("client_id", &params.client_id),
        ruri = hidden("redirect_uri", &params.redirect_uri),
        scope = hidden("scope", &params.scope),
        st = hidden("state", &params.state),
        nonce = hidden("nonce", &params.nonce),
    )
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}
