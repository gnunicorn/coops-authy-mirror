//! Token endpoint — exchanges authorization codes for OIDC tokens.
//!
//! `POST /token` accepts an authorization code (from the `/authorize` redirect),
//! validates it, and returns an id_token + access_token. No upstream API call is
//! needed here because the auth code JWT already contains all user claims.
//!
//! Supports both `client_secret_post` (credentials in the form body) and
//! `client_secret_basic` (HTTP Basic auth header) for client authentication.

use axum::Form;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use base64::Engine;
use serde::{Deserialize, Serialize};

use crate::models::AuthCodeClaims;
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct TokenRequest {
    pub grant_type: Option<String>,
    pub code: Option<String>,
    pub redirect_uri: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: u64,
    pub id_token: String,
}

#[derive(Debug, Serialize)]
struct OAuthError {
    error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_description: Option<String>,
}

fn oauth_error(status: StatusCode, error: &str, desc: &str) -> impl IntoResponse {
    (
        status,
        axum::Json(OAuthError {
            error: error.to_string(),
            error_description: Some(desc.to_string()),
        }),
    )
}

/// `POST /token` — exchange an authorization code for id_token + access_token.
///
/// Validates the client credentials, verifies the auth code JWT (signature, expiry,
/// `typ` header, client_id match, redirect_uri match), then signs and returns
/// fresh id_token and access_token JWTs.
pub async fn token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<TokenRequest>,
) -> impl IntoResponse {
    // Check grant_type
    if form.grant_type.as_deref() != Some("authorization_code") {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "only authorization_code is supported",
        )
        .into_response();
    }

    // Authenticate client (Basic auth header or form body)
    let (client_id, client_secret) = extract_client_credentials(&headers, &form);

    let client_id = match client_id {
        Some(id) => id,
        None => {
            return oauth_error(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                "missing client_id",
            )
            .into_response();
        }
    };

    let client = match state.config.find_client(&client_id) {
        Some(c) => c,
        None => {
            return oauth_error(StatusCode::UNAUTHORIZED, "invalid_client", "unknown client")
                .into_response();
        }
    };

    let client_secret = client_secret.unwrap_or_default();
    if client.client_secret != client_secret {
        return oauth_error(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "invalid client_secret",
        )
        .into_response();
    }

    // Decode and verify auth code
    let code = match form.code.as_deref() {
        Some(c) => c,
        None => {
            return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", "missing code")
                .into_response();
        }
    };

    let auth_code: AuthCodeClaims = match state.crypto.verify(code, "auth_code+jwt") {
        Ok(td) => td.claims,
        Err(e) => {
            tracing::warn!("auth code verification failed: {e}");
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                "invalid or expired authorization code",
            )
            .into_response();
        }
    };

    // Verify client_id and redirect_uri match
    if auth_code.client_id != client_id {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "client_id mismatch",
        )
        .into_response();
    }

    if let Some(ref redirect_uri) = form.redirect_uri {
        if auth_code.redirect_uri != *redirect_uri {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                "redirect_uri mismatch",
            )
            .into_response();
        }
    }

    // Build ID token
    let now = chrono::Utc::now().timestamp();

    let id_token_claims = crate::models::IdTokenClaims {
        iss: state.config.issuer_url.clone(),
        sub: auth_code.sub.clone(),
        aud: client_id.clone(),
        exp: now + state.config.id_token_lifetime as i64,
        iat: now,
        nonce: auth_code.nonce.clone(),
        email: auth_code.email.clone(),
        name: auth_code.name.clone(),
        preferred_username: auth_code.email.clone(),
    };

    let id_token = match state.crypto.sign(&id_token_claims, "jwt") {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!("failed to sign id_token: {e}");
            return oauth_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "failed to sign id_token",
            )
            .into_response();
        }
    };

    // Build access token (same claims for /userinfo)
    let access_token_claims = crate::models::AccessTokenClaims {
        iss: state.config.issuer_url.clone(),
        sub: auth_code.sub.clone(),
        aud: client_id,
        exp: now + state.config.id_token_lifetime as i64,
        iat: now,
        email: auth_code.email.clone(),
        name: auth_code.name,
        preferred_username: auth_code.email,
    };

    let access_token = match state.crypto.sign(&access_token_claims, "at+jwt") {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!("failed to sign access_token: {e}");
            return oauth_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "failed to sign access_token",
            )
            .into_response();
        }
    };

    axum::Json(TokenResponse {
        access_token,
        token_type: "Bearer".into(),
        expires_in: state.config.id_token_lifetime,
        id_token,
    })
    .into_response()
}

fn extract_client_credentials(
    headers: &HeaderMap,
    form: &TokenRequest,
) -> (Option<String>, Option<String>) {
    // Try Basic auth header first
    if let Some(auth) = headers.get("authorization") {
        if let Ok(auth_str) = auth.to_str() {
            if let Some(encoded) = auth_str.strip_prefix("Basic ") {
                if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(encoded) {
                    if let Ok(decoded_str) = String::from_utf8(decoded) {
                        if let Some((id, secret)) = decoded_str.split_once(':') {
                            return (Some(id.to_string()), Some(secret.to_string()));
                        }
                    }
                }
            }
        }
    }

    // Fall back to form body
    (form.client_id.clone(), form.client_secret.clone())
}
