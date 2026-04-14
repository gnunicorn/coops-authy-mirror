//! OIDC discovery and JWKS endpoints.
//!
//! These are the entry points for OIDC clients: they fetch the discovery document
//! to learn about our endpoints, then fetch the JWKS to get our public key for
//! verifying id_tokens. Both responses are cacheable.

use axum::Json;
use axum::extract::State;
use axum::http::header;
use axum::response::IntoResponse;

use crate::state::AppState;

/// `GET /.well-known/openid-configuration`
///
/// Returns the OIDC discovery document. All endpoint URLs are derived from
/// the `OIDC_ISSUER_URL` config value.
pub async fn openid_configuration(State(state): State<AppState>) -> impl IntoResponse {
    let issuer = &state.config.issuer_url;

    let doc = serde_json::json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "userinfo_endpoint": format!("{issuer}/userinfo"),
        "jwks_uri": format!("{issuer}/.well-known/jwks.json"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "scopes_supported": ["openid", "profile", "email"],
        "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic"],
        "claims_supported": [
            "sub", "iss", "aud", "exp", "iat",
            "name", "email", "preferred_username"
        ],
    });

    ([(header::CACHE_CONTROL, "public, max-age=3600")], Json(doc))
}

/// `GET /.well-known/jwks.json`
///
/// Returns our RSA public key in JWKS format. OIDC clients use this to verify
/// the signature on id_tokens. Pre-computed at startup in [`crate::crypto::CryptoKeys`].
pub async fn jwks(State(state): State<AppState>) -> impl IntoResponse {
    (
        [(header::CACHE_CONTROL, "public, max-age=3600")],
        Json(state.crypto.jwks.clone()),
    )
}
