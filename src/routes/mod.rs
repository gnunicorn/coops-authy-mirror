//! Axum route handlers implementing the OIDC/OAuth2 endpoints.
//!
//! The [`router`] function assembles all routes into an axum `Router` with tracing middleware.
//!
//! ## Endpoints
//!
//! | Path | Handler | Purpose |
//! |------|---------|---------|
//! | `GET /.well-known/openid-configuration` | [`discovery::openid_configuration`] | OIDC discovery document |
//! | `GET /.well-known/jwks.json` | [`discovery::jwks`] | Public keys for token verification |
//! | `GET /authorize` | [`authorize::get_authorize`] | Show login form or SSO redirect |
//! | `POST /authorize` | [`authorize::post_authorize`] | Handle login, issue auth code |
//! | `POST /token` | [`token::token`] | Exchange auth code for tokens |
//! | `GET /userinfo` | [`userinfo::userinfo`] | Return user claims from access token |
//! | `GET /health` | (inline) | Health check for Docker/Coolify |

mod authorize;
mod discovery;
mod token;
mod userinfo;

use axum::Router;
use axum::routing::{get, post};
use tower_http::trace::TraceLayer;

use crate::state::AppState;

/// Build the axum router with all OIDC endpoints and tracing middleware.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(discovery::openid_configuration),
        )
        .route("/.well-known/jwks.json", get(discovery::jwks))
        .route(
            "/authorize",
            get(authorize::get_authorize).post(authorize::post_authorize),
        )
        .route("/token", post(token::token))
        .route(
            "/userinfo",
            get(userinfo::userinfo).post(userinfo::userinfo),
        )
        .route("/health", get(|| async { "ok" }))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}
