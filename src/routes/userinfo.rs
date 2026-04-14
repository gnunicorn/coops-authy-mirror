use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use serde::Serialize;

use crate::models::AccessTokenClaims;
use crate::state::AppState;

#[derive(Debug, Serialize)]
pub struct UserinfoResponse {
    pub sub: String,
    pub email: String,
    pub name: String,
    pub preferred_username: String,
}

pub async fn userinfo(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let token = match extract_bearer_token(&headers) {
        Some(t) => t,
        None => {
            return (
                StatusCode::UNAUTHORIZED,
                "missing or invalid Authorization header",
            )
                .into_response();
        }
    };

    let claims: AccessTokenClaims = match state.crypto.verify(token, "at+jwt") {
        Ok(td) => td.claims,
        Err(e) => {
            tracing::warn!("access token verification failed: {e}");
            return (StatusCode::UNAUTHORIZED, "invalid or expired access token").into_response();
        }
    };

    Json(UserinfoResponse {
        sub: claims.sub,
        email: claims.email,
        name: claims.name,
        preferred_username: claims.preferred_username,
    })
    .into_response()
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("authorization")?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}
