//! Data structures for JWT claims, session payloads, and upstream API responses.
//!
//! Each struct maps to a specific token type or API response. The JWT structs are
//! serialized/deserialized with `serde` and signed/verified via [`crate::crypto::CryptoKeys`].

use serde::{Deserialize, Serialize};

/// Authorization code payload, issued after successful login.
///
/// Signed as a JWT with `typ: "auth_code+jwt"`. Short-lived (~60s). Contains all
/// user info needed to mint id_tokens and access_tokens at the `/token` endpoint,
/// so the token exchange requires no further upstream calls.
#[derive(Debug, Serialize, Deserialize)]
pub struct AuthCodeClaims {
    pub sub: String,
    pub email: String,
    pub name: String,
    pub role: String,
    pub client_id: String,
    pub redirect_uri: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    pub exp: i64,
    pub iat: i64,
}

/// Standard OIDC ID token claims, returned from `POST /token`.
///
/// Signed with `typ: "jwt"`. Verified by OIDC clients using our JWKS endpoint.
#[derive(Debug, Serialize, Deserialize)]
pub struct IdTokenClaims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub exp: i64,
    pub iat: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    pub email: String,
    pub name: String,
    pub preferred_username: String,
}

/// Access token claims, also returned from `POST /token`.
///
/// Signed with `typ: "at+jwt"`. Contains user info so that `GET /userinfo` can be
/// served without any upstream API call — the claims are read directly from the token.
#[derive(Debug, Serialize, Deserialize)]
pub struct AccessTokenClaims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub exp: i64,
    pub iat: i64,
    pub email: String,
    pub name: String,
    pub preferred_username: String,
}

/// SSO session cookie payload, set after successful login.
///
/// Signed with `typ: "session+jwt"` and stored in an HttpOnly/Secure cookie.
/// When a user visits `/authorize` with a valid session cookie, the login form
/// is skipped and an auth code is issued immediately.
#[derive(Debug, Serialize, Deserialize)]
pub struct SessionClaims {
    pub sub: String,
    pub email: String,
    pub name: String,
    pub role: String,
    pub exp: i64,
    pub iat: i64,
}

/// Response body from `POST {coops_api_base_url}/auth`.
#[derive(Debug, Deserialize)]
pub struct UpstreamAuthResponse {
    pub access: String,
    pub refresh: String,
}

/// JWT claims inside a coops.pt access token (RS256-signed).
///
/// The custom claim structure nests user info under `CustomUserInfo`.
#[derive(Debug, Deserialize, Serialize)]
pub struct UpstreamClaims {
    #[serde(rename = "CustomUserInfo")]
    pub custom_user_info: CustomUserInfo,
    pub exp: i64,
    pub iat: i64,
    pub iss: String,
}

/// User info embedded in the coops.pt JWT under `CustomUserInfo`.
#[derive(Debug, Deserialize, Serialize)]
pub struct CustomUserInfo {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(rename = "Name")]
    pub name: String,
    #[serde(rename = "Role")]
    pub role: String,
}

/// Wrapper for the `GET /users/{id}` response from coops.pt.
#[derive(Debug, Deserialize)]
pub struct UpstreamUserResponse {
    pub data: UpstreamUserData,
}

/// User profile data from `GET /users/{id}`.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct UpstreamUserData {
    #[serde(rename = "_id")]
    pub id: String,
    pub email: String,
    #[serde(rename = "firstName")]
    pub first_name: String,
    #[serde(rename = "lastName")]
    pub last_name: String,
    #[serde(rename = "type")]
    pub user_type: String,
    #[serde(rename = "memberId")]
    pub member_id: Option<String>,
}
