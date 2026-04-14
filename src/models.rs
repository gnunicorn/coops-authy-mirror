use serde::{Deserialize, Serialize};

/// Authorization code payload (signed JWT, typ="auth_code+jwt")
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

/// OIDC ID token claims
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

/// Access token claims (contains user info for /userinfo endpoint)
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

/// SSO session cookie payload (signed JWT, typ="session+jwt")
#[derive(Debug, Serialize, Deserialize)]
pub struct SessionClaims {
    pub sub: String,
    pub email: String,
    pub name: String,
    pub role: String,
    pub exp: i64,
    pub iat: i64,
}

/// Response from coops.pt POST /auth
#[derive(Debug, Deserialize)]
pub struct UpstreamAuthResponse {
    pub access: String,
    pub refresh: String,
}

/// JWT claims from coops.pt access token
#[derive(Debug, Deserialize, Serialize)]
pub struct UpstreamClaims {
    #[serde(rename = "CustomUserInfo")]
    pub custom_user_info: CustomUserInfo,
    pub exp: i64,
    pub iat: i64,
    pub iss: String,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct CustomUserInfo {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(rename = "Name")]
    pub name: String,
    #[serde(rename = "Role")]
    pub role: String,
}

/// Response from coops.pt GET /users/{id}
#[derive(Debug, Deserialize)]
pub struct UpstreamUserResponse {
    pub data: UpstreamUserData,
}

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
