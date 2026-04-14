//! HTTP client for the coops.pt API.
//!
//! Two operations:
//! - [`remote_login`]: authenticates a user via `POST /auth` (email + password → JWT)
//! - [`get_user_details`]: fetches the full user profile via `GET /users/{id}`
//!
//! The login request intentionally omits `Content-Type: application/json` to match
//! the behavior of the existing Python implementation (`requests.post(data=json.dumps(...))`).

use reqwest::Client;
use serde_json::json;

use crate::error::AppError;
use crate::models::{UpstreamAuthResponse, UpstreamUserData, UpstreamUserResponse};

/// Result of an authentication attempt against coops.pt.
#[derive(Debug, PartialEq)]
pub struct AuthResult {
    pub success: bool,
    pub access_token: Option<String>,
    pub refresh_token: Option<String>,
}

/// Authenticate a user by forwarding credentials to `POST {base_url}/auth`.
///
/// Returns the access and refresh JWTs on success. On non-200 responses,
/// returns `success: false` without an error (invalid credentials are not errors).
pub async fn remote_login(
    client: &Client,
    base_url: &str,
    email: &str,
    password: &str,
) -> Result<AuthResult, AppError> {
    let url = format!("{}/auth", base_url.trim_end_matches('/'));

    // Match the Python implementation which uses `data=json.dumps(data)` —
    // this sends a JSON body but without the Content-Type: application/json header.
    let body = serde_json::to_string(&json!({
        "email": email,
        "password": password,
    }))
    .unwrap();

    let response = client
        .post(&url)
        .header("Accept", "application/json")
        .body(body)
        .send()
        .await?;

    if response.status() != reqwest::StatusCode::OK {
        return Ok(AuthResult {
            success: false,
            access_token: None,
            refresh_token: None,
        });
    }

    let auth_response: UpstreamAuthResponse = response.json().await?;

    Ok(AuthResult {
        success: true,
        access_token: Some(auth_response.access),
        refresh_token: Some(auth_response.refresh),
    })
}

/// Fetch a user's full profile from `GET {base_url}/users/{user_id}`.
///
/// Requires the `Api-Secret` header (the `COOPS_PT_API_KEY` env var).
/// Returns an error on non-200 responses.
pub async fn get_user_details(
    client: &Client,
    base_url: &str,
    api_key: &str,
    user_id: &str,
) -> Result<UpstreamUserData, AppError> {
    let url = format!("{}/users/{}", base_url.trim_end_matches('/'), user_id);

    let response = client
        .get(&url)
        .header("Api-Secret", api_key)
        .send()
        .await?;

    if response.status() != reqwest::StatusCode::OK {
        return Err(AppError::UpstreamResponseError(format!(
            "GET /users/{} returned {}",
            user_id,
            response.status()
        )));
    }

    let user_response: UpstreamUserResponse = response.json().await?;
    Ok(user_response.data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{body_string_contains, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn remote_login_request_fails_returns_failure() {
        let mock_server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/auth"))
            .and(body_string_contains("test_email"))
            .and(body_string_contains("test_password"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&mock_server)
            .await;

        let client = Client::new();
        let result = remote_login(&client, &mock_server.uri(), "test_email", "test_password")
            .await
            .unwrap();

        assert_eq!(
            result,
            AuthResult {
                success: false,
                access_token: None,
                refresh_token: None,
            }
        );
    }

    #[tokio::test]
    async fn remote_login_request_succeeds_returns_tokens() {
        let mock_server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/auth"))
            .and(body_string_contains("test_email"))
            .and(body_string_contains("test_password"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "access": "encoded_access_token",
                "refresh": "encoded_refresh_token",
            })))
            .mount(&mock_server)
            .await;

        let client = Client::new();
        let result = remote_login(&client, &mock_server.uri(), "test_email", "test_password")
            .await
            .unwrap();

        assert_eq!(
            result,
            AuthResult {
                success: true,
                access_token: Some("encoded_access_token".to_string()),
                refresh_token: Some("encoded_refresh_token".to_string()),
            }
        );
    }

    #[tokio::test]
    async fn get_user_details_success() {
        let mock_server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/users/user-123"))
            .and(header("Api-Secret", "test_api_key"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": {
                    "_id": "user-123",
                    "email": "user@example.com",
                    "firstName": "John",
                    "lastName": "Doe",
                    "type": "member",
                    "memberId": "member-456"
                }
            })))
            .mount(&mock_server)
            .await;

        let client = Client::new();
        let user = get_user_details(&client, &mock_server.uri(), "test_api_key", "user-123")
            .await
            .unwrap();

        assert_eq!(user.id, "user-123");
        assert_eq!(user.email, "user@example.com");
        assert_eq!(user.first_name, "John");
        assert_eq!(user.last_name, "Doe");
        assert_eq!(user.user_type, "member");
        assert_eq!(user.member_id, Some("member-456".to_string()));
    }

    #[tokio::test]
    async fn get_user_details_not_found_returns_error() {
        let mock_server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/users/nonexistent"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&mock_server)
            .await;

        let client = Client::new();
        let result =
            get_user_details(&client, &mock_server.uri(), "test_api_key", "nonexistent").await;

        assert!(result.is_err());
    }
}
