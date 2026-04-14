use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine;
use serde_json::Value;
use tower::ServiceExt;
use wiremock::matchers::{body_string_contains, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use coops_authy::test_support::build_test_app;

/// Full OIDC authorization code flow:
/// GET /authorize → login form → POST /authorize → redirect with code → POST /token → tokens
#[tokio::test]
async fn full_authorization_code_flow() {
    let upstream = MockServer::start().await;
    let (app, _state, encoding_key) = build_test_app(&upstream.uri());

    // Mock coops.pt POST /auth success
    let now = chrono::Utc::now().timestamp();
    let upstream_claims = serde_json::json!({
        "CustomUserInfo": {
            "ID": "user-uuid-123",
            "Name": "testuser",
            "Role": "member"
        },
        "exp": now + 300,
        "iat": now,
        "iss": "admin"
    });
    let access_jwt = jsonwebtoken::encode(
        &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256),
        &upstream_claims,
        &encoding_key,
    )
    .unwrap();

    Mock::given(method("POST"))
        .and(path("/auth"))
        .and(body_string_contains("user@example.com"))
        .and(body_string_contains("correct-password"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access": access_jwt,
            "refresh": "refresh-token-ignored"
        })))
        .mount(&upstream)
        .await;

    // Mock coops.pt GET /users/user-uuid-123
    Mock::given(method("GET"))
        .and(path("/users/user-uuid-123"))
        .and(header("Api-Secret", "test-api-key"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "data": {
                "_id": "user-uuid-123",
                "email": "user@example.com",
                "firstName": "Jane",
                "lastName": "Doe",
                "type": "member",
                "memberId": null
            }
        })))
        .mount(&upstream)
        .await;

    // Step 1: GET /authorize shows login form
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/authorize?response_type=code&client_id=test-client&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&scope=openid+profile+email&state=xyz&nonce=abc")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = String::from_utf8(
        axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(body.contains("<form"));
    assert!(body.contains("test-client"));

    // Step 2: POST /authorize with valid credentials → redirect with code
    let form_body = "email=user%40example.com&password=correct-password&response_type=code&client_id=test-client&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&scope=openid+profile+email&state=xyz&nonce=abc";

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/authorize")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(form_body))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let location = response
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(location.starts_with("https://app.example.com/callback?"));
    assert!(location.contains("code="));
    assert!(location.contains("state=xyz"));

    // Extract the auth code from redirect URL
    let url = url::Url::parse(location).unwrap();
    let code = url
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .to_string();

    // Step 3: POST /token with auth code → get tokens
    let token_body = format!(
        "grant_type=authorization_code&code={}&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&client_id=test-client&client_secret=test-secret",
        urlencoding::encode(&code)
    );

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/token")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(token_body))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();

    assert_eq!(body["token_type"], "Bearer");
    assert!(body["access_token"].as_str().unwrap().len() > 0);
    assert!(body["id_token"].as_str().unwrap().len() > 0);
    assert!(body["expires_in"].as_u64().unwrap() > 0);

    let access_token = body["access_token"].as_str().unwrap();

    // Step 4: GET /userinfo with access token
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/userinfo")
                .header("authorization", format!("Bearer {access_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let userinfo: Value = serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();

    assert_eq!(userinfo["sub"], "user-uuid-123");
    assert_eq!(userinfo["email"], "user@example.com");
    assert_eq!(userinfo["name"], "Jane Doe");
    assert_eq!(userinfo["preferred_username"], "user@example.com");
}

#[tokio::test]
async fn discovery_endpoint_returns_valid_config() {
    let upstream = MockServer::start().await;
    let (app, _state, _) = build_test_app(&upstream.uri());

    let response = app
        .oneshot(
            Request::builder()
                .uri("/.well-known/openid-configuration")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();

    assert_eq!(body["issuer"], "https://auth.test.example.com");
    assert_eq!(
        body["authorization_endpoint"],
        "https://auth.test.example.com/authorize"
    );
    assert_eq!(
        body["token_endpoint"],
        "https://auth.test.example.com/token"
    );
    assert_eq!(
        body["response_types_supported"],
        serde_json::json!(["code"])
    );
}

#[tokio::test]
async fn jwks_endpoint_returns_valid_keys() {
    let upstream = MockServer::start().await;
    let (app, _state, _) = build_test_app(&upstream.uri());

    let response = app
        .oneshot(
            Request::builder()
                .uri("/.well-known/jwks.json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();

    let key = &body["keys"][0];
    assert_eq!(key["kty"], "RSA");
    assert_eq!(key["alg"], "RS256");
    assert!(key["n"].as_str().unwrap().len() > 100);
}

#[tokio::test]
async fn authorize_rejects_unknown_client() {
    let upstream = MockServer::start().await;
    let (app, _, _) = build_test_app(&upstream.uri());

    let response = app
        .oneshot(
            Request::builder()
                .uri("/authorize?response_type=code&client_id=unknown&redirect_uri=https%3A%2F%2Fevil.com%2Fcb")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn authorize_rejects_wrong_redirect_uri() {
    let upstream = MockServer::start().await;
    let (app, _, _) = build_test_app(&upstream.uri());

    let response = app
        .oneshot(
            Request::builder()
                .uri("/authorize?response_type=code&client_id=test-client&redirect_uri=https%3A%2F%2Fevil.com%2Fcallback")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn token_rejects_wrong_client_secret() {
    let upstream = MockServer::start().await;
    let (app, _, _) = build_test_app(&upstream.uri());

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/token")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from("grant_type=authorization_code&code=fake&client_id=test-client&client_secret=wrong"))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn token_rejects_invalid_grant_type() {
    let upstream = MockServer::start().await;
    let (app, _, _) = build_test_app(&upstream.uri());

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/token")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(
                    "grant_type=client_credentials&client_id=test-client&client_secret=test-secret",
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn token_supports_basic_auth() {
    let upstream = MockServer::start().await;
    let (app, state, _encoding_key) = build_test_app(&upstream.uri());

    // Create a valid auth code first
    let now = chrono::Utc::now().timestamp();
    let auth_code_claims = coops_authy::models::AuthCodeClaims {
        sub: "user-123".into(),
        email: "user@example.com".into(),
        name: "Test User".into(),
        role: "member".into(),
        client_id: "test-client".into(),
        redirect_uri: "https://app.example.com/callback".into(),
        nonce: None,
        exp: now + 60,
        iat: now,
    };
    let code = state
        .crypto
        .sign(&auth_code_claims, "auth_code+jwt")
        .unwrap();

    let basic = base64::engine::general_purpose::STANDARD.encode("test-client:test-secret");

    let token_body = format!(
        "grant_type=authorization_code&code={}&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback",
        urlencoding::encode(&code)
    );

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/token")
                .header("content-type", "application/x-www-form-urlencoded")
                .header("authorization", format!("Basic {basic}"))
                .body(Body::from(token_body))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn userinfo_rejects_missing_token() {
    let upstream = MockServer::start().await;
    let (app, _, _) = build_test_app(&upstream.uri());

    let response = app
        .oneshot(
            Request::builder()
                .uri("/userinfo")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn login_failure_shows_error() {
    let upstream = MockServer::start().await;

    // Mock coops.pt POST /auth failure
    Mock::given(method("POST"))
        .and(path("/auth"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&upstream)
        .await;

    let (app, _, _) = build_test_app(&upstream.uri());

    let form_body = "email=user%40example.com&password=wrong&response_type=code&client_id=test-client&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback";

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/authorize")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(form_body))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK); // renders form again
    let body = String::from_utf8(
        axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(body.contains("Invalid email or password"));
}

#[tokio::test]
async fn health_endpoint() {
    let upstream = MockServer::start().await;
    let (app, _, _) = build_test_app(&upstream.uri());

    let response = app
        .oneshot(
            Request::builder()
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
}

/// SSO session: after login, subsequent /authorize calls skip the login form
#[tokio::test]
async fn sso_session_skips_login_form() {
    let upstream = MockServer::start().await;
    let (app, state, encoding_key) = build_test_app(&upstream.uri());

    // Mock upstream auth + user details
    let now = chrono::Utc::now().timestamp();
    let upstream_claims = serde_json::json!({
        "CustomUserInfo": { "ID": "user-uuid-999", "Name": "ssouser", "Role": "member" },
        "exp": now + 300, "iat": now, "iss": "admin"
    });
    let access_jwt = jsonwebtoken::encode(
        &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256),
        &upstream_claims,
        &encoding_key,
    )
    .unwrap();

    Mock::given(method("POST"))
        .and(path("/auth"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access": access_jwt, "refresh": "ignored"
        })))
        .mount(&upstream)
        .await;

    Mock::given(method("GET"))
        .and(path("/users/user-uuid-999"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "data": {
                "_id": "user-uuid-999", "email": "sso@example.com",
                "firstName": "SSO", "lastName": "User", "type": "member", "memberId": null
            }
        })))
        .mount(&upstream)
        .await;

    // Step 1: Login via POST /authorize to establish session
    let form_body = "email=sso%40example.com&password=pass&response_type=code&client_id=test-client&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&state=s1";

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/authorize")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(form_body))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::SEE_OTHER);

    // Extract session cookie from Set-Cookie header
    let set_cookie = response
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(set_cookie.contains("__Host-session="));
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("Secure"));
    assert!(set_cookie.contains("SameSite=Lax"));

    // Extract just the cookie value for the next request
    let cookie_value = set_cookie.split(';').next().unwrap(); // "__Host-session=<jwt>"

    // Step 2: GET /authorize with session cookie — should redirect immediately, no login form
    let response = app.clone().oneshot(
        Request::builder()
            .uri("/authorize?response_type=code&client_id=test-client&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&state=s2&nonce=n2")
            .header("cookie", cookie_value)
            .body(Body::empty())
            .unwrap(),
    ).await.unwrap();

    assert_eq!(
        response.status(),
        StatusCode::SEE_OTHER,
        "should redirect without showing login form"
    );
    let location = response
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(location.starts_with("https://app.example.com/callback?"));
    assert!(location.contains("code="));
    assert!(location.contains("state=s2"));

    // Step 3: The code from the SSO redirect should be valid at /token
    let url = url::Url::parse(location).unwrap();
    let code = url
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .to_string();

    let token_body = format!(
        "grant_type=authorization_code&code={}&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&client_id=test-client&client_secret=test-secret",
        urlencoding::encode(&code)
    );

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/token")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(token_body))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(body["token_type"], "Bearer");

    // Verify the id_token contains the right user
    let id_token = body["id_token"].as_str().unwrap();
    let token_data: jsonwebtoken::TokenData<Value> = state.crypto.verify(id_token, "jwt").unwrap();
    assert_eq!(token_data.claims["sub"], "user-uuid-999");
    assert_eq!(token_data.claims["email"], "sso@example.com");
}

/// SSO session: invalid/expired session cookie falls back to login form
#[tokio::test]
async fn expired_session_shows_login_form() {
    let upstream = MockServer::start().await;
    let (app, state, _) = build_test_app(&upstream.uri());

    // Create an expired session cookie
    let now = chrono::Utc::now().timestamp();
    let expired_session = coops_authy::models::SessionClaims {
        sub: "user-old".into(),
        email: "old@example.com".into(),
        name: "Old User".into(),
        role: "member".into(),
        exp: now - 300, // expired
        iat: now - 600,
    };
    let expired_jwt = state.crypto.sign(&expired_session, "session+jwt").unwrap();
    let cookie = format!("__Host-session={expired_jwt}");

    let response = app.oneshot(
        Request::builder()
            .uri("/authorize?response_type=code&client_id=test-client&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback")
            .header("cookie", cookie)
            .body(Body::empty())
            .unwrap(),
    ).await.unwrap();

    // Should show login form, not redirect
    assert_eq!(response.status(), StatusCode::OK);
    let body = String::from_utf8(
        axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(
        body.contains("<form"),
        "should show login form for expired session"
    );
}
