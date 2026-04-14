//! Integration test using the `openidconnect` crate as a real OIDC client.
//! Validates that our server is spec-compliant enough for a standard library to work with it.

use openidconnect::core::{CoreClient, CoreProviderMetadata};
use openidconnect::{
    AuthenticationFlow, AuthorizationCode, ClientId, ClientSecret, CsrfToken, IssuerUrl, Nonce,
    OAuth2TokenResponse, RedirectUrl, Scope, TokenResponse,
};
use serde_json::Value;
use wiremock::matchers::{body_string_contains, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// Full OIDC flow driven by the openidconnect client library.
/// The library handles discovery, JWKS fetch, token exchange, and id_token verification.
#[tokio::test]
async fn oidc_client_library_can_complete_flow() {
    // Start upstream mock (coops.pt)
    let upstream = MockServer::start().await;

    // Start our OIDC server on a real port
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let issuer_url = format!("http://127.0.0.1:{port}");

    // Generate test keypair
    let (private_pem, public_pem) = generate_test_keypair();
    let encoding_key = jsonwebtoken::EncodingKey::from_rsa_pem(&private_pem).unwrap();

    let config = coops_authy::config::AppConfig {
        coops_api_base_url: upstream.uri(),
        coops_api_key: "test-api-key".into(),
        coops_rsa_public_key: public_pem,
        issuer_url: issuer_url.clone(),
        oidc_rsa_private_key: private_pem,
        clients: vec![coops_authy::config::ClientConfig {
            client_id: "oidc-test-client".into(),
            client_secret: "oidc-test-secret".into(),
            redirect_uris: vec!["http://localhost:9999/callback".into()],
        }],
        session_secret: "a".repeat(64),
        listen_addr: format!("127.0.0.1:{port}").parse().unwrap(),
        id_token_lifetime: 300,
        auth_code_lifetime: 60,
        session_lifetime: 86400,
    };

    let state = coops_authy::state::AppState::new(config).unwrap();
    let app = coops_authy::routes::router(state);

    // Spawn the server
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    // Mock coops.pt endpoints
    let now = chrono::Utc::now().timestamp();
    let upstream_claims = serde_json::json!({
        "CustomUserInfo": { "ID": "oidc-user-42", "Name": "testuser", "Role": "member" },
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
        .and(body_string_contains("oidc@example.com"))
        .and(body_string_contains("oidc-pass"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access": access_jwt,
            "refresh": "ignored"
        })))
        .mount(&upstream)
        .await;

    Mock::given(method("GET"))
        .and(path("/users/oidc-user-42"))
        .and(header("Api-Secret", "test-api-key"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "data": {
                "_id": "oidc-user-42",
                "email": "oidc@example.com",
                "firstName": "OIDC",
                "lastName": "Tester",
                "type": "member",
                "memberId": null
            }
        })))
        .mount(&upstream)
        .await;

    // === Step 1: openidconnect discovers our server ===
    // Use the openidconnect re-exported reqwest to avoid version conflicts
    let http_client = openidconnect::reqwest::Client::builder()
        .redirect(openidconnect::reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    let provider_metadata = CoreProviderMetadata::discover_async(
        IssuerUrl::new(issuer_url.clone()).unwrap(),
        &http_client,
    )
    .await
    .expect("OIDC discovery failed — server not spec-compliant");

    // Verify discovery found the right endpoints
    assert_eq!(provider_metadata.issuer().as_str(), &issuer_url);

    // === Step 2: openidconnect builds the authorize URL ===
    let client = CoreClient::from_provider_metadata(
        provider_metadata,
        ClientId::new("oidc-test-client".into()),
        Some(ClientSecret::new("oidc-test-secret".into())),
    )
    .set_redirect_uri(RedirectUrl::new("http://localhost:9999/callback".into()).unwrap());

    let (authorize_url, csrf_state, nonce) = client
        .authorize_url(
            AuthenticationFlow::<openidconnect::core::CoreResponseType>::AuthorizationCode,
            CsrfToken::new_random,
            Nonce::new_random,
        )
        .add_scope(Scope::new("openid".into()))
        .add_scope(Scope::new("profile".into()))
        .add_scope(Scope::new("email".into()))
        .url();

    // Verify authorize URL points to our server
    assert!(
        authorize_url
            .as_str()
            .starts_with(&format!("{issuer_url}/authorize")),
        "authorize URL should point to our server, got: {authorize_url}",
    );

    // Parse params for manual login
    let authorize_parsed = url::Url::parse(authorize_url.as_str()).unwrap();
    let params: std::collections::HashMap<String, String> = authorize_parsed
        .query_pairs()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();

    assert_eq!(params["response_type"], "code");
    assert_eq!(params["client_id"], "oidc-test-client");
    assert_eq!(params["redirect_uri"], "http://localhost:9999/callback");

    // === Step 3: Manually POST the login form (browser simulation) ===
    let form_body = format!(
        "email={}&password={}&response_type={}&client_id={}&redirect_uri={}&scope={}&state={}&nonce={}",
        urlencoding::encode("oidc@example.com"),
        urlencoding::encode("oidc-pass"),
        urlencoding::encode(&params["response_type"]),
        urlencoding::encode(&params["client_id"]),
        urlencoding::encode(&params["redirect_uri"]),
        urlencoding::encode(params.get("scope").map(|s| s.as_str()).unwrap_or("openid")),
        urlencoding::encode(&params["state"]),
        urlencoding::encode(&params["nonce"]),
    );

    let login_response = http_client
        .post(format!("{issuer_url}/authorize"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form_body)
        .send()
        .await
        .unwrap();

    assert_eq!(
        login_response.status(),
        openidconnect::reqwest::StatusCode::SEE_OTHER
    );

    let redirect_location = login_response
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();

    // === Step 4: Extract auth code and verify CSRF state ===
    let redirect_url = url::Url::parse(redirect_location).unwrap();
    let redirect_params: std::collections::HashMap<String, String> = redirect_url
        .query_pairs()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();

    assert!(
        redirect_params.contains_key("code"),
        "redirect should contain code"
    );
    assert_eq!(
        redirect_params["state"],
        csrf_state.secret().to_string(),
        "CSRF state must match"
    );

    let auth_code = AuthorizationCode::new(redirect_params["code"].clone());

    // === Step 5: openidconnect exchanges the code for tokens ===
    let token_response = client
        .exchange_code(auth_code)
        .unwrap()
        .request_async(&http_client)
        .await
        .expect("token exchange failed — server response not spec-compliant");

    // === Step 6: openidconnect verifies the id_token ===
    // This checks: signature (via JWKS), issuer, audience, expiry, nonce
    let id_token = token_response.id_token().expect("missing id_token");

    let verifier = client.id_token_verifier();
    let claims = id_token
        .claims(&verifier, &nonce)
        .expect("id_token verification failed — signature, claims, or nonce mismatch");

    // Verify the claims contain our user data
    assert_eq!(claims.subject().as_str(), "oidc-user-42");

    let extra: Value = serde_json::from_str(&serde_json::to_string(claims).unwrap()).unwrap();
    assert_eq!(extra["email"], "oidc@example.com");
    assert_eq!(extra["name"], "OIDC Tester");
    assert_eq!(extra["preferred_username"], "oidc@example.com");

    // Verify access token is present
    assert!(
        !token_response.access_token().secret().is_empty(),
        "access_token should be present"
    );
}

fn generate_test_keypair() -> (Vec<u8>, Vec<u8>) {
    use std::process::Command;

    let output = Command::new("openssl")
        .args(["genrsa", "2048"])
        .output()
        .expect("openssl must be available for tests");
    let private_pem = output.stdout;

    let output = Command::new("openssl")
        .args(["rsa", "-pubout"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write;
            child.stdin.take().unwrap().write_all(&private_pem).unwrap();
            child.wait_with_output()
        })
        .expect("openssl rsa -pubout failed");
    let public_pem = output.stdout;

    (private_pem, public_pem)
}
