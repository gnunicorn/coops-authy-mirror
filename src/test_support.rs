use axum::Router;
use jsonwebtoken::EncodingKey;
use std::process::Command;

use crate::config::{AppConfig, ClientConfig};
use crate::state::AppState;

/// Build a test app with a mock upstream URL and a fresh RSA keypair.
/// Returns the router, the shared state, and the upstream encoding key
/// (so tests can sign fake upstream JWTs).
pub fn build_test_app(upstream_url: &str) -> (Router, AppState, EncodingKey) {
    let (private_pem, public_pem) = generate_test_keypair();

    let config = AppConfig {
        coops_api_base_url: upstream_url.to_string(),
        coops_api_key: "test-api-key".into(),
        coops_rsa_public_key: public_pem.clone(),
        issuer_url: "https://auth.test.example.com".into(),
        oidc_rsa_private_key: private_pem.clone(),
        clients: vec![ClientConfig {
            client_id: "test-client".into(),
            client_secret: "test-secret".into(),
            redirect_uris: vec!["https://app.example.com/callback".into()],
        }],
        session_secret: "a".repeat(64),
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        id_token_lifetime: 300,
        auth_code_lifetime: 60,
        session_lifetime: 86400,
    };

    let state = AppState::new(config).unwrap();
    let app = crate::routes::router(state.clone());

    // The upstream encoding key (same keypair used for both sides in tests)
    let encoding_key = EncodingKey::from_rsa_pem(&private_pem).unwrap();

    (app, state, encoding_key)
}

fn generate_test_keypair() -> (Vec<u8>, Vec<u8>) {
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
