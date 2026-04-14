//! Test utilities for building a fully configured app with mock upstream.
//!
//! Used by both unit tests and integration tests. Generates a fresh RSA keypair
//! per test invocation (via OpenSSL CLI) and wires up an [`AppState`] with a
//! single test client.

use axum::Router;
use jsonwebtoken::EncodingKey;
use std::process::Command;

use crate::config::{AppConfig, ClientConfig};
use crate::state::AppState;

/// Build a test app pointing at a mock upstream server.
///
/// Returns `(router, state, encoding_key)`. The encoding key is the same RSA
/// key used for both our tokens and the mock upstream, so tests can sign fake
/// coops.pt JWTs with it.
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
