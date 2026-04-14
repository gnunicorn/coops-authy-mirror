//! Shared application state passed to all axum route handlers.
//!
//! [`AppState`] wraps config and crypto keys in `Arc`s so it can be cheaply cloned
//! by axum's handler extraction. It also holds the shared `reqwest::Client` for
//! connection pooling to the coops.pt API.

use std::sync::Arc;

use crate::config::AppConfig;
use crate::crypto::CryptoKeys;
use crate::error::AppError;

/// Shared state for all request handlers. Cloned per-request by axum.
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<AppConfig>,
    pub crypto: Arc<CryptoKeys>,
    pub http_client: reqwest::Client,
}

impl AppState {
    /// Build the application state from a validated config.
    ///
    /// Initializes crypto keys and the HTTP client. Fails if the RSA keys are invalid.
    pub fn new(config: AppConfig) -> Result<Self, AppError> {
        let crypto = CryptoKeys::new(&config.oidc_rsa_private_key, &config.coops_rsa_public_key)?;
        let http_client = reqwest::Client::new();

        Ok(AppState {
            config: Arc::new(config),
            crypto: Arc::new(crypto),
            http_client,
        })
    }
}
