use std::sync::Arc;

use crate::config::AppConfig;
use crate::crypto::CryptoKeys;
use crate::error::AppError;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<AppConfig>,
    pub crypto: Arc<CryptoKeys>,
    pub http_client: reqwest::Client,
}

impl AppState {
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
