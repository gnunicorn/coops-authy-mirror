use thiserror::Error;

#[derive(Debug, Error)]
pub enum AppError {
    #[error("upstream request error: {0}")]
    UpstreamRequestError(#[from] reqwest::Error),

    #[error("upstream returned unexpected response: {0}")]
    UpstreamResponseError(String),

    #[error("crypto error: {0}")]
    CryptoError(String),

    #[error("invalid token: {0}")]
    InvalidToken(String),

    #[error("configuration error: {0}")]
    ConfigError(String),
}
