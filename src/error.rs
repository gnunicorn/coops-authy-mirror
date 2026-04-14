//! Unified error type for the application.
//!
//! All fallible operations across the crate return [`AppError`]. Variants cover
//! upstream API failures, cryptographic errors, token validation, and configuration.

use thiserror::Error;

/// Application-wide error type.
#[derive(Debug, Error)]
pub enum AppError {
    /// An HTTP request to the coops.pt API failed at the transport level.
    #[error("upstream request error: {0}")]
    UpstreamRequestError(#[from] reqwest::Error),

    /// The coops.pt API returned a non-success status code.
    #[error("upstream returned unexpected response: {0}")]
    UpstreamResponseError(String),

    /// An RSA key could not be loaded, or JWT signing/encoding failed.
    #[error("crypto error: {0}")]
    CryptoError(String),

    /// A JWT failed signature verification, was expired, or had a wrong `typ` header.
    #[error("invalid token: {0}")]
    InvalidToken(String),

    /// A required environment variable is missing or has an invalid value.
    #[error("configuration error: {0}")]
    ConfigError(String),
}
