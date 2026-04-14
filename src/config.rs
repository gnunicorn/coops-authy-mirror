//! Configuration loaded entirely from environment variables.
//!
//! All settings are read once at startup via [`AppConfig::from_env`]. OIDC client
//! registrations use a Traefik-style numbered pattern (`OIDC_CLIENT_0_ID`, etc.)
//! for easy management in Docker/Coolify environments.

use std::net::SocketAddr;

use crate::error::AppError;

/// A registered OIDC client (relying party).
#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub client_id: String,
    pub client_secret: String,
    /// One or more allowed redirect URIs. Matched exactly, no wildcards.
    pub redirect_uris: Vec<String>,
}

/// All application configuration, loaded from environment variables.
#[derive(Debug)]
pub struct AppConfig {
    /// Base URL of the coops.pt API (e.g. `https://api.coops.pt`).
    pub coops_api_base_url: String,
    /// API key sent as the `Api-Secret` header on `GET /users/{id}` requests.
    pub coops_api_key: String,
    /// PEM-encoded RSA public key for verifying coops.pt JWTs.
    pub coops_rsa_public_key: Vec<u8>,
    /// Public URL of this OIDC server. Must match what clients are configured to use.
    pub issuer_url: String,
    /// PEM-encoded RSA private key for signing our own JWTs.
    pub oidc_rsa_private_key: Vec<u8>,
    /// Registered OIDC clients.
    pub clients: Vec<ClientConfig>,
    /// Secret for encrypting SSO session cookies (64+ characters).
    pub session_secret: String,
    /// Address to bind the HTTP server to.
    pub listen_addr: SocketAddr,
    /// Lifetime of ID tokens and access tokens in seconds.
    pub id_token_lifetime: u64,
    /// Lifetime of authorization codes in seconds.
    pub auth_code_lifetime: u64,
    /// Lifetime of SSO session cookies in seconds.
    pub session_lifetime: u64,
}

impl AppConfig {
    /// Load configuration from environment variables.
    ///
    /// Panics with a clear message if required variables are missing.
    /// See `.env.example` for a full reference of supported variables.
    pub fn from_env() -> Result<Self, AppError> {
        let coops_api_base_url = required_env("COOPS_PT_API_BASE_URL")?;
        let coops_api_key = required_env("COOPS_PT_API_KEY")?;
        let coops_rsa_public_key = load_key_from_env("COOPS_PT_RSA_PUBLIC_KEY")?;
        let oidc_rsa_private_key = load_key_from_env("OIDC_RSA_PRIVATE_KEY")?;

        let issuer_url = required_env("OIDC_ISSUER_URL")?;
        let session_secret = required_env("SESSION_SECRET")?;

        let clients = load_clients_from_env()?;
        if clients.is_empty() {
            return Err(AppError::ConfigError(
                "no OIDC clients configured (set OIDC_CLIENT_0_ID, OIDC_CLIENT_0_SECRET, OIDC_CLIENT_0_REDIRECT_URI)".into(),
            ));
        }

        let listen_addr: SocketAddr = std::env::var("LISTEN_ADDR")
            .unwrap_or_else(|_| "0.0.0.0:8080".into())
            .parse()
            .map_err(|e| AppError::ConfigError(format!("invalid LISTEN_ADDR: {e}")))?;

        let id_token_lifetime = parse_u64_env("ID_TOKEN_LIFETIME", 300)?;
        let auth_code_lifetime = parse_u64_env("AUTH_CODE_LIFETIME", 60)?;
        let session_lifetime = parse_u64_env("SESSION_LIFETIME", 86400)?;

        Ok(AppConfig {
            coops_api_base_url,
            coops_api_key,
            coops_rsa_public_key,
            issuer_url,
            oidc_rsa_private_key,
            clients,
            session_secret,
            listen_addr,
            id_token_lifetime,
            auth_code_lifetime,
            session_lifetime,
        })
    }

    /// Look up a registered client by its `client_id`.
    pub fn find_client(&self, client_id: &str) -> Option<&ClientConfig> {
        self.clients.iter().find(|c| c.client_id == client_id)
    }
}

fn required_env(name: &str) -> Result<String, AppError> {
    std::env::var(name).map_err(|_| AppError::ConfigError(format!("{name} is required")))
}

/// Load a PEM key from an env var or a file path env var.
///
/// Tries `{name}` first (replacing literal `\n` with real newlines for Coolify
/// compatibility), then `{name}_FILE` as a file path fallback.
fn load_key_from_env(name: &str) -> Result<Vec<u8>, AppError> {
    if let Ok(val) = std::env::var(name) {
        return Ok(val.replace("\\n", "\n").into_bytes());
    }
    let file_var = format!("{name}_FILE");
    if let Ok(path) = std::env::var(&file_var) {
        return std::fs::read(&path).map_err(|e| {
            AppError::ConfigError(format!("failed to read {file_var} at {path}: {e}"))
        });
    }
    Err(AppError::ConfigError(format!(
        "either {name} or {name}_FILE must be set"
    )))
}

/// Load OIDC clients from numbered env vars.
///
/// Reads `OIDC_CLIENT_0_ID`, `OIDC_CLIENT_0_SECRET`, `OIDC_CLIENT_0_REDIRECT_URI`,
/// then `OIDC_CLIENT_1_*`, etc. Stops at the first missing `_ID`.
/// Multiple redirect URIs per client are comma-separated.
fn load_clients_from_env() -> Result<Vec<ClientConfig>, AppError> {
    load_clients(|key| std::env::var(key).ok())
}

fn load_clients(get_var: impl Fn(&str) -> Option<String>) -> Result<Vec<ClientConfig>, AppError> {
    let mut clients = Vec::new();

    for n in 0.. {
        let prefix = format!("OIDC_CLIENT_{n}");

        let client_id = match get_var(&format!("{prefix}_ID")) {
            Some(v) => v,
            None => break,
        };

        let client_secret = get_var(&format!("{prefix}_SECRET")).ok_or_else(|| {
            AppError::ConfigError(format!(
                "{prefix}_SECRET is required when {prefix}_ID is set"
            ))
        })?;

        let redirect_uri_raw = get_var(&format!("{prefix}_REDIRECT_URI")).ok_or_else(|| {
            AppError::ConfigError(format!(
                "{prefix}_REDIRECT_URI is required when {prefix}_ID is set"
            ))
        })?;

        let redirect_uris: Vec<String> = redirect_uri_raw
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        if redirect_uris.is_empty() {
            return Err(AppError::ConfigError(format!(
                "{prefix}_REDIRECT_URI must contain at least one URI"
            )));
        }

        clients.push(ClientConfig {
            client_id,
            client_secret,
            redirect_uris,
        });
    }

    Ok(clients)
}

fn parse_u64_env(name: &str, default: u64) -> Result<u64, AppError> {
    match std::env::var(name) {
        Ok(val) => val
            .parse()
            .map_err(|e| AppError::ConfigError(format!("invalid {name}: {e}"))),
        Err(_) => Ok(default),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_clients_from_numbered_env_vars() {
        use std::collections::HashMap;

        let vars: HashMap<&str, &str> = HashMap::from([
            ("OIDC_CLIENT_0_ID", "mattermost"),
            ("OIDC_CLIENT_0_SECRET", "secret1"),
            (
                "OIDC_CLIENT_0_REDIRECT_URI",
                "https://chat.example.com/callback",
            ),
            ("OIDC_CLIENT_1_ID", "rocketchat"),
            ("OIDC_CLIENT_1_SECRET", "secret2"),
            (
                "OIDC_CLIENT_1_REDIRECT_URI",
                "https://rocket.example.com/cb1, https://rocket.example.com/cb2",
            ),
        ]);

        let clients = load_clients(|key| vars.get(key).map(|v| v.to_string())).unwrap();

        assert_eq!(clients.len(), 2);
        assert_eq!(clients[0].client_id, "mattermost");
        assert_eq!(clients[0].client_secret, "secret1");
        assert_eq!(
            clients[0].redirect_uris,
            vec!["https://chat.example.com/callback"]
        );
        assert_eq!(clients[1].client_id, "rocketchat");
        assert_eq!(
            clients[1].redirect_uris,
            vec![
                "https://rocket.example.com/cb1",
                "https://rocket.example.com/cb2"
            ]
        );
    }

    #[test]
    fn load_clients_missing_secret_errors() {
        use std::collections::HashMap;

        let vars: HashMap<&str, &str> = HashMap::from([
            ("OIDC_CLIENT_0_ID", "broken"),
            ("OIDC_CLIENT_0_REDIRECT_URI", "https://example.com/cb"),
        ]);

        let result = load_clients(|key| vars.get(key).map(|v| v.to_string()));
        assert!(result.is_err());
    }

    #[test]
    fn load_clients_empty_returns_empty() {
        let clients = load_clients(|_| None).unwrap();
        assert!(clients.is_empty());
    }

    #[test]
    fn find_client_by_id() {
        let config = AppConfig {
            coops_api_base_url: String::new(),
            coops_api_key: String::new(),
            coops_rsa_public_key: Vec::new(),
            issuer_url: String::new(),
            oidc_rsa_private_key: Vec::new(),
            clients: vec![
                ClientConfig {
                    client_id: "app1".into(),
                    client_secret: "s1".into(),
                    redirect_uris: vec!["https://app1.example.com/cb".into()],
                },
                ClientConfig {
                    client_id: "app2".into(),
                    client_secret: "s2".into(),
                    redirect_uris: vec!["https://app2.example.com/cb".into()],
                },
            ],
            session_secret: String::new(),
            listen_addr: "0.0.0.0:8080".parse().unwrap(),
            id_token_lifetime: 300,
            auth_code_lifetime: 60,
            session_lifetime: 86400,
        };

        assert!(config.find_client("app1").is_some());
        assert!(config.find_client("app2").is_some());
        assert!(config.find_client("app3").is_none());
    }
}
