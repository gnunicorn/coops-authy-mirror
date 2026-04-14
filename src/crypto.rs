//! RSA key management, JWT signing/verification, and JWKS generation.
//!
//! [`CryptoKeys`] is initialized once at startup and shared across all handlers.
//! It holds two separate key contexts:
//!
//! - **Our keys** (signing + verification): used for auth codes, id_tokens, access_tokens,
//!   and session cookies. The public components are exposed via the JWKS endpoint.
//! - **Upstream key** (verification only): used to verify JWTs returned by the coops.pt
//!   `POST /auth` endpoint.
//!
//! Token confusion between different JWT types is prevented by the `typ` header:
//! each token type uses a distinct value (`auth_code+jwt`, `jwt`, `at+jwt`, `session+jwt`),
//! and [`CryptoKeys::verify`] checks it on every decode.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{
    Algorithm, DecodingKey, EncodingKey, Header, TokenData, Validation, decode, encode,
};
use serde::{Serialize, de::DeserializeOwned};
use simple_asn1::{ASN1Block, from_der};

use crate::error::AppError;

/// Holds all cryptographic material for the server.
pub struct CryptoKeys {
    /// Our RSA private key for signing tokens we issue.
    pub encoding_key: EncodingKey,
    /// Our RSA public key for verifying our own tokens (derived from private key).
    pub decoding_key: DecodingKey,
    /// coops.pt RSA public key for verifying upstream JWTs.
    pub upstream_decoding_key: DecodingKey,
    /// Key ID included in JWT headers and the JWKS response.
    pub kid: String,
    /// Precomputed JWKS JSON value, served at `/.well-known/jwks.json`.
    pub jwks: serde_json::Value,
}

impl CryptoKeys {
    /// Initialize from PEM-encoded keys.
    ///
    /// Derives the public key components (n, e) from the private key for the JWKS
    /// endpoint and for verifying our own tokens. The `kid` is a truncated hash
    /// of the public key components.
    pub fn new(
        our_private_key_pem: &[u8],
        upstream_public_key_pem: &[u8],
    ) -> Result<Self, AppError> {
        let encoding_key = EncodingKey::from_rsa_pem(our_private_key_pem)
            .map_err(|e| AppError::CryptoError(format!("invalid OIDC RSA private key: {e}")))?;

        let upstream_decoding_key = DecodingKey::from_rsa_pem(upstream_public_key_pem)
            .map_err(|e| AppError::CryptoError(format!("invalid coops.pt RSA public key: {e}")))?;

        let (n_bytes, e_bytes) = extract_rsa_public_components_raw(our_private_key_pem)?;
        let decoding_key = DecodingKey::from_rsa_raw_components(&n_bytes, &e_bytes);

        let n_b64 = URL_SAFE_NO_PAD.encode(&n_bytes);
        let e_b64 = URL_SAFE_NO_PAD.encode(&e_bytes);

        let kid = {
            use sha1::Digest;
            let mut hasher = sha1::Sha1::new();
            hasher.update(n_b64.as_bytes());
            hasher.update(e_b64.as_bytes());
            let hash = hasher.finalize();
            hex::encode(&hash[..8])
        };

        let jwks = serde_json::json!({
            "keys": [{
                "kty": "RSA",
                "use": "sig",
                "alg": "RS256",
                "kid": kid,
                "n": n_b64,
                "e": e_b64,
            }]
        });

        Ok(CryptoKeys {
            encoding_key,
            decoding_key,
            upstream_decoding_key,
            kid,
            jwks,
        })
    }

    /// Sign claims as a JWT with our private key.
    ///
    /// The `typ` parameter is set in the JWT header to distinguish token types
    /// (e.g. `"auth_code+jwt"`, `"jwt"`, `"at+jwt"`, `"session+jwt"`).
    pub fn sign<T: Serialize>(&self, claims: &T, typ: &str) -> Result<String, AppError> {
        let header = Header {
            alg: Algorithm::RS256,
            kid: Some(self.kid.clone()),
            typ: Some(typ.to_string()),
            ..Default::default()
        };
        encode(&header, claims, &self.encoding_key)
            .map_err(|e| AppError::CryptoError(format!("failed to sign token: {e}")))
    }

    /// Verify and decode a JWT that we issued.
    ///
    /// Checks the RS256 signature against our public key, validates expiry,
    /// and verifies the `typ` header matches `expected_typ` to prevent token confusion.
    pub fn verify<T: DeserializeOwned>(
        &self,
        token: &str,
        expected_typ: &str,
    ) -> Result<TokenData<T>, AppError> {
        let mut validation = Validation::new(Algorithm::RS256);
        validation.validate_exp = true;
        validation.validate_aud = false;

        let token_data = decode::<T>(token, &self.decoding_key, &validation)
            .map_err(|e| AppError::InvalidToken(format!("token verification failed: {e}")))?;

        let typ = token_data.header.typ.as_deref().unwrap_or("");
        if typ != expected_typ {
            return Err(AppError::InvalidToken(format!(
                "expected typ '{}', got '{}'",
                expected_typ, typ
            )));
        }

        Ok(token_data)
    }

    /// Verify a JWT from the upstream coops.pt API.
    ///
    /// Uses the coops.pt RSA public key. Does not check audience (coops.pt tokens
    /// don't include an `aud` claim).
    pub fn verify_upstream<T: DeserializeOwned>(&self, token: &str) -> Result<T, AppError> {
        let mut validation = Validation::new(Algorithm::RS256);
        validation.validate_exp = true;
        validation.validate_aud = false;

        let token_data =
            decode::<T>(token, &self.upstream_decoding_key, &validation).map_err(|e| {
                AppError::InvalidToken(format!("upstream token verification failed: {e}"))
            })?;

        Ok(token_data.claims)
    }
}

/// Extract the RSA public key components (n, e) as raw bytes from a PEM private key.
///
/// Handles both PKCS#1 and PKCS#8 formats by recursively walking the ASN.1 structure.
fn extract_rsa_public_components_raw(
    private_key_pem: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), AppError> {
    let pem_str = std::str::from_utf8(private_key_pem)
        .map_err(|_| AppError::CryptoError("private key PEM is not valid UTF-8".into()))?;

    let b64: String = pem_str
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect();
    let der = base64::engine::general_purpose::STANDARD
        .decode(&b64)
        .map_err(|e| AppError::CryptoError(format!("failed to decode PEM base64: {e}")))?;

    let blocks = from_der(&der)
        .map_err(|e| AppError::CryptoError(format!("failed to parse key DER: {e}")))?;

    // PKCS#8 wraps PKCS#1: SEQUENCE { version, algorithmIdentifier, OCTET STRING { PKCS1 key } }
    // PKCS#1: SEQUENCE { version, n, e, d, p, q, ... }
    let integers = extract_integers_from_rsa_key(&blocks)
        .ok_or_else(|| AppError::CryptoError("failed to extract RSA key components".into()))?;

    // For PKCS#1: integers[0]=version, integers[1]=n, integers[2]=e
    if integers.len() < 3 {
        return Err(AppError::CryptoError(
            "not enough integers in RSA key".into(),
        ));
    }

    Ok((integers[1].clone(), integers[2].clone()))
}

/// Recursively walk ASN.1 blocks to find the PKCS#1 RSA key integers.
fn extract_integers_from_rsa_key(blocks: &[ASN1Block]) -> Option<Vec<Vec<u8>>> {
    for block in blocks {
        match block {
            ASN1Block::Sequence(_, children) => {
                if children.len() >= 3 {
                    if let ASN1Block::Integer(_, _) = &children[0] {
                        let mut ints = Vec::new();
                        for child in children {
                            if let ASN1Block::Integer(_, big_int) = child {
                                let bytes = big_int.to_bytes_be().1;
                                ints.push(bytes);
                            }
                        }
                        if ints.len() >= 3 {
                            return Some(ints);
                        }
                    }
                }
                if let Some(result) = extract_integers_from_rsa_key(children) {
                    return Some(result);
                }
                for child in children {
                    if let ASN1Block::OctetString(_, data) = child {
                        if let Ok(inner) = from_der(data) {
                            if let Some(result) = extract_integers_from_rsa_key(&inner) {
                                return Some(result);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};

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

    #[derive(Debug, Serialize, Deserialize, PartialEq)]
    struct TestClaims {
        sub: String,
        email: String,
        exp: i64,
        iat: i64,
    }

    #[test]
    fn sign_and_verify_roundtrip() {
        let (private_pem, public_pem) = generate_test_keypair();
        let keys = CryptoKeys::new(&private_pem, &public_pem).unwrap();

        let now = chrono::Utc::now().timestamp();
        let claims = TestClaims {
            sub: "user-123".into(),
            email: "test@example.com".into(),
            exp: now + 300,
            iat: now,
        };

        let token = keys.sign(&claims, "test+jwt").unwrap();
        let decoded: TokenData<TestClaims> = keys.verify(&token, "test+jwt").unwrap();

        assert_eq!(decoded.claims, claims);
        assert_eq!(decoded.header.alg, Algorithm::RS256);
        assert_eq!(decoded.header.typ.as_deref(), Some("test+jwt"));
        assert_eq!(decoded.header.kid.as_deref(), Some(keys.kid.as_str()));
    }

    #[test]
    fn verify_rejects_wrong_typ() {
        let (private_pem, public_pem) = generate_test_keypair();
        let keys = CryptoKeys::new(&private_pem, &public_pem).unwrap();

        let now = chrono::Utc::now().timestamp();
        let claims = TestClaims {
            sub: "user-123".into(),
            email: "test@example.com".into(),
            exp: now + 300,
            iat: now,
        };

        let token = keys.sign(&claims, "auth_code+jwt").unwrap();
        let result: Result<TokenData<TestClaims>, _> = keys.verify(&token, "at+jwt");

        assert!(result.is_err());
    }

    #[test]
    fn verify_rejects_expired_token() {
        let (private_pem, public_pem) = generate_test_keypair();
        let keys = CryptoKeys::new(&private_pem, &public_pem).unwrap();

        let now = chrono::Utc::now().timestamp();
        let claims = TestClaims {
            sub: "user-123".into(),
            email: "test@example.com".into(),
            exp: now - 300, // expired well beyond leeway
            iat: now - 600,
        };

        let token = keys.sign(&claims, "test+jwt").unwrap();
        let result: Result<TokenData<TestClaims>, _> = keys.verify(&token, "test+jwt");

        assert!(result.is_err());
    }

    #[test]
    fn jwks_contains_valid_key() {
        let (private_pem, public_pem) = generate_test_keypair();
        let keys = CryptoKeys::new(&private_pem, &public_pem).unwrap();

        let jwks = &keys.jwks;
        let key = &jwks["keys"][0];

        assert_eq!(key["kty"], "RSA");
        assert_eq!(key["use"], "sig");
        assert_eq!(key["alg"], "RS256");
        assert_eq!(key["kid"], keys.kid);
        assert!(key["n"].as_str().unwrap().len() > 100);
        assert!(key["e"].as_str().unwrap().len() > 0);
    }

    #[test]
    fn jwks_public_key_can_verify_our_tokens() {
        let (private_pem, public_pem) = generate_test_keypair();
        let keys = CryptoKeys::new(&private_pem, &public_pem).unwrap();

        let now = chrono::Utc::now().timestamp();
        let claims = TestClaims {
            sub: "user-123".into(),
            email: "test@example.com".into(),
            exp: now + 300,
            iat: now,
        };

        let token = keys.sign(&claims, "jwt").unwrap();

        // Verify using the JWKS components (simulating what an OIDC client would do)
        let n_b64 = keys.jwks["keys"][0]["n"].as_str().unwrap();
        let e_b64 = keys.jwks["keys"][0]["e"].as_str().unwrap();

        let n_bytes = URL_SAFE_NO_PAD.decode(n_b64).unwrap();
        let e_bytes = URL_SAFE_NO_PAD.decode(e_b64).unwrap();

        let verifying_key = DecodingKey::from_rsa_raw_components(&n_bytes, &e_bytes);
        let mut validation = Validation::new(Algorithm::RS256);
        validation.validate_exp = true;

        let decoded: TokenData<TestClaims> = decode(&token, &verifying_key, &validation).unwrap();
        assert_eq!(decoded.claims, claims);
    }

    #[test]
    fn verify_upstream_token() {
        let (private_pem, public_pem) = generate_test_keypair();
        let keys = CryptoKeys::new(&private_pem, &public_pem).unwrap();

        let now = chrono::Utc::now().timestamp();
        let upstream_claims = crate::models::UpstreamClaims {
            custom_user_info: crate::models::CustomUserInfo {
                id: "user-uuid-123".into(),
                name: "admin".into(),
                role: "admin".into(),
            },
            exp: now + 300,
            iat: now,
            iss: "admin".into(),
        };

        let header = Header::new(Algorithm::RS256);
        let token = encode(&header, &upstream_claims, &keys.encoding_key).unwrap();

        let decoded: crate::models::UpstreamClaims = keys.verify_upstream(&token).unwrap();
        assert_eq!(decoded.custom_user_info.id, "user-uuid-123");
        assert_eq!(decoded.custom_user_info.role, "admin");
    }
}
