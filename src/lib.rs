//! # coops-authy
//!
//! A lightweight, stateless OIDC/OAuth2 provider that authenticates users against the
//! [coops.pt](https://coops.pt) API. Designed as a single binary with no database, no Redis,
//! and all configuration via environment variables.
//!
//! ## Architecture overview
//!
//! ```text
//! ┌─────────────┐         ┌──────────────┐         ┌────────────┐
//! │  OIDC Client │ ──────▶│  coops-authy  │ ──────▶│  coops.pt  │
//! │ (Mattermost, │ ◀──────│  (this crate) │ ◀──────│  API       │
//! │  Rocket.Chat)│         └──────────────┘         └────────────┘
//! └─────────────┘
//! ```
//!
//! Downstream OIDC clients (Mattermost, Rocket.Chat, etc.) talk standard OAuth2/OIDC
//! to coops-authy. coops-authy proxies credentials to coops.pt and translates the
//! response into standard OIDC tokens.
//!
//! ## Module guide
//!
//! The crate is organized as follows:
//!
//! - [`config`] — Loads all configuration from environment variables at startup. Parses
//!   OIDC client registrations from numbered `OIDC_CLIENT_N_*` env vars, loads RSA keys
//!   from PEM strings or file paths, and validates required values.
//!
//! - [`crypto`] — All cryptographic operations. Holds the RSA signing/verification keys,
//!   signs and verifies JWTs (auth codes, id_tokens, access_tokens, session cookies),
//!   and pre-computes the JWKS endpoint response. Also verifies upstream coops.pt JWTs.
//!
//! - [`models`] — Data structures for all JWT claim types (auth codes, id_tokens,
//!   access_tokens, session cookies) and upstream coops.pt API response types.
//!
//! - [`state`] — The shared [`AppState`](state::AppState) passed to all axum handlers.
//!   Wraps config, crypto keys, and the HTTP client in `Arc`s for cheap cloning.
//!
//! - [`upstream`] — HTTP client for the coops.pt API. Two functions: `remote_login`
//!   (POST /auth) and `get_user_details` (GET /users/{id}).
//!
//! - [`routes`] — Axum route handlers implementing the OIDC endpoints:
//!   - `/.well-known/openid-configuration` — OIDC discovery document
//!   - `/.well-known/jwks.json` — public key for token verification
//!   - `/authorize` (GET/POST) — login form, SSO session check, auth code issuance
//!   - `/token` (POST) — exchanges auth codes for id_token + access_token
//!   - `/userinfo` (GET) — returns user claims from an access token
//!   - `/health` (GET) — health check
//!
//! - [`error`] — Unified error type used across all modules.
//!
//! - [`test_support`] — Test helpers for building a test app with mock upstream and
//!   fresh RSA keypair. Used by both unit and integration tests.
//!
//! ## Stateless design
//!
//! The server stores no persistent state. Everything is self-contained in signed JWTs:
//!
//! - **Authorization codes** are signed JWTs with `typ: "auth_code+jwt"` (60s TTL)
//! - **ID tokens** and **access tokens** are signed JWTs with `typ: "jwt"` / `typ: "at+jwt"`
//! - **SSO sessions** are signed JWTs stored in encrypted cookies (`typ: "session+jwt"`)
//! - **Client registrations** come from environment variables
//!
//! Token confusion is prevented by checking the `typ` header on every verification.
//!
//! ## Request flow
//!
//! 1. OIDC client redirects user to `GET /authorize` with standard params
//! 2. If a valid session cookie exists, skip to step 5
//! 3. User sees login form, submits email + password
//! 4. `POST /authorize` calls coops.pt to authenticate, fetches user profile
//! 5. Server issues a signed auth code JWT and redirects back to the client
//! 6. Client exchanges the code at `POST /token` for id_token + access_token
//! 7. Client optionally calls `GET /userinfo` for additional claims

pub mod config;
pub mod crypto;
pub mod error;
pub mod models;
pub mod routes;
pub mod state;
pub mod test_support;
pub mod upstream;
