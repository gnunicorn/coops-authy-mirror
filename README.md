# coops-authy

A lightweight, stateless OIDC/OAuth2 provider that authenticates users against the [coops.pt](https://coops.pt) API. Single binary, no database, all configuration via environment variables.

Built so that services like Mattermost, Rocket.Chat, or any standard OIDC client can use coops.pt credentials for single sign-on without each needing a custom auth backend.

## How it works

```
User clicks "Login with SSO" in Mattermost (or any OIDC client)
  |
  v
coops-authy shows a login form
  |
  v  (email + password)
coops-authy forwards credentials to coops.pt POST /auth
  |
  v  (JWT returned)
coops-authy verifies the JWT, fetches user profile from coops.pt
  |
  v
coops-authy issues standard OIDC tokens back to Mattermost
  |
  v
User is logged in. Session cookie set for SSO across other apps.
```

Fully stateless:
- Authorization codes are short-lived signed JWTs (not stored anywhere)
- SSO sessions are encrypted cookies
- Client registrations are environment variables
- No database, no Redis, no volumes required

## OIDC Endpoints

| Endpoint | Method | Purpose |
|---|---|---|
| `/.well-known/openid-configuration` | GET | Discovery document |
| `/.well-known/jwks.json` | GET | Public key for token verification |
| `/authorize` | GET/POST | Login form + authorization code flow |
| `/token` | POST | Exchange auth code for tokens |
| `/userinfo` | GET | User claims from access token |
| `/health` | GET | Health check |

## Environment Variables

### Required

| Variable | Description |
|---|---|
| `COOPS_PT_API_BASE_URL` | coops.pt API base URL (e.g. `https://api.coops.pt`) |
| `COOPS_PT_API_KEY` | API key for the `Api-Secret` header on user detail requests |
| `COOPS_PT_RSA_PUBLIC_KEY` | PEM-encoded RSA public key to verify coops.pt JWTs. Literal `\n` in the string is converted to newlines, so you can paste PEM keys into env var UIs. |
| `OIDC_ISSUER_URL` | The public URL of this server (e.g. `https://auth.yourdomain.com`). Must match what clients are configured to use. |
| `OIDC_RSA_PRIVATE_KEY` | PEM-encoded RSA private key for signing OIDC tokens. Same `\n` handling as above. |
| `SESSION_SECRET` | A random string (64+ characters) for encrypting session cookies. |

For `COOPS_PT_RSA_PUBLIC_KEY` and `OIDC_RSA_PRIVATE_KEY`, you can alternatively use `_FILE` variants that point to a mounted file:

```
COOPS_PT_RSA_PUBLIC_KEY_FILE=/etc/secrets/coops-pt-public.pem
OIDC_RSA_PRIVATE_KEY_FILE=/etc/secrets/oidc-private.pem
```

### OIDC Clients

Clients are configured with numbered environment variables, starting at 0:

```
OIDC_CLIENT_0_ID=mattermost
OIDC_CLIENT_0_SECRET=your-strong-random-secret
OIDC_CLIENT_0_REDIRECT_URI=https://chat.yourdomain.com/signup/openid/complete

OIDC_CLIENT_1_ID=rocketchat
OIDC_CLIENT_1_SECRET=another-strong-secret
OIDC_CLIENT_1_REDIRECT_URI=https://rocket.yourdomain.com/_oauth/oidc
```

Multiple redirect URIs per client are comma-separated:

```
OIDC_CLIENT_0_REDIRECT_URI=https://app.example.com/cb,https://app.example.com/cb2
```

To add a new service, add 3 env vars and restart.

### Optional

| Variable | Default | Description |
|---|---|---|
| `LISTEN_ADDR` | `0.0.0.0:8080` | Bind address |
| `ID_TOKEN_LIFETIME` | `300` | ID token lifetime in seconds |
| `AUTH_CODE_LIFETIME` | `60` | Authorization code lifetime in seconds |
| `SESSION_LIFETIME` | `86400` | SSO session cookie lifetime in seconds |
| `RUST_LOG` | `coops_authy=info` | Log level (e.g. `coops_authy=debug`) |

## Generating RSA Keys

You need an RSA keypair for signing OIDC tokens (separate from the coops.pt public key):

```bash
# Generate private key
openssl genrsa -out oidc-private.pem 2048

# Extract public key (for reference / if clients need it directly)
openssl rsa -in oidc-private.pem -pubout -out oidc-public.pem
```

Clients discover the public key automatically via the `/.well-known/jwks.json` endpoint.

## Running with Docker

```bash
docker run -d \
  --name coops-authy \
  -p 8080:8080 \
  -e COOPS_PT_API_BASE_URL=https://api.coops.pt \
  -e COOPS_PT_API_KEY=your-api-key \
  -e COOPS_PT_RSA_PUBLIC_KEY="$(cat coops-pt-public.pem)" \
  -e OIDC_ISSUER_URL=https://auth.yourdomain.com \
  -e OIDC_RSA_PRIVATE_KEY="$(cat oidc-private.pem)" \
  -e SESSION_SECRET=$(openssl rand -hex 32) \
  -e OIDC_CLIENT_0_ID=mattermost \
  -e OIDC_CLIENT_0_SECRET=$(openssl rand -hex 16) \
  -e OIDC_CLIENT_0_REDIRECT_URI=https://chat.yourdomain.com/signup/openid/complete \
  coops-authy
```

## Running with Docker Compose

```yaml
services:
  coops-authy:
    build: .
    # or: image: ghcr.io/your-org/coops-authy:latest
    ports:
      - "8080:8080"
    environment:
      COOPS_PT_API_BASE_URL: https://api.coops.pt
      COOPS_PT_API_KEY: your-api-key
      COOPS_PT_RSA_PUBLIC_KEY_FILE: /run/secrets/coops_pt_public_key
      OIDC_ISSUER_URL: https://auth.yourdomain.com
      OIDC_RSA_PRIVATE_KEY_FILE: /run/secrets/oidc_private_key
      SESSION_SECRET: change-me-to-a-64-char-random-string
      OIDC_CLIENT_0_ID: mattermost
      OIDC_CLIENT_0_SECRET: change-me
      OIDC_CLIENT_0_REDIRECT_URI: https://chat.yourdomain.com/signup/openid/complete
    secrets:
      - coops_pt_public_key
      - oidc_private_key
    restart: unless-stopped

secrets:
  coops_pt_public_key:
    file: ./coops-pt-public.pem
  oidc_private_key:
    file: ./oidc-private.pem
```

## Deploying with Coolify

### 1. Create the service

- In Coolify, go to your project and click **Add Resource** > **Docker** (or **Git Repository** if pointing to this repo directly).
- If using Git: point it at this repository. Coolify will detect the `Dockerfile` automatically.
- Set the port to **8080**.

### 2. Configure environment variables

Go to the **Environment Variables** tab and add:

| Key | Value |
|---|---|
| `COOPS_PT_API_BASE_URL` | `https://api.coops.pt` |
| `COOPS_PT_API_KEY` | Your coops.pt API key |
| `COOPS_PT_RSA_PUBLIC_KEY` | Paste the PEM key (Coolify handles multiline; if it doesn't, use `\n` between lines) |
| `OIDC_ISSUER_URL` | The public URL Coolify assigns to this service (e.g. `https://auth.yourdomain.com`) |
| `OIDC_RSA_PRIVATE_KEY` | Paste the PEM private key (same as above) |
| `SESSION_SECRET` | A random 64+ character string (generate with `openssl rand -hex 32`) |
| `OIDC_CLIENT_0_ID` | `mattermost` |
| `OIDC_CLIENT_0_SECRET` | A strong random secret (generate with `openssl rand -hex 16`) |
| `OIDC_CLIENT_0_REDIRECT_URI` | The callback URL from your Mattermost/Rocket.Chat OIDC config |

Alternatively, for PEM keys you can use Coolify's **Storage** feature to mount key files, then use:

| Key | Value |
|---|---|
| `COOPS_PT_RSA_PUBLIC_KEY_FILE` | `/path/to/mounted/coops-pt-public.pem` |
| `OIDC_RSA_PRIVATE_KEY_FILE` | `/path/to/mounted/oidc-private.pem` |

### 3. Set up the domain

In Coolify's **Settings** tab, configure the domain (e.g. `auth.yourdomain.com`). Coolify handles TLS via its built-in reverse proxy. Make sure `OIDC_ISSUER_URL` matches this domain exactly.

### 4. Deploy

Click **Deploy**. Coolify will build the image and start the container. The health check (`/health`) will confirm it's running.

### 5. Verify

Visit `https://auth.yourdomain.com/.well-known/openid-configuration` in your browser. You should see the OIDC discovery document.

### 6. Adding more services later

To connect another app (e.g. Rocket.Chat), just add 3 env vars in Coolify:

```
OIDC_CLIENT_1_ID=rocketchat
OIDC_CLIENT_1_SECRET=another-random-secret
OIDC_CLIENT_1_REDIRECT_URI=https://rocket.yourdomain.com/_oauth/oidc
```

Then redeploy (or restart). No code changes needed.

### Connecting Mattermost

In Mattermost System Console > Authentication > OpenID Connect:

| Setting | Value |
|---|---|
| Discovery Endpoint | `https://auth.yourdomain.com/.well-known/openid-configuration` |
| Client ID | The value of `OIDC_CLIENT_0_ID` |
| Client Secret | The value of `OIDC_CLIENT_0_SECRET` |

### Connecting Rocket.Chat

In Rocket.Chat Administration > OAuth > Add custom oauth:

| Setting | Value |
|---|---|
| URL | `https://auth.yourdomain.com` |
| Token Path | `/token` |
| Identity Path | `/userinfo` |
| Authorize Path | `/authorize` |
| Client ID | Your `OIDC_CLIENT_N_ID` value |
| Client Secret | Your `OIDC_CLIENT_N_SECRET` value |

## Development

```bash
# Run tests
cargo test

# Build release binary
cargo build --release
```

### Manual testing against real coops.pt

This walks through the full OIDC flow locally to verify the coops.pt connection works.

**1. Generate a signing key:**

```bash
openssl genrsa -out oidc-private.pem 2048
```

**2. Start the server:**

```bash
COOPS_PT_API_BASE_URL=https://api.coops.pt \
COOPS_PT_API_KEY=your-real-api-key \
COOPS_PT_RSA_PUBLIC_KEY="$(cat coops-pt-public.pem)" \
OIDC_ISSUER_URL=http://localhost:8080 \
OIDC_RSA_PRIVATE_KEY="$(cat oidc-private.pem)" \
SESSION_SECRET=$(openssl rand -hex 32) \
OIDC_CLIENT_0_ID=test \
OIDC_CLIENT_0_SECRET=test \
OIDC_CLIENT_0_REDIRECT_URI=http://localhost:9999/callback \
cargo run
```

**3. Verify discovery (in another terminal):**

```bash
curl -s http://localhost:8080/.well-known/openid-configuration | jq .
```

**4. Open the login form in a browser:**

```
http://localhost:8080/authorize?response_type=code&client_id=test&redirect_uri=http://localhost:9999/callback&scope=openid&state=test123&nonce=nonce123
```

**5. Enter your real coops.pt credentials.** The browser will redirect to `http://localhost:9999/callback?code=...&state=test123`. Nothing is listening there, so you'll get a connection error — that's expected. Copy the `code` parameter from the URL bar.

**6. Exchange the code for tokens:**

```bash
curl -s -X POST http://localhost:8080/token \
  -d "grant_type=authorization_code&code=PASTE_CODE_HERE&redirect_uri=http://localhost:9999/callback&client_id=test&client_secret=test" \
  | jq .
```

You should see `access_token`, `id_token`, and `token_type: "Bearer"`.

**7. Inspect the id_token claims:**

```bash
echo "PASTE_ID_TOKEN" | cut -d. -f2 | base64 -d 2>/dev/null | jq .
```

This should show `sub`, `email`, `name`, and `preferred_username` from your coops.pt account.

If step 5 redirects with a code, both the coops.pt authentication and user profile fetch work. If step 6 returns tokens, the full OIDC flow is working end to end.

## License

AGPL-3.0-or-later. See [LICENSE](LICENSE).
