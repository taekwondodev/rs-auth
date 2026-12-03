<p align="center">
  <img src="docs/assets/logo.svg" width="160" alt="A pair of glasses: through the fogged lens a person is a blur, through the clean lens they are sharp">
</p>

<h1 align="center">rs-auth</h1>

<p align="center">
  One passkey account for every app you build.<br>
  Passwordless sign-in across web, mobile, and CLI, with tokens your backends verify on their own.
</p>

<p align="center">
  <a href="https://github.com/taekwondodev/rs-auth/tags"><img src="https://img.shields.io/github/v/tag/taekwondodev/rs-auth?sort=semver&label=version&style=flat-square&labelColor=1f2328&color=2563eb" alt="Latest version"></a>
  <img src="https://img.shields.io/badge/rust-1.100%2B-2563eb?style=flat-square&labelColor=1f2328" alt="Rust 1.100+">
  <img src="https://img.shields.io/badge/edition-2024-2563eb?style=flat-square&labelColor=1f2328" alt="Rust edition 2024">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-2563eb?style=flat-square&labelColor=1f2328" alt="MIT license"></a>
</p>

## Overview

A self-hosted, passwordless login service shared by all your apps.

<p>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/highlights-dark.svg">
  <img src="docs/assets/highlights-light.svg" width="100%" alt="One account for every app. No passwords. No auth code in your apps. Ready to run.">
</picture>
</p>

<p>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/overview-dark.svg">
  <img src="docs/assets/overview-light.svg" width="100%" alt="Apps sign in at rs-auth with a passkey and receive tokens, call your backends with the access token, and backends verify it with cached public keys. rs-auth stores users in PostgreSQL and sessions in Redis.">
</picture>
</p>

## How it works

Standard OAuth 2.1 with PKCE and OpenID Connect, so any OIDC client library works.

<p>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/flow-dark.svg">
  <img src="docs/assets/flow-light.svg" width="100%" alt="Sign-in flow: redirect to /oauth/authorize, confirm with a passkey on /login, exchange the code at /oauth/token, verify with /.well-known/jwks.json.">
</picture>
</p>

| Component | Provides |
|---|---|
| Hosted UI | Login, registration, recovery, passkeys, and GDPR data export / account deletion (`/account`) |
| OAuth / OIDC | `/oauth/*`, OpenID discovery, JWKS |
| Admin API | Apps, access grants, account disable/delete, session revocation (private port) |
| Encrypted backups | Scheduled AES-256-GCM Postgres dumps, retention pruning, and erasure-replaying `restore` |
| [TypeScript SDK](sdk/ts/README.md) | Browser sign-in flow and passkey ceremonies |
| [Rust verifier](crates/rs-auth-verifier/README.md) | Token verification for Rust backends, with an Axum extractor |

<p align="center">
  <img src="docs/assets/hosted-ui-login.png" width="49%" alt="Hosted UI sign-in page">
  <img src="docs/assets/hosted-ui-register.png" width="49%" alt="Hosted UI account creation page">
</p>

## Quick start

Requires macOS or Linux, Docker Compose v2, Git, OpenSSL, Perl, curl, and a browser with passkey support.

```sh
git clone https://github.com/taekwondodev/rs-auth.git && cd rs-auth
cp .env.example .env
perl -pi -e "s|^JWT_SECRET_KEY=.*|JWT_SECRET_KEY=$(openssl rand -base64 32)|" .env
perl -pi -e "s|^BACKUP_ENCRYPTION_KEY=.*|BACKUP_ENCRYPTION_KEY=$(openssl rand -base64 32)|" .env
echo 'OAUTH_SEED_CLIENTS=[{"client_id":"demo","name":"Demo app","redirect_uris":["http://localhost:3000/callback"]}]' >> .env
docker compose up -d

curl http://localhost:8080/.well-known/openid-configuration
```

The last command returns the discovery document once the service is up. Stop it with `docker compose down`.

`compose.yaml` pulls the pre-built image from `ghcr.io/taekwondodev/rs-auth` (set `RS_AUTH_TAG` to pin a specific tag instead of `latest`).

## Sign in to the demo app

```sh
VERIFIER=$(openssl rand -hex 32)
CHALLENGE=$(printf %s "$VERIFIER" | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '=')
open "http://localhost:8080/oauth/authorize?response_type=code&client_id=demo&redirect_uri=http://localhost:3000/callback&code_challenge=$CHALLENGE&code_challenge_method=S256&state=demo&scope=openid"
# Linux: use xdg-open instead of open
```

```sh
# 1. In the browser, click "Create an account" and create a passkey.
# 2. The browser lands on localhost:3000/callback?code=... (the page itself does not load).
# 3. Paste the code below within 60 seconds.
curl http://localhost:8080/oauth/token \
  -d grant_type=authorization_code \
  -d client_id=demo \
  -d redirect_uri=http://localhost:3000/callback \
  -d code_verifier=$VERIFIER \
  -d code=PASTE_CODE_HERE
```

## Use it in your app

Build the TypeScript SDK and install it into your app:

```sh
npm install --prefix sdk/ts && npm run build --prefix sdk/ts
cd /path/to/your-app && npm install /path/to/rs-auth/sdk/ts
```

```ts
import { OAuthClient, parseCallbackParams } from "@rs-auth/sdk";

const oauth = new OAuthClient({
  authBaseUrl: "http://localhost:8080",
  clientId: "demo",
  redirectUri: "http://localhost:3000/callback",
});

export async function signIn() {
  const request = await oauth.createAuthorizeRequest({ scope: "openid" });
  sessionStorage.setItem("pkce", JSON.stringify(request));
  location.assign(request.url);
}

export async function handleCallback() {
  const { codeVerifier, state } = JSON.parse(sessionStorage.getItem("pkce") ?? "{}");
  const { code } = parseCallbackParams(location.search, state);
  return oauth.exchangeCode({ code, codeVerifier });
}
```

On the backend, verify tokens with the [Rust verifier](crates/rs-auth-verifier/README.md) or any JWT library that supports EdDSA and JWKS.

## Back up and restore

Scheduled AES-256-GCM PostgreSQL backups run automatically via the `backup` service with retention pruning. Run a manual backup or restore with automatic GDPR erasure replay:

```sh
docker compose run --rm backup /bin/server backup
docker compose stop server backup
docker compose run --rm backup /bin/server restore /var/backups/rs-auth/<backup-file>.pgdump.enc
docker compose start server backup
```

## Documentation

- [Features and architecture](docs/features.md): full feature list and crate layout
- [Operations](docs/operations.md): production config, reverse proxy, monitoring
- [Architecture decisions](docs/adr): why it is built this way
- [Contributing](AGENTS.md): development rules and checks

## License

[MIT](LICENSE)
