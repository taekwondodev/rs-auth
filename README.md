<p align="center">
  <img src="docs/assets/logo.svg" width="180" alt="A pair of fogged glasses being wiped clean">
</p>

<h1 align="center">rs-auth</h1>

<p align="center">
  One passkey account for every app you build.<br>
  Passwordless sign-in across web, mobile, and CLI, with tokens your backends verify on their own.
</p>

<p align="center">
  <a href="https://github.com/taekwondodev/rs-auth/tags"><img src="https://img.shields.io/github/v/tag/taekwondodev/rs-auth?sort=semver&label=version" alt="Latest version"></a>
  <img src="https://img.shields.io/badge/rust-1.100%2B-orange?logo=rust" alt="Rust 1.100+">
  <img src="https://img.shields.io/badge/edition-2024-blue" alt="Rust edition 2024">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green" alt="MIT license"></a>
</p>

---

## What it does

`rs-auth` is a self-hosted login service for all your apps.

- **One account everywhere**: users sign in once with a passkey (Face ID, Touch ID, Windows Hello, or a security key) and reuse it across web apps on different domains, mobile apps, and CLIs.
- **No passwords**: there is nothing to leak or phish. Lost devices are covered by single-use recovery codes.
- **No auth code in your apps**: your apps redirect to `rs-auth` and get tokens back. Your backends check those tokens locally with public keys.
- **Ready to use**: login pages, OAuth endpoints, and an admin API are built in.

```mermaid
flowchart LR
    subgraph apps["Your apps"]
        web1["Web app<br/>app-one.com"]
        web2["Web app<br/>app-two.io"]
        mobile["Mobile app"]
        cli["CLI"]
    end
    auth["rs-auth<br/>auth.example.com"]
    api["Your backends"]
    db[("PostgreSQL<br/>users, passkeys")]
    cache[("Redis<br/>sessions")]

    apps -- "1. sign in with a passkey" --> auth
    auth -- "2. tokens" --> apps
    apps -- "3. API call + token" --> api
    api -. "verify with public keys" .-> auth
    auth --- db
    auth --- cache
```

## How it works

`rs-auth` speaks standard **OAuth 2.1 + PKCE** and **OpenID Connect**, so it works with any OIDC client library.

```mermaid
sequenceDiagram
    actor user as User
    participant app as Your app
    participant auth as rs-auth
    participant api as Your backend

    user->>app: Click "Sign in"
    app->>auth: Redirect to /oauth/authorize
    auth->>user: Show login page
    user->>auth: Confirm with passkey
    auth->>app: Redirect back with a one-time code
    app->>auth: Exchange code at /oauth/token
    auth->>app: Access, ID, and refresh tokens
    app->>api: Request with access token
    api->>auth: Fetch public keys, then cache (/.well-known/jwks.json)
    api->>app: Response
```

| Part | What you get |
|---|---|
| Hosted UI | Login, registration, recovery, and passkey management pages |
| OAuth / OIDC | `/oauth/*`, `/.well-known/openid-configuration`, `/.well-known/jwks.json` |
| Admin API | Register apps, grant access, disable users, revoke sessions (private port) |
| [TypeScript SDK](sdk/ts/README.md) | Browser helper for the sign-in flow and passkeys |
| [Rust verifier](crates/rs-auth-verifier/README.md) | Token check for Rust backends, with an Axum extractor |

Tokens are signed with **EdDSA** or post-quantum **ML-DSA**, chosen per app.

<p align="center">
  <img src="docs/assets/hosted-ui-login.png" width="45%" alt="Hosted UI sign-in page">
  &nbsp;
  <img src="docs/assets/hosted-ui-register.png" width="45%" alt="Hosted UI account creation page">
</p>

## Quick start

**Prerequisites**

- macOS or Linux with bash or zsh
- Docker with Compose v2
- Git, OpenSSL, Perl, curl
- A browser with passkey support

**Run**

```sh
git clone https://github.com/taekwondodev/rs-auth.git
cd rs-auth
cp .env.example .env
perl -pi -e "s|^JWT_SECRET_KEY=.*|JWT_SECRET_KEY=$(openssl rand -base64 32)|" .env
echo 'OAUTH_SEED_CLIENTS=[{"client_id":"demo","name":"Demo app","redirect_uris":["http://localhost:3000/callback"]}]' >> .env
docker compose up -d --build
```

**Check**

```sh
curl http://localhost:8080/.well-known/openid-configuration
```

**Sign in to the demo app**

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

**Stop**

```sh
docker compose down
```

## Use it in your app

**Install the TypeScript SDK**

```sh
npm install --prefix sdk/ts
npm run build --prefix sdk/ts
cd /path/to/your-app
npm install /path/to/rs-auth/sdk/ts
```

**Sign in**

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

More: [TypeScript SDK](sdk/ts/README.md) · [Rust verifier](crates/rs-auth-verifier/README.md)

## Learn more

- [Features and architecture](docs/features.md)
- [Operations: production config, reverse proxy, monitoring](docs/operations.md)
- [Architecture decisions](docs/adr)
- [Contributing and development rules](AGENTS.md)

## License

[MIT](LICENSE)
