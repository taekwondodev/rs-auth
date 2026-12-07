# `@rs-auth/sdk`

Thin, zero-runtime-dependency TypeScript browser SDK for `rs-auth`:

- **OAuth 2.1 + PKCE (`S256`)**: cryptographically random `code_verifier`, SHA-256 `code_challenge`, `state`/`nonce` helpers, `/oauth/authorize` URL builder, callback `state` validation, `/oauth/token` code exchange & single-flight deduplicated refresh, `/oauth/revoke`, and `/oauth/logout` URL builder.
- **Same-origin WebAuthn passkeys (`/v1/auth/*`)**: `base64url` <-> `ArrayBuffer` conversion helpers and `PasskeyClient` wrappers for registration, login, add/list/remove passkeys, and account recovery ceremonies.

## Drop-in Frontend Setup (OAuth 2.1 PKCE)

Use `OAuthClient` from any web app on its own domain (`https://app.example.com`) talking to your central `rs-auth` (`https://auth.example.com`):

```ts
import { OAuthClient, parseCallbackParams } from "@rs-auth/sdk";

const oauth = new OAuthClient({
  authBaseUrl: "https://auth.example.com",
  clientId: "my-web-app",
  redirectUri: "https://app.example.com/auth/callback",
  postLogoutRedirectUri: "https://app.example.com/",
});

// 1. Start login (redirect user to central rs-auth)
export async function startLogin() {
  const req = await oauth.createAuthorizeRequest({ scope: "openid profile", nonce: true });
  sessionStorage.setItem("pkce_verifier", req.codeVerifier);
  sessionStorage.setItem("oauth_state", req.state);
  window.location.assign(req.url);
}

// 2. Handle callback on /auth/callback
export async function completeLogin() {
  const expectedState = sessionStorage.getItem("oauth_state") ?? "";
  const codeVerifier = sessionStorage.getItem("pkce_verifier") ?? "";
  const { code } = parseCallbackParams(window.location.search, expectedState);

  sessionStorage.removeItem("oauth_state");
  sessionStorage.removeItem("pkce_verifier");

  const tokens = await oauth.exchangeCode({ code, codeVerifier });
  // Send `Authorization: Bearer ${tokens.access_token}` to your backend.
  return tokens;
}

// 3. Refresh & logout
// Concurrent calls to `oauth.refreshToken(...)` with the same refresh token
// coalesce into a single in-flight `/oauth/token` request so parallel tabs or
// API retries never trip server-side refresh token reuse detection.
export async function refresh(refreshToken: string) {
  return oauth.refreshToken(refreshToken);
}

export async function logout(refreshToken: string, idToken?: string) {
  await oauth.revokeToken(refreshToken);
  window.location.assign(oauth.buildLogoutUrl({ idTokenHint: idToken }));
}
```

## Same-Origin WebAuthn Passkey Ceremonies (`/v1/auth/*`)

For the central auth frontend served on `auth.<domain>` (same origin as `rs-auth`):

```ts
import { PasskeyClient } from "@rs-auth/sdk";

const passkeys = new PasskeyClient();

// Register a new user with a passkey
await passkeys.register("alice", { name: "MacBook Pro" });

// Sign in (sets the central SSO HttpOnly refresh cookie + returns access_token)
const { access_token } = await passkeys.login("alice");

// Manage passkeys on the authenticated account
await passkeys.addCredential(access_token, { name: "YubiKey" });
const credentials = await passkeys.listCredentials(access_token);
await passkeys.removeCredential(access_token, credentials[0]!.id);

// Generate recovery codes & recover an account
const { codes } = await passkeys.generateRecoveryCodes(access_token);
await passkeys.recover("alice", codes[0]!, { name: "Replacement Phone" });
```

## Linting, Typechecking, and Testing

Requires Node.js >= 22.6 (zero runtime dependencies; Biome and TypeScript are dev-only):

```sh
cd sdk/ts
npm install
npm run lint
npm run typecheck
npm test
# or run everything together:
npm run check
```
