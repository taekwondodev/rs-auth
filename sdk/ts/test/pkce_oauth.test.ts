import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  buildAuthorizationCodeBody,
  buildAuthorizeUrl,
  buildLogoutUrl,
  buildRefreshTokenBody,
  buildRevokeTokenBody,
  computeCodeChallengeS256,
  createPkcePair,
  decodeBase64Url,
  encodeBase64Url,
  generateCodeVerifier,
  generateNonce,
  generateState,
  OAuthClient,
  OAuthError,
  parseCallbackParams,
} from "../src/index.ts";

describe("base64url", () => {
  it("round-trips binary bytes without padding", () => {
    const raw = new Uint8Array([0, 1, 2, 251, 252, 253, 254, 255]);
    const encoded = encodeBase64Url(raw);
    assert.equal(encoded, "AAEC-_z9_v8");
    assert.equal(encoded.includes("+"), false);
    assert.equal(encoded.includes("/"), false);
    assert.equal(encoded.includes("="), false);
    assert.deepEqual(decodeBase64Url(encoded), raw);
  });

  it("rejects non-base64url characters, malformed padding, and invalid lengths", () => {
    assert.throws(() => decodeBase64Url("abc+def/"), /Invalid base64url/);
    assert.throws(() => decodeBase64Url("a"), /Invalid base64url length/);
    assert.throws(() => decodeBase64Url("AAAA=="), /Invalid base64url padding/);
    assert.throws(() => decodeBase64Url("AA="), /Invalid base64url padding/);
    assert.throws(() => decodeBase64Url("=="), /Invalid base64url padding/);
  });
});

describe("PKCE S256", () => {
  it("matches RFC 7636 Appendix B test vector", async () => {
    const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const expectedChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    assert.equal(await computeCodeChallengeS256(verifier), expectedChallenge);
  });

  it("generates RFC 7636 compliant code_verifier, challenge, state, and nonce", async () => {
    const pair = await createPkcePair();
    assert.equal(pair.codeChallengeMethod, "S256");
    assert.equal(pair.codeVerifier.length, 43);
    assert.equal(pair.codeChallenge.length, 43);
    assert.match(pair.codeVerifier, /^[A-Za-z0-9_-]{43}$/);
    assert.match(pair.codeChallenge, /^[A-Za-z0-9_-]{43}$/);
    assert.equal(await computeCodeChallengeS256(pair.codeVerifier), pair.codeChallenge);

    const s1 = generateState();
    const s2 = generateState();
    assert.notEqual(s1, s2);
    assert.match(s1, /^[A-Za-z0-9_-]{32}$/);
    assert.match(generateNonce(), /^[A-Za-z0-9_-]{32}$/);
  });

  it("rejects out-of-range code_verifier inputs", async () => {
    assert.throws(() => generateCodeVerifier(16), RangeError);
    await assert.rejects(() => computeCodeChallengeS256("too-short"), /43\.\.=128/);
    await assert.rejects(() => computeCodeChallengeS256(`${"a".repeat(42)}!`), /43\.\.=128/);
  });
});

describe("OAuth 2.1 URL and payload formatting", () => {
  it("builds /oauth/authorize URL with mandatory S256 PKCE parameters", () => {
    const url = new URL(
      buildAuthorizeUrl({
        authBaseUrl: "https://auth.example.com/",
        clientId: "web-app",
        redirectUri: "https://app.example.com/callback",
        codeChallenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        state: "csrf-123",
        scope: "openid profile",
        nonce: "nonce-456",
      }),
    );

    assert.equal(url.origin, "https://auth.example.com");
    assert.equal(url.pathname, "/oauth/authorize");
    assert.equal(url.searchParams.get("response_type"), "code");
    assert.equal(url.searchParams.get("client_id"), "web-app");
    assert.equal(url.searchParams.get("redirect_uri"), "https://app.example.com/callback");
    assert.equal(
      url.searchParams.get("code_challenge"),
      "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
    );
    assert.equal(url.searchParams.get("code_challenge_method"), "S256");
    assert.equal(url.searchParams.get("state"), "csrf-123");
    assert.equal(url.searchParams.get("scope"), "openid profile");
    assert.equal(url.searchParams.get("nonce"), "nonce-456");

    assert.throws(
      () =>
        buildAuthorizeUrl({
          authBaseUrl: "javascript:alert(1)//",
          clientId: "web-app",
          redirectUri: "https://app.example.com/callback",
          codeChallenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
          state: "csrf-123",
        }),
      /http: or https:/,
    );
  });

  it("validates callback state, handles :// inside query values, and surfaces OAuth errors", () => {
    const parsed = parseCallbackParams(
      "https://app.example.com/callback?code=auth-code-1&state=expected-state",
      "expected-state",
    );
    assert.deepEqual(parsed, { code: "auth-code-1", state: "expected-state" });

    const parsedSearch = parseCallbackParams(
      "?code=auth-code-2&state=expected-state&ref=https://docs.example.com/help",
      "expected-state",
    );
    assert.deepEqual(
      parsedSearch,
      { code: "auth-code-2", state: "expected-state" },
      "a query string with :// inside a param value must not be parsed as a full URL",
    );

    assert.throws(
      () => parseCallbackParams("?code=auth-code-1&state=wrong", "expected-state"),
      (err: unknown) => err instanceof OAuthError && err.error === "invalid_state",
    );

    assert.throws(
      () =>
        parseCallbackParams(
          "?error=access_denied&error_description=Untrusted+phishing+text",
          "expected-state",
        ),
      (err: unknown) => err instanceof OAuthError && err.error === "invalid_state",
      "an error redirect without matching state is rejected before trusting error_description",
    );

    assert.throws(
      () =>
        parseCallbackParams(
          "?error=access_denied&error_description=See+https://auth.example.com/help&state=expected-state",
          "expected-state",
        ),
      (err: unknown) =>
        err instanceof OAuthError &&
        err.error === "access_denied" &&
        err.errorDescription === "See https://auth.example.com/help",
      "an error redirect with matching state surfaces the OAuthError, URL included",
    );
  });

  it("formats form-urlencoded bodies for code exchange, refresh, and revoke", () => {
    const exchangeBody = buildAuthorizationCodeBody({
      code: "code-xyz",
      clientId: "web-app",
      redirectUri: "https://app.example.com/callback",
      codeVerifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
    });
    assert.equal(exchangeBody.get("grant_type"), "authorization_code");
    assert.equal(exchangeBody.get("code"), "code-xyz");
    assert.equal(exchangeBody.get("client_id"), "web-app");
    assert.equal(exchangeBody.get("redirect_uri"), "https://app.example.com/callback");
    assert.equal(exchangeBody.get("code_verifier"), "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");

    const refreshBody = buildRefreshTokenBody({
      refreshToken: "rt-1",
      clientId: "web-app",
    });
    assert.equal(refreshBody.get("grant_type"), "refresh_token");
    assert.equal(refreshBody.get("refresh_token"), "rt-1");
    assert.equal(refreshBody.get("client_id"), "web-app");

    const revokeBody = buildRevokeTokenBody({
      token: "rt-1",
      clientId: "web-app",
      tokenTypeHint: "refresh_token",
    });
    assert.equal(revokeBody.get("token"), "rt-1");
    assert.equal(revokeBody.get("client_id"), "web-app");
    assert.equal(revokeBody.get("token_type_hint"), "refresh_token");
  });

  it("builds /oauth/logout URL with optional OIDC RP-Initiated Logout params", () => {
    const url = new URL(
      buildLogoutUrl({
        authBaseUrl: "https://auth.example.com",
        clientId: "web-app",
        postLogoutRedirectUri: "https://app.example.com/signed-out",
        idTokenHint: "id-tok",
        state: "bye-1",
      }),
    );
    assert.equal(url.pathname, "/oauth/logout");
    assert.equal(url.searchParams.get("client_id"), "web-app");
    assert.equal(
      url.searchParams.get("post_logout_redirect_uri"),
      "https://app.example.com/signed-out",
    );
    assert.equal(url.searchParams.get("id_token_hint"), "id-tok");
    assert.equal(url.searchParams.get("state"), "bye-1");
  });

  it("executes code exchange, refresh, revoke, and parses OAuth errors via OAuthClient", async () => {
    const calls: Array<{ url: string; method: string; contentType: string | null; body: string }> =
      [];

    const mockFetch: typeof fetch = (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      const headers = new Headers(init?.headers);
      calls.push({
        url,
        method: init?.method ?? "GET",
        contentType: headers.get("Content-Type"),
        body: String(init?.body ?? ""),
      });

      if (url.endsWith("/oauth/revoke")) {
        return Promise.resolve(new Response(null, { status: 200 }));
      }
      if (String(init?.body).includes("refresh_token=expired")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              error: "invalid_grant",
              error_description: "Invalid or expired grant",
            }),
            { status: 400, headers: { "Content-Type": "application/json" } },
          ),
        );
      }

      const isRefresh = String(init?.body).includes("grant_type=refresh_token");
      return Promise.resolve(
        new Response(
          JSON.stringify({
            access_token: isRefresh ? "at-2" : "at-1",
            token_type: "Bearer",
            expires_in: 300,
            ...(isRefresh ? {} : { id_token: "id-1" }),
            refresh_token: "rt-2",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
      );
    };

    const client = new OAuthClient({
      authBaseUrl: "https://auth.example.com",
      clientId: "web-app",
      redirectUri: "https://app.example.com/callback",
      postLogoutRedirectUri: "https://app.example.com/",
      fetch: mockFetch,
    });

    const authReq = await client.createAuthorizeRequest({ scope: "openid", nonce: true });
    assert.ok(authReq.nonce);
    const authUrl = new URL(authReq.url);
    assert.equal(authUrl.searchParams.get("code_challenge"), authReq.codeChallenge);
    assert.equal(authUrl.searchParams.get("state"), authReq.state);
    assert.equal(authUrl.searchParams.get("nonce"), authReq.nonce);

    const tokens = await client.exchangeCode({
      code: "code-1",
      codeVerifier: authReq.codeVerifier,
    });
    assert.equal(tokens.access_token, "at-1");
    assert.equal(tokens.id_token, "id-1");
    assert.equal(calls[0]!.url, "https://auth.example.com/oauth/token");
    assert.equal(calls[0]!.contentType, "application/x-www-form-urlencoded");
    const sentExchange = new URLSearchParams(calls[0]!.body);
    assert.equal(sentExchange.get("grant_type"), "authorization_code");
    assert.equal(sentExchange.get("code_verifier"), authReq.codeVerifier);

    const refreshed = await client.refreshToken("rt-1");
    assert.equal(refreshed.access_token, "at-2");
    assert.equal(refreshed.id_token, undefined);
    const sentRefresh = new URLSearchParams(calls[1]!.body);
    assert.equal(sentRefresh.get("grant_type"), "refresh_token");
    assert.equal(sentRefresh.get("refresh_token"), "rt-1");

    await client.revokeToken("rt-2");
    assert.equal(calls[2]!.url, "https://auth.example.com/oauth/revoke");
    const sentRevoke = new URLSearchParams(calls[2]!.body);
    assert.equal(sentRevoke.get("token"), "rt-2");
    assert.equal(sentRevoke.get("token_type_hint"), "refresh_token");

    await assert.rejects(
      () => client.refreshToken("expired"),
      (err: unknown) =>
        err instanceof OAuthError && err.status === 400 && err.error === "invalid_grant",
    );

    const logoutUrl = new URL(client.buildLogoutUrl({ state: "st-logout" }));
    assert.equal(
      logoutUrl.searchParams.get("post_logout_redirect_uri"),
      "https://app.example.com/",
    );
    assert.equal(logoutUrl.searchParams.get("state"), "st-logout");
  });

  it("coalesces concurrent refreshToken calls for the same refresh token into one fetch", async () => {
    let fetchCount = 0;
    let releaseFirst!: () => void;
    const gate = new Promise<void>((resolve) => {
      releaseFirst = resolve;
    });

    const mockFetch: typeof fetch = async () => {
      fetchCount += 1;
      const callNum = fetchCount;
      if (callNum === 1) {
        await gate;
      }
      return new Response(
        JSON.stringify({
          access_token: `at-${callNum}`,
          token_type: "Bearer",
          expires_in: 300,
          refresh_token: `rt-next-${callNum}`,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    };

    const client = new OAuthClient({
      authBaseUrl: "https://auth.example.com",
      clientId: "web-app",
      redirectUri: "https://app.example.com/callback",
      fetch: mockFetch,
    });

    const p1 = client.refreshToken("rt-shared");
    const p2 = client.refreshToken("rt-shared");
    releaseFirst();

    const [r1, r2] = await Promise.all([p1, p2]);
    assert.equal(fetchCount, 1);
    assert.equal(r1.access_token, "at-1");
    assert.equal(r2.access_token, "at-1");
    assert.equal(r1.refresh_token, "rt-next-1");
    assert.equal(r2.refresh_token, "rt-next-1");

    const r3 = await client.refreshToken("rt-shared");
    assert.equal(fetchCount, 2);
    assert.equal(r3.access_token, "at-2");
  });
});
