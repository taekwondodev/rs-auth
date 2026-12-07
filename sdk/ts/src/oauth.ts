import { createPkcePair, generateNonce, generateState } from "./pkce.ts";
import { stripTrailingChar } from "./strings.ts";

export interface OAuthClientConfig {
  /** Base URL of the central `rs-auth` instance (e.g. `https://auth.example.com`). */
  authBaseUrl: string;
  /** Registered OAuth 2.1 `client_id`. */
  clientId: string;
  /** Exact-match registered OAuth callback URI. */
  redirectUri: string;
  /** Optional exact-match registered post-logout redirect URI. */
  postLogoutRedirectUri?: string;
  /** Optional custom `fetch` implementation (defaults to `globalThis.fetch`). */
  fetch?: typeof fetch;
}

export interface BuildAuthorizeUrlParams {
  authBaseUrl: string;
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  state: string;
  scope?: string;
  nonce?: string;
}

export interface AuthorizeRequest {
  url: string;
  state: string;
  codeVerifier: string;
  codeChallenge: string;
  nonce?: string;
}

export interface CreateAuthorizeRequestOptions {
  scope?: string;
  /** Pass `true` to auto-generate an OIDC `nonce`, or provide an explicit value. */
  nonce?: boolean | string;
}

export interface OAuthTokenResponse {
  access_token: string;
  token_type: "Bearer";
  expires_in: number;
  /** Present on `grant_type=authorization_code`; omitted on `grant_type=refresh_token` (OIDC Core §12.2). */
  id_token?: string;
  refresh_token: string;
}

export interface ExchangeCodeParams {
  code: string;
  codeVerifier: string;
  redirectUri?: string;
}

export interface BuildLogoutUrlParams {
  authBaseUrl: string;
  clientId?: string;
  postLogoutRedirectUri?: string;
  idTokenHint?: string;
  state?: string;
}

export interface LogoutOptions {
  postLogoutRedirectUri?: string;
  idTokenHint?: string;
  state?: string;
}

export interface ParsedCallback {
  code: string;
  state: string;
}

export class OAuthError extends Error {
  readonly status: number;
  readonly error: string;
  readonly errorDescription: string;

  constructor(status: number, error: string, errorDescription: string) {
    super(errorDescription || error);
    this.name = "OAuthError";
    this.status = status;
    this.error = error;
    this.errorDescription = errorDescription;
  }
}

const LEADING_URI_SCHEME = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//;

function normalizeBaseUrl(baseUrl: string): string {
  const trimmed = stripTrailingChar(baseUrl.trim(), "/");
  if (!trimmed) {
    throw new Error("authBaseUrl cannot be empty");
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error("authBaseUrl must be a valid HTTP(S) URL");
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error("authBaseUrl must use http: or https: protocol");
  }
  if (parsed.search || parsed.hash) {
    throw new Error("authBaseUrl must not contain query parameters or a fragment");
  }
  return trimmed;
}

/**
 * Builds an `rs-auth` `/oauth/authorize` redirect URL with mandatory PKCE `S256`.
 */
export function buildAuthorizeUrl(params: BuildAuthorizeUrlParams): string {
  const base = normalizeBaseUrl(params.authBaseUrl);
  const url = new URL(`${base}/oauth/authorize`);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("client_id", params.clientId);
  url.searchParams.set("redirect_uri", params.redirectUri);
  url.searchParams.set("code_challenge", params.codeChallenge);
  url.searchParams.set("code_challenge_method", "S256");
  url.searchParams.set("state", params.state);
  if (params.scope) {
    url.searchParams.set("scope", params.scope);
  }
  if (params.nonce) {
    url.searchParams.set("nonce", params.nonce);
  }
  return url.toString();
}

/**
 * Builds an `rs-auth` `/oauth/logout` URL for OIDC RP-Initiated Logout.
 */
export function buildLogoutUrl(params: BuildLogoutUrlParams): string {
  const base = normalizeBaseUrl(params.authBaseUrl);
  const url = new URL(`${base}/oauth/logout`);
  if (params.clientId) {
    url.searchParams.set("client_id", params.clientId);
  }
  if (params.postLogoutRedirectUri) {
    url.searchParams.set("post_logout_redirect_uri", params.postLogoutRedirectUri);
  }
  if (params.idTokenHint) {
    url.searchParams.set("id_token_hint", params.idTokenHint);
  }
  if (params.state) {
    url.searchParams.set("state", params.state);
  }
  return url.toString();
}

/**
 * Builds the `application/x-www-form-urlencoded` body for `grant_type=authorization_code`.
 */
export function buildAuthorizationCodeBody(params: {
  code: string;
  clientId: string;
  redirectUri: string;
  codeVerifier: string;
}): URLSearchParams {
  const body = new URLSearchParams();
  body.set("grant_type", "authorization_code");
  body.set("code", params.code);
  body.set("client_id", params.clientId);
  body.set("redirect_uri", params.redirectUri);
  body.set("code_verifier", params.codeVerifier);
  return body;
}

/**
 * Builds the `application/x-www-form-urlencoded` body for `grant_type=refresh_token`.
 */
export function buildRefreshTokenBody(params: {
  refreshToken: string;
  clientId: string;
}): URLSearchParams {
  const body = new URLSearchParams();
  body.set("grant_type", "refresh_token");
  body.set("refresh_token", params.refreshToken);
  body.set("client_id", params.clientId);
  return body;
}

/**
 * Builds the `application/x-www-form-urlencoded` body for `POST /oauth/revoke`.
 */
export function buildRevokeTokenBody(params: {
  token: string;
  clientId: string;
  tokenTypeHint?: "refresh_token" | "access_token";
}): URLSearchParams {
  const body = new URLSearchParams();
  body.set("token", params.token);
  body.set("client_id", params.clientId);
  if (params.tokenTypeHint) {
    body.set("token_type_hint", params.tokenTypeHint);
  }
  return body;
}

/**
 * Parses and validates OAuth 2.1 callback query parameters from a full URL or
 * query string (`window.location.search`), verifying exact `state` equality.
 */
export function parseCallbackParams(
  callbackUrlOrSearch: string,
  expectedState: string,
): ParsedCallback {
  const searchParams = LEADING_URI_SCHEME.test(callbackUrlOrSearch)
    ? new URL(callbackUrlOrSearch).searchParams
    : new URLSearchParams(callbackUrlOrSearch);

  const state = searchParams.get("state");
  if (!state || state !== expectedState) {
    throw new OAuthError(400, "invalid_state", "OAuth callback state mismatch");
  }

  const error = searchParams.get("error");
  if (error) {
    const desc = searchParams.get("error_description") ?? error;
    throw new OAuthError(400, error, desc);
  }

  const code = searchParams.get("code");
  if (!code) {
    throw new OAuthError(400, "invalid_request", "Missing authorization code");
  }

  return { code, state };
}

/**
 * Thin OAuth 2.1 PKCE (`S256`) client for browser, mobile WebView, or SPA apps
 * authenticating against `rs-auth`.
 */
export class OAuthClient {
  private readonly authBaseUrl: string;
  private readonly clientId: string;
  private readonly redirectUri: string;
  private readonly postLogoutRedirectUri: string | undefined;
  private readonly fetchImpl: typeof fetch;
  private readonly inflightRefreshes = new Map<string, Promise<OAuthTokenResponse>>();

  constructor(config: OAuthClientConfig) {
    this.authBaseUrl = normalizeBaseUrl(config.authBaseUrl);
    if (!config.clientId.trim()) {
      throw new Error("clientId cannot be empty");
    }
    if (!config.redirectUri.trim()) {
      throw new Error("redirectUri cannot be empty");
    }
    this.clientId = config.clientId;
    this.redirectUri = config.redirectUri;
    this.postLogoutRedirectUri = config.postLogoutRedirectUri;
    this.fetchImpl = config.fetch ?? globalThis.fetch.bind(globalThis);
  }

  /**
   * Generates a PKCE `S256` pair, CSRF `state`, optional OIDC `nonce`, and
   * the full `/oauth/authorize` redirect URL.
   *
   * Persist `codeVerifier` and `state` (e.g. in `sessionStorage`) before
   * navigating to `url`.
   */
  async createAuthorizeRequest(
    options: CreateAuthorizeRequestOptions = {},
  ): Promise<AuthorizeRequest> {
    const pkce = await createPkcePair();
    const state = generateState();
    let nonce: string | undefined;
    if (options.nonce === true) {
      nonce = generateNonce();
    } else if (typeof options.nonce === "string") {
      nonce = options.nonce;
    }

    const url = buildAuthorizeUrl({
      authBaseUrl: this.authBaseUrl,
      clientId: this.clientId,
      redirectUri: this.redirectUri,
      codeChallenge: pkce.codeChallenge,
      state,
      scope: options.scope,
      nonce,
    });

    return {
      url,
      state,
      codeVerifier: pkce.codeVerifier,
      codeChallenge: pkce.codeChallenge,
      ...(nonce !== undefined ? { nonce } : {}),
    };
  }

  /**
   * Exchanges a single-use authorization code and PKCE `codeVerifier` at
   * `POST /oauth/token`.
   */
  exchangeCode(params: ExchangeCodeParams): Promise<OAuthTokenResponse> {
    const body = buildAuthorizationCodeBody({
      code: params.code,
      clientId: this.clientId,
      redirectUri: params.redirectUri ?? this.redirectUri,
      codeVerifier: params.codeVerifier,
    });
    return this.postTokenEndpoint(body);
  }

  /**
   * Rotates a client-bound refresh token at `POST /oauth/token`.
   *
   * Concurrent calls presenting the same `refreshToken` coalesce onto a single
   * in-flight request so parallel callers do not trigger server-side `Family`
   * reuse revocation.
   */
  refreshToken(refreshToken: string): Promise<OAuthTokenResponse> {
    const existing = this.inflightRefreshes.get(refreshToken);
    if (existing) {
      return existing;
    }

    const body = buildRefreshTokenBody({
      refreshToken,
      clientId: this.clientId,
    });
    const inflight = this.postTokenEndpoint(body).finally(() => {
      this.inflightRefreshes.delete(refreshToken);
    });
    this.inflightRefreshes.set(refreshToken, inflight);
    return inflight;
  }

  /**
   * Revokes a refresh token family at `POST /oauth/revoke`.
   */
  async revokeToken(
    token: string,
    tokenTypeHint: "refresh_token" | "access_token" = "refresh_token",
  ): Promise<void> {
    const body = buildRevokeTokenBody({
      token,
      clientId: this.clientId,
      tokenTypeHint,
    });

    const response = await this.fetchImpl(`${this.authBaseUrl}/oauth/revoke`, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Accept: "application/json",
      },
      body: body.toString(),
    });

    if (!response.ok) {
      throw await parseOAuthError(response);
    }
  }

  /**
   * Builds the `GET /oauth/logout` redirect URL for OIDC RP-Initiated Logout.
   */
  buildLogoutUrl(options: LogoutOptions = {}): string {
    return buildLogoutUrl({
      authBaseUrl: this.authBaseUrl,
      clientId: this.clientId,
      postLogoutRedirectUri: options.postLogoutRedirectUri ?? this.postLogoutRedirectUri,
      idTokenHint: options.idTokenHint,
      state: options.state,
    });
  }

  private async postTokenEndpoint(body: URLSearchParams): Promise<OAuthTokenResponse> {
    const response = await this.fetchImpl(`${this.authBaseUrl}/oauth/token`, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Accept: "application/json",
      },
      body: body.toString(),
    });

    if (!response.ok) {
      throw await parseOAuthError(response);
    }

    return (await response.json()) as OAuthTokenResponse;
  }
}

async function parseOAuthError(response: Response): Promise<OAuthError> {
  try {
    const data = (await response.json()) as {
      error?: string;
      error_description?: string;
      message?: string;
    };
    const code = data.error ?? "request_failed";
    const description = data.error_description ?? data.message ?? response.statusText;
    return new OAuthError(response.status, code, description);
  } catch {
    return new OAuthError(response.status, "request_failed", response.statusText);
  }
}
