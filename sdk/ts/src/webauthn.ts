import { decodeBase64Url, encodeBase64Url } from "./base64url.ts";

export interface PublicKeyCredentialDescriptorJson {
  type: PublicKeyCredentialType;
  id: string;
  transports?: AuthenticatorTransport[];
}

export interface WebAuthnCreationOptionsJson {
  publicKey: {
    rp: PublicKeyCredentialRpEntity;
    user: {
      id: string;
      name: string;
      displayName: string;
    };
    challenge: string;
    pubKeyCredParams: PublicKeyCredentialParameters[];
    timeout?: number;
    excludeCredentials?: PublicKeyCredentialDescriptorJson[];
    authenticatorSelection?: AuthenticatorSelectionCriteria;
    attestation?: AttestationConveyancePreference;
    extensions?: AuthenticationExtensionsClientInputs;
  };
  mediation?: CredentialMediationRequirement;
}

export interface WebAuthnRequestOptionsJson {
  publicKey: {
    challenge: string;
    timeout?: number;
    rpId?: string;
    allowCredentials?: PublicKeyCredentialDescriptorJson[];
    userVerification?: UserVerificationRequirement;
    extensions?: AuthenticationExtensionsClientInputs;
  };
  mediation?: CredentialMediationRequirement;
}

export interface SerializedRegistrationCredential {
  id: string;
  rawId: string;
  type: "public-key";
  response: {
    attestationObject: string;
    clientDataJSON: string;
    transports?: string[];
  };
  extensions?: AuthenticationExtensionsClientOutputs;
}

export interface SerializedAuthenticationCredential {
  id: string;
  rawId: string;
  type: "public-key";
  response: {
    authenticatorData: string;
    clientDataJSON: string;
    signature: string;
    userHandle: string | null;
  };
  extensions?: AuthenticationExtensionsClientOutputs;
}

export interface BeginCeremonyResponse<TOptions> {
  options: TOptions;
  session_id: string;
}

export interface MessageResponse {
  message: string;
}

export interface TokenResponse {
  message: string;
  access_token: string;
}

export interface CredentialSummary {
  id: string;
  name?: string;
  created_at: string;
  last_used_at?: string;
}

export interface RecoveryCodesResponse {
  codes: string[];
}

/**
 * Minimal browser `navigator.credentials` contract so callers and unit tests
 * can inject a custom `CredentialsContainer` when needed.
 */
export interface CredentialsLike {
  create(options?: CredentialCreationOptions): Promise<Credential | null>;
  get(options?: CredentialRequestOptions): Promise<Credential | null>;
}

export interface PasskeyClientConfig {
  /**
   * Same-origin base URL for `/v1/auth/*` requests. Defaults to `""` (current
   * origin on `auth.<domain>`).
   */
  baseUrl?: string;
  fetch?: typeof fetch;
  credentials?: CredentialsLike;
}

export class AuthApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "AuthApiError";
    this.status = status;
  }
}

/**
 * Converts `rs-server`'s `CreationChallengeResponse` JSON into browser
 * `CredentialCreationOptions` ready for `navigator.credentials.create(...)`.
 */
export function prepareCreationOptions(
  json: WebAuthnCreationOptionsJson,
): CredentialCreationOptions {
  const pk = json.publicKey;
  const publicKey: PublicKeyCredentialCreationOptions = {
    rp: pk.rp,
    user: {
      id: decodeBase64Url(pk.user.id),
      name: pk.user.name,
      displayName: pk.user.displayName,
    },
    challenge: decodeBase64Url(pk.challenge),
    pubKeyCredParams: pk.pubKeyCredParams,
    ...(pk.timeout !== undefined ? { timeout: pk.timeout } : {}),
    ...(pk.excludeCredentials !== undefined
      ? {
          excludeCredentials: pk.excludeCredentials.map((cred) => ({
            type: cred.type,
            id: decodeBase64Url(cred.id),
            ...(cred.transports !== undefined ? { transports: cred.transports } : {}),
          })),
        }
      : {}),
    ...(pk.authenticatorSelection !== undefined
      ? { authenticatorSelection: pk.authenticatorSelection }
      : {}),
    ...(pk.attestation !== undefined ? { attestation: pk.attestation } : {}),
    ...(pk.extensions !== undefined ? { extensions: pk.extensions } : {}),
  };

  return {
    publicKey,
    ...(json.mediation !== undefined ? { mediation: json.mediation } : {}),
  };
}

/**
 * Converts `rs-server`'s `RequestChallengeResponse` JSON into browser
 * `CredentialRequestOptions` ready for `navigator.credentials.get(...)`.
 */
export function prepareRequestOptions(json: WebAuthnRequestOptionsJson): CredentialRequestOptions {
  const pk = json.publicKey;
  const publicKey: PublicKeyCredentialRequestOptions = {
    challenge: decodeBase64Url(pk.challenge),
    ...(pk.timeout !== undefined ? { timeout: pk.timeout } : {}),
    ...(pk.rpId !== undefined ? { rpId: pk.rpId } : {}),
    ...(pk.allowCredentials !== undefined
      ? {
          allowCredentials: pk.allowCredentials.map((cred) => ({
            type: cred.type,
            id: decodeBase64Url(cred.id),
            ...(cred.transports !== undefined ? { transports: cred.transports } : {}),
          })),
        }
      : {}),
    ...(pk.userVerification !== undefined ? { userVerification: pk.userVerification } : {}),
    ...(pk.extensions !== undefined ? { extensions: pk.extensions } : {}),
  };

  return {
    publicKey,
    ...(json.mediation !== undefined ? { mediation: json.mediation } : {}),
  };
}

/**
 * Serializes a `PublicKeyCredential` returned by `navigator.credentials.create`
 * into the unpadded base64url JSON payload expected by `webauthn-rs` (`rs-server`).
 */
export function serializeRegistrationCredential(
  credential: PublicKeyCredential,
): SerializedRegistrationCredential {
  const response = credential.response as AuthenticatorAttestationResponse;
  const transports =
    typeof response.getTransports === "function" ? response.getTransports() : undefined;
  const extensions =
    typeof credential.getClientExtensionResults === "function"
      ? credential.getClientExtensionResults()
      : undefined;

  return {
    id: credential.id,
    rawId: encodeBase64Url(credential.rawId),
    type: "public-key",
    response: {
      attestationObject: encodeBase64Url(response.attestationObject),
      clientDataJSON: encodeBase64Url(response.clientDataJSON),
      ...(transports && transports.length > 0 ? { transports } : {}),
    },
    ...(extensions && Object.keys(extensions).length > 0 ? { extensions } : {}),
  };
}

/**
 * Serializes a `PublicKeyCredential` returned by `navigator.credentials.get`
 * into the unpadded base64url JSON payload expected by `webauthn-rs` (`rs-server`).
 */
export function serializeAuthenticationCredential(
  credential: PublicKeyCredential,
): SerializedAuthenticationCredential {
  const response = credential.response as AuthenticatorAssertionResponse;
  const extensions =
    typeof credential.getClientExtensionResults === "function"
      ? credential.getClientExtensionResults()
      : undefined;

  return {
    id: credential.id,
    rawId: encodeBase64Url(credential.rawId),
    type: "public-key",
    response: {
      authenticatorData: encodeBase64Url(response.authenticatorData),
      clientDataJSON: encodeBase64Url(response.clientDataJSON),
      signature: encodeBase64Url(response.signature),
      userHandle:
        response.userHandle && response.userHandle.byteLength > 0
          ? encodeBase64Url(response.userHandle)
          : null,
    },
    ...(extensions && Object.keys(extensions).length > 0 ? { extensions } : {}),
  };
}

/**
 * Same-origin browser WebAuthn client for `rs-server`'s `/v1/auth/*` endpoints
 * (registration, login, multi-passkey management, and recovery ceremonies).
 */
export class PasskeyClient {
  private readonly baseUrl: string;
  private readonly fetchImpl: typeof fetch;
  private readonly credentialsImpl: CredentialsLike | undefined;

  constructor(config: PasskeyClientConfig = {}) {
    this.baseUrl = (config.baseUrl ?? "").trim().replace(/\/+$/, "");
    this.fetchImpl = config.fetch ?? globalThis.fetch.bind(globalThis);
    this.credentialsImpl = config.credentials;
  }

  /**
   * Registers a new passkey account via `/v1/auth/register/begin` and
   * `/v1/auth/register/finish`.
   */
  async register(username: string, options: { name?: string } = {}): Promise<MessageResponse> {
    const begin = await this.postJson<BeginCeremonyResponse<WebAuthnCreationOptionsJson>>(
      "/v1/auth/register/begin",
      { username },
    );

    const credential = await this.createCredential(begin.options);
    const body: Record<string, unknown> = {
      username,
      session_id: begin.session_id,
      credentials: serializeRegistrationCredential(credential),
    };
    if (options.name !== undefined) {
      body.name = options.name;
    }

    return this.postJson<MessageResponse>("/v1/auth/register/finish", body, {
      includeCredentials: true,
    });
  }

  /**
   * Authenticates with a passkey via `/v1/auth/login/begin` and
   * `/v1/auth/login/finish`, establishing the central SSO `HttpOnly` refresh cookie.
   */
  async login(username: string): Promise<TokenResponse> {
    const begin = await this.postJson<BeginCeremonyResponse<WebAuthnRequestOptionsJson>>(
      "/v1/auth/login/begin",
      { username },
    );

    const credential = await this.getCredential(begin.options);
    return this.postJson<TokenResponse>(
      "/v1/auth/login/finish",
      {
        username,
        session_id: begin.session_id,
        credentials: serializeAuthenticationCredential(credential),
      },
      { includeCredentials: true },
    );
  }

  /**
   * Enrolls an additional passkey on the authenticated account via
   * `/v1/auth/credentials/begin` and `/v1/auth/credentials/finish`.
   */
  async addCredential(
    accessToken: string,
    options: { name?: string } = {},
  ): Promise<MessageResponse> {
    const begin = await this.postJson<BeginCeremonyResponse<WebAuthnCreationOptionsJson>>(
      "/v1/auth/credentials/begin",
      undefined,
      { accessToken },
    );

    const credential = await this.createCredential(begin.options);
    const body: Record<string, unknown> = {
      session_id: begin.session_id,
      credentials: serializeRegistrationCredential(credential),
    };
    if (options.name !== undefined) {
      body.name = options.name;
    }

    return this.postJson<MessageResponse>("/v1/auth/credentials/finish", body, {
      accessToken,
    });
  }

  /**
   * Lists the authenticated user's registered passkeys (`GET /v1/auth/credentials`).
   */
  listCredentials(accessToken: string): Promise<CredentialSummary[]> {
    return this.requestJson<CredentialSummary[]>("GET", "/v1/auth/credentials", {
      accessToken,
    });
  }

  /**
   * Removes one passkey (`DELETE /v1/auth/credentials/{cred_id}`).
   */
  removeCredential(accessToken: string, credentialId: string): Promise<MessageResponse> {
    return this.requestJson<MessageResponse>(
      "DELETE",
      `/v1/auth/credentials/${encodeURIComponent(credentialId)}`,
      { accessToken },
    );
  }

  /**
   * Generates a one-time batch of 10 recovery codes (`POST /v1/auth/recovery/generate`).
   */
  generateRecoveryCodes(accessToken: string): Promise<RecoveryCodesResponse> {
    return this.postJson<RecoveryCodesResponse>("/v1/auth/recovery/generate", undefined, {
      accessToken,
    });
  }

  /**
   * Rotates the recovery-code batch (`POST /v1/auth/recovery/rotate`).
   */
  rotateRecoveryCodes(accessToken: string): Promise<RecoveryCodesResponse> {
    return this.postJson<RecoveryCodesResponse>("/v1/auth/recovery/rotate", undefined, {
      accessToken,
    });
  }

  /**
   * Recovers an account with a recovery code and enrolls a fresh passkey via
   * `/v1/auth/recovery/begin` and `/v1/auth/recovery/finish`.
   */
  async recover(
    username: string,
    recoveryCode: string,
    options: { name?: string } = {},
  ): Promise<MessageResponse> {
    const begin = await this.postJson<BeginCeremonyResponse<WebAuthnCreationOptionsJson>>(
      "/v1/auth/recovery/begin",
      { username, recovery_code: recoveryCode },
    );

    const credential = await this.createCredential(begin.options);
    const body: Record<string, unknown> = {
      username,
      session_id: begin.session_id,
      credentials: serializeRegistrationCredential(credential),
    };
    if (options.name !== undefined) {
      body.name = options.name;
    }

    return this.postJson<MessageResponse>("/v1/auth/recovery/finish", body);
  }

  /**
   * Refreshes the central SSO access token using the `HttpOnly` refresh cookie
   * (`POST /v1/auth/refresh`).
   */
  refreshSession(): Promise<TokenResponse> {
    return this.postJson<TokenResponse>("/v1/auth/refresh", undefined, {
      includeCredentials: true,
    });
  }

  /**
   * Logs out the central SSO browser session (`POST /v1/auth/logout`).
   */
  logoutSession(): Promise<MessageResponse> {
    return this.postJson<MessageResponse>("/v1/auth/logout", undefined, {
      includeCredentials: true,
    });
  }

  private getCredentialsContainer(): CredentialsLike {
    const container =
      this.credentialsImpl ??
      (typeof globalThis.navigator !== "undefined" ? globalThis.navigator.credentials : undefined);
    if (!container) {
      throw new Error("WebAuthn navigator.credentials is not available in this environment");
    }
    return container;
  }

  private async createCredential(
    options: WebAuthnCreationOptionsJson,
  ): Promise<PublicKeyCredential> {
    const cred = await this.getCredentialsContainer().create(prepareCreationOptions(options));
    if (!cred) {
      throw new Error("Authenticator did not return a credential");
    }
    return cred as PublicKeyCredential;
  }

  private async getCredential(options: WebAuthnRequestOptionsJson): Promise<PublicKeyCredential> {
    const cred = await this.getCredentialsContainer().get(prepareRequestOptions(options));
    if (!cred) {
      throw new Error("Authenticator did not return an assertion");
    }
    return cred as PublicKeyCredential;
  }

  private postJson<T>(
    path: string,
    body?: Record<string, unknown>,
    opts: { accessToken?: string; includeCredentials?: boolean } = {},
  ): Promise<T> {
    return this.requestJson<T>("POST", path, { ...opts, body });
  }

  private async requestJson<T>(
    method: "GET" | "POST" | "DELETE",
    path: string,
    opts: {
      body?: Record<string, unknown>;
      accessToken?: string;
      includeCredentials?: boolean;
    } = {},
  ): Promise<T> {
    const headers: Record<string, string> = {
      Accept: "application/json",
    };
    if (opts.body !== undefined) {
      headers["Content-Type"] = "application/json";
    }
    if (opts.accessToken) {
      headers.Authorization = `Bearer ${opts.accessToken}`;
    }

    const response = await this.fetchImpl(`${this.baseUrl}${path}`, {
      method,
      headers,
      ...(opts.body !== undefined ? { body: JSON.stringify(opts.body) } : {}),
      ...(opts.includeCredentials ? { credentials: "include" } : {}),
    });

    if (!response.ok) {
      throw await parseAuthApiError(response);
    }

    return (await response.json()) as T;
  }
}

async function parseAuthApiError(response: Response): Promise<AuthApiError> {
  try {
    const data = (await response.json()) as { message?: string; error?: string };
    return new AuthApiError(response.status, data.message ?? data.error ?? response.statusText);
  } catch {
    return new AuthApiError(response.status, response.statusText);
  }
}
