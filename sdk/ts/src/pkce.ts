import { encodeBase64Url } from "./base64url.ts";

const MIN_VERIFIER_LEN = 43;
const MAX_VERIFIER_LEN = 128;
const VERIFIER_CHARSET = /^[A-Za-z0-9\-._~]+$/;

export interface PkcePair {
  codeVerifier: string;
  codeChallenge: string;
  codeChallengeMethod: "S256";
}

function getWebCrypto(): Crypto {
  if (typeof globalThis.crypto === "undefined" || !globalThis.crypto.subtle) {
    throw new Error("Web Crypto API (crypto.subtle) is required for PKCE S256");
  }
  return globalThis.crypto;
}

/**
 * Generates an RFC 7636 §4.1 `code_verifier` (43..=128 unreserved ASCII chars).
 *
 * Defaults to 32 random bytes (256 bits of entropy -> 43 base64url characters).
 */
export function generateCodeVerifier(byteLength = 32): string {
  if (!Number.isInteger(byteLength) || byteLength < 32 || byteLength > 96) {
    throw new RangeError("byteLength must be an integer between 32 and 96");
  }
  const bytes = new Uint8Array(byteLength);
  getWebCrypto().getRandomValues(bytes);
  return encodeBase64Url(bytes);
}

/**
 * Computes `BASE64URL(SHA-256(ASCII(codeVerifier)))` per RFC 7636 §4.2.
 */
export async function computeCodeChallengeS256(codeVerifier: string): Promise<string> {
  if (
    codeVerifier.length < MIN_VERIFIER_LEN ||
    codeVerifier.length > MAX_VERIFIER_LEN ||
    !VERIFIER_CHARSET.test(codeVerifier)
  ) {
    throw new Error("codeVerifier must be 43..=128 RFC 7636 unreserved ASCII characters");
  }

  const data = new TextEncoder().encode(codeVerifier);
  const digest = await getWebCrypto().subtle.digest("SHA-256", data);
  return encodeBase64Url(digest);
}

/**
 * Generates a fresh PKCE `S256` `(codeVerifier, codeChallenge)` pair.
 */
export async function createPkcePair(byteLength = 32): Promise<PkcePair> {
  const codeVerifier = generateCodeVerifier(byteLength);
  const codeChallenge = await computeCodeChallengeS256(codeVerifier);
  return {
    codeVerifier,
    codeChallenge,
    codeChallengeMethod: "S256",
  };
}

/**
 * Generates a cryptographically random unpadded base64url OAuth `state` token.
 */
export function generateState(byteLength = 24): string {
  if (!Number.isInteger(byteLength) || byteLength < 16 || byteLength > 64) {
    throw new RangeError("byteLength must be an integer between 16 and 64");
  }
  const bytes = new Uint8Array(byteLength);
  getWebCrypto().getRandomValues(bytes);
  return encodeBase64Url(bytes);
}

/**
 * Generates a cryptographically random unpadded base64url OIDC `nonce` token.
 */
export function generateNonce(byteLength = 24): string {
  return generateState(byteLength);
}
