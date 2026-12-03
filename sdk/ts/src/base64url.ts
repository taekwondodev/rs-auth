import { stripTrailingChar } from "./strings.ts";

const BASE64URL_PATTERN = /^[A-Za-z0-9_-]*={0,2}$/;

/**
 * Encodes binary bytes into RFC 4648 §5 unpadded base64url.
 */
export function encodeBase64Url(input: ArrayBuffer | Uint8Array): string {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCodePoint(byte);
  }
  return stripTrailingChar(btoa(binary).replaceAll("+", "-").replaceAll("/", "_"), "=");
}

/**
 * Decodes an RFC 4648 §5 base64url string (padded or unpadded) into a
 * fresh `Uint8Array` backed by a plain `ArrayBuffer`.
 */
export function decodeBase64Url(input: string): Uint8Array<ArrayBuffer> {
  if (!BASE64URL_PATTERN.test(input)) {
    throw new Error("Invalid base64url string");
  }

  const hasPadding = input.includes("=");
  if (hasPadding && input.length % 4 !== 0) {
    throw new Error("Invalid base64url padding");
  }

  const unpadded = stripTrailingChar(input, "=");
  if (unpadded.length % 4 === 1 || (hasPadding && unpadded.length === 0)) {
    throw new Error("Invalid base64url length");
  }
  if (hasPadding && input.length - unpadded.length !== (4 - (unpadded.length % 4)) % 4) {
    throw new Error("Invalid base64url padding");
  }

  const padLen = (4 - (unpadded.length % 4)) % 4;
  const standard = unpadded.replaceAll("-", "+").replaceAll("_", "/") + "=".repeat(padLen);
  const binary = atob(standard);
  const buffer = new ArrayBuffer(binary.length);
  const bytes = new Uint8Array(buffer);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.codePointAt(i) ?? 0;
  }
  return bytes;
}
