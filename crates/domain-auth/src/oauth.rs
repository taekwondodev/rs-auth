use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Single-use authorization code lifetime in Redis (60 seconds).
pub const AUTH_CODE_TTL_SECS: u64 = 60;

/// Mandatory PKCE code challenge transformation method (OAuth 2.1 / RFC 7636).
pub const PKCE_METHOD_S256: &str = "S256";

/// Canonical `DomainError::Unauthorized` marker for confidential/client
/// authentication failures (`401 invalid_client` at the HTTP OAuth boundary).
pub const ERR_INVALID_CLIENT: &str = "invalid_client";

/// Canonical `DomainError::Unauthorized` marker for invalid, expired, or
/// replayed authorization codes and refresh grants (`400 invalid_grant`).
pub const ERR_INVALID_GRANT: &str = "invalid_grant";

const AUTH_CODE_RANDOM_BYTES: usize = 32;
const SHA256_BYTES: usize = 32;
const S256_CHALLENGE_LEN: usize = 43;
const MIN_CODE_VERIFIER_LEN: usize = 43;
const MAX_CODE_VERIFIER_LEN: usize = 128;

/// Generates a 256-bit cryptographically random single-use authorization code
/// encoded as unpadded URL-safe base64 (43 characters).
pub fn generate_authorization_code() -> String {
    let mut bytes = [0u8; AUTH_CODE_RANDOM_BYTES];
    getrandom::fill(&mut bytes).expect("CSPRNG failure generating authorization code");
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Computes the SHA-256 digest of an authorization code encoded as unpadded
/// URL-safe base64, used as the Redis storage key so plaintext codes are never
/// stored in Redis.
pub fn hash_authorization_code(code: &str) -> String {
    let digest = Sha256::digest(code.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

/// Validates that `challenge` is a well-formed unpadded base64url-encoded
/// SHA-256 digest (43 characters decoding to 32 bytes).
pub fn validate_code_challenge_s256(challenge: &str) -> bool {
    if challenge.len() != S256_CHALLENGE_LEN {
        return false;
    }
    if !challenge
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return false;
    }
    let mut buf = [0u8; SHA256_BYTES];
    URL_SAFE_NO_PAD.decode_slice(challenge, &mut buf) == Ok(SHA256_BYTES)
}

/// Validates RFC 7636 §4.1 `code_verifier` grammar: 43..=128 ASCII unreserved
/// characters (`ALPHA / DIGIT / "-" / "." / "_" / "~"`).
pub fn validate_code_verifier(verifier: &str) -> bool {
    let len = verifier.len();
    if !(MIN_CODE_VERIFIER_LEN..=MAX_CODE_VERIFIER_LEN).contains(&len) {
        return false;
    }
    verifier
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

/// Computes `BASE64URL-ENCODE(SHA256(ASCII(code_verifier)))` and compares it in
/// constant time against `expected_challenge`.
pub fn verify_pkce_s256(code_verifier: &str, expected_challenge: &str) -> bool {
    if !validate_code_verifier(code_verifier) || !validate_code_challenge_s256(expected_challenge) {
        return false;
    }
    let digest = Sha256::digest(code_verifier.as_bytes());
    let mut computed = [0u8; S256_CHALLENGE_LEN];
    let Ok(len) = URL_SAFE_NO_PAD.encode_slice(digest, &mut computed) else {
        return false;
    };
    computed[..len].ct_eq(expected_challenge.as_bytes()).into()
}
