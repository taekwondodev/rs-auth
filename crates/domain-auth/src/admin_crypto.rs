use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Minimum length in bytes for operator-supplied high-entropy secrets (Admin API
/// keys and confidential OAuth client secrets).
pub const MIN_SECRET_LEN: usize = 32;

const CLIENT_SECRET_RANDOM_BYTES: usize = 32;
const CLIENT_SECRET_SALT_LEN: usize = 16;
const SHA256_LEN: usize = 32;
const SALTED_HASH_LEN: usize = CLIENT_SECRET_SALT_LEN + SHA256_LEN;

/// SHA-256 digest of a high-entropy Admin API key, used for indexed lookup and
/// constant-time verification without storing plaintext keys.
pub fn hash_api_key(plaintext: &str) -> Vec<u8> {
    Sha256::digest(plaintext.as_bytes()).to_vec()
}

/// Constant-time comparison of a presented Admin API key against its stored
/// SHA-256 digest.
pub fn verify_api_key(plaintext: &str, expected_hash: &[u8]) -> bool {
    if expected_hash.len() != SHA256_LEN {
        return false;
    }
    let actual = Sha256::digest(plaintext.as_bytes());
    actual.as_slice().ct_eq(expected_hash).into()
}

/// Generates a 256-bit cryptographically random confidential OAuth client
/// secret encoded as unpadded URL-safe base64 (43 characters).
pub fn generate_client_secret() -> String {
    let mut bytes = [0u8; CLIENT_SECRET_RANDOM_BYTES];
    getrandom::fill(&mut bytes).expect("CSPRNG failure generating OAuth client secret");
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Salted SHA-256 hash of a confidential OAuth client secret, packed as
/// `16-byte salt || 32-byte SHA-256(salt || secret)` into a single `BYTEA`.
pub fn hash_client_secret(secret: &str) -> Vec<u8> {
    let mut salt = [0u8; CLIENT_SECRET_SALT_LEN];
    getrandom::fill(&mut salt).expect("CSPRNG failure generating client secret salt");
    hash_client_secret_with_salt(secret, &salt)
}

fn hash_client_secret_with_salt(secret: &str, salt: &[u8]) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(salt);
    hasher.update(secret.as_bytes());
    let digest = hasher.finalize();

    let mut out = Vec::with_capacity(SALTED_HASH_LEN);
    out.extend_from_slice(salt);
    out.extend_from_slice(&digest);
    out
}

/// Constant-time verification of a presented confidential client secret against
/// its stored `salt || sha256(salt || secret)` blob.
pub fn verify_client_secret(secret: &str, stored_salt_and_hash: &[u8]) -> bool {
    if stored_salt_and_hash.len() != SALTED_HASH_LEN {
        return false;
    }
    let (salt, expected_digest) = stored_salt_and_hash.split_at(CLIENT_SECRET_SALT_LEN);
    let mut hasher = Sha256::new();
    hasher.update(salt);
    hasher.update(secret.as_bytes());
    let actual_digest = hasher.finalize();
    actual_digest.as_slice().ct_eq(expected_digest).into()
}
