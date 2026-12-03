use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::DecodingKey;
use serde::{Deserialize, Serialize};

use crate::VerifierError;

const ED25519_PUBLIC_KEY_LEN: usize = 32;

/// RFC 7517 JSON Web Key Set payload returned by `GET /.well-known/jwks.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Jwks {
    pub keys: Vec<Jwk>,
}

/// Individual JWK entry parsed from a JWKS document.
///
/// Unknown fields and non-Ed25519 key types (such as future post-quantum
/// `AKP` / `ML-DSA` keys) are preserved/ignored during deserialization so key
/// rings can introduce new algorithms without breaking existing verifiers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Jwk {
    pub kty: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alg: Option<String>,
    #[serde(rename = "use", default, skip_serializing_if = "Option::is_none")]
    pub key_use: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crv: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x: Option<String>,
}

impl Jwks {
    /// Parses a JWKS document from JSON bytes.
    pub fn from_json_slice(bytes: &[u8]) -> Result<Self, VerifierError> {
        serde_json::from_slice(bytes)
            .map_err(|e| VerifierError::InvalidJwks(format!("malformed JWKS JSON: {e}")))
    }

    /// Parses a JWKS document from a JSON string.
    pub fn from_json_str(json: &str) -> Result<Self, VerifierError> {
        Self::from_json_slice(json.as_bytes())
    }
}

/// Async port for fetching a JWKS document.
///
/// Kept generic with static dispatch so production callers can use
/// [`crate::ReqwestJwksFetcher`] while unit tests inject deterministic
/// in-memory fixtures without opening sockets.
pub trait JwksFetcher: Send + Sync + 'static {
    fn fetch_jwks(&self) -> impl Future<Output = Result<Jwks, VerifierError>> + Send;
}

impl<F: JwksFetcher> JwksFetcher for Arc<F> {
    fn fetch_jwks(&self) -> impl Future<Output = Result<Jwks, VerifierError>> + Send {
        (**self).fetch_jwks()
    }
}

/// Indexes all valid `EdDSA` (`kty: "OKP"`, `crv: "Ed25519"`) signing keys
/// from a [`Jwks`] document by `kid`.
///
/// Non-Ed25519 entries or keys whose `use` is not `"sig"` are ignored to keep
/// forward compatibility with multi-algorithm JWKS sets. Malformed `Ed25519`
/// entries fail the document parse so corrupted key material is never silently
/// trusted.
pub(crate) fn index_ed25519_keys(
    jwks: &Jwks,
) -> Result<HashMap<String, Arc<DecodingKey>>, VerifierError> {
    let mut keys = HashMap::with_capacity(jwks.keys.len());

    for jwk in &jwks.keys {
        if jwk.kty != "OKP" {
            continue;
        }
        if let Some(key_use) = jwk.key_use.as_deref()
            && key_use != "sig"
        {
            continue;
        }
        if let Some(alg) = jwk.alg.as_deref()
            && alg != "EdDSA"
        {
            continue;
        }
        if jwk.crv.as_deref() != Some("Ed25519") {
            continue;
        }

        let Some(kid) = jwk.kid.as_deref().filter(|k| !k.is_empty()) else {
            continue;
        };
        if keys.contains_key(kid) {
            return Err(VerifierError::InvalidJwks(format!(
                "duplicate Ed25519 JWK kid '{kid}'"
            )));
        }
        let x = jwk.x.as_deref().ok_or_else(|| {
            VerifierError::InvalidJwks(format!("Ed25519 JWK '{kid}' missing 'x' coordinate"))
        })?;

        let mut raw_key = [0u8; ED25519_PUBLIC_KEY_LEN];
        if URL_SAFE_NO_PAD.decode_slice(x, &mut raw_key) != Ok(ED25519_PUBLIC_KEY_LEN) {
            return Err(VerifierError::InvalidJwks(format!(
                "Ed25519 JWK '{kid}' must have a 32-byte base64url 'x' coordinate"
            )));
        }

        let decoding_key = DecodingKey::from_ed_components(x)
            .map_err(|e| VerifierError::InvalidJwks(format!("invalid Ed25519 JWK '{kid}': {e}")))?;
        keys.insert(kid.to_owned(), Arc::new(decoding_key));
    }

    Ok(keys)
}
