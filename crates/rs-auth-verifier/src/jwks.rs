use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;

use aws_lc_rs::signature::{ML_DSA_44, ML_DSA_65, ParsedPublicKey};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::DecodingKey;
use serde::{Deserialize, Serialize};

use crate::VerifierError;

const ED25519_PUBLIC_KEY_LEN: usize = 32;
pub(crate) const ML_DSA_44_PUBLIC_KEY_LEN: usize = 1312;
pub(crate) const ML_DSA_44_SIGNATURE_LEN: usize = 2420;
pub(crate) const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1952;
pub(crate) const ML_DSA_65_SIGNATURE_LEN: usize = 3309;

/// Asymmetric JWS signing algorithms supported by [`crate::JwksVerifier`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum SupportedAlg {
    EdDsa,
    MlDsa44,
    MlDsa65,
}

impl SupportedAlg {
    pub(crate) fn parse(raw: &str) -> Option<Self> {
        match raw {
            "EdDSA" => Some(Self::EdDsa),
            "ML-DSA-44" => Some(Self::MlDsa44),
            "ML-DSA-65" => Some(Self::MlDsa65),
            _ => None,
        }
    }

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::EdDsa => "EdDSA",
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
        }
    }
}

/// Verified, pre-parsed public key material cached per `(alg, kid)`.
#[derive(Clone)]
pub(crate) enum VerificationKey {
    EdDsa(DecodingKey),
    MlDsa44(Arc<ParsedPublicKey>),
    MlDsa65(Arc<ParsedPublicKey>),
}

pub(crate) type KeyRing = HashMap<SupportedAlg, HashMap<String, VerificationKey>>;

/// RFC 7517 JSON Web Key Set payload returned by `GET /.well-known/jwks.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Jwks {
    pub keys: Vec<Jwk>,
}

/// Individual JWK entry parsed from a JWKS document.
///
/// Supports `OKP` (`Ed25519` / `EdDSA`) and RFC 9964 `AKP` (`ML-DSA-44` /
/// `ML-DSA-65`). Unknown fields and unrecognized key types or algorithms are
/// preserved/ignored during deserialization so key rings can evolve without
/// breaking existing verifiers.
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
    #[serde(rename = "pub", default, skip_serializing_if = "Option::is_none")]
    pub pub_key: Option<String>,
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

/// Indexes all valid `EdDSA` (`kty: "OKP"`, `crv: "Ed25519"`) and RFC 9964
/// `ML-DSA-44` / `ML-DSA-65` (`kty: "AKP"`) signing keys from a [`Jwks`]
/// document by `(alg, kid)`.
///
/// Unrecognized key types/algorithms or keys whose `use` is not `"sig"` are
/// ignored per RFC 7517 §5. Malformed entries for supported algorithms fail
/// the document parse so corrupted key material is never silently trusted.
pub(crate) fn index_signing_keys(jwks: &Jwks) -> Result<KeyRing, VerifierError> {
    let mut ring: KeyRing = HashMap::with_capacity(3);

    for jwk in &jwks.keys {
        if let Some(key_use) = jwk.key_use.as_deref()
            && key_use != "sig"
        {
            continue;
        }

        match jwk.kty.as_str() {
            "OKP" => index_okp_key(&mut ring, jwk)?,
            "AKP" => index_akp_key(&mut ring, jwk)?,
            _ => continue,
        }
    }

    Ok(ring)
}

fn index_okp_key(ring: &mut KeyRing, jwk: &Jwk) -> Result<(), VerifierError> {
    if let Some(alg) = jwk.alg.as_deref()
        && alg != "EdDSA"
    {
        return Ok(());
    }
    if jwk.crv.as_deref() != Some("Ed25519") {
        return Ok(());
    }
    let Some(kid) = jwk.kid.as_deref().filter(|k| !k.is_empty()) else {
        return Ok(());
    };

    let ed_keys = ring.entry(SupportedAlg::EdDsa).or_default();
    if ed_keys.contains_key(kid) {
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
    ed_keys.insert(kid.to_owned(), VerificationKey::EdDsa(decoding_key));
    Ok(())
}

fn index_akp_key(ring: &mut KeyRing, jwk: &Jwk) -> Result<(), VerifierError> {
    let (alg, expected_len) = match jwk.alg.as_deref() {
        Some("ML-DSA-44") => (SupportedAlg::MlDsa44, ML_DSA_44_PUBLIC_KEY_LEN),
        Some("ML-DSA-65") => (SupportedAlg::MlDsa65, ML_DSA_65_PUBLIC_KEY_LEN),
        // Unknown or future AKP algorithms (e.g. ML-DSA-87, SLH-DSA) are
        // ignored gracefully so multi-algorithm JWKS remain forward-compatible.
        _ => return Ok(()),
    };

    let Some(kid) = jwk.kid.as_deref().filter(|k| !k.is_empty()) else {
        return Ok(());
    };

    let alg_keys = ring.entry(alg).or_default();
    if alg_keys.contains_key(kid) {
        return Err(VerifierError::InvalidJwks(format!(
            "duplicate {} JWK kid '{kid}'",
            alg.as_str()
        )));
    }

    let pub_b64 = jwk.pub_key.as_deref().ok_or_else(|| {
        VerifierError::InvalidJwks(format!(
            "{} JWK '{kid}' missing 'pub' parameter",
            alg.as_str()
        ))
    })?;

    let mut raw_pub = [0u8; ML_DSA_65_PUBLIC_KEY_LEN];
    if URL_SAFE_NO_PAD.decode_slice(pub_b64, &mut raw_pub[..expected_len]) != Ok(expected_len) {
        return Err(VerifierError::InvalidJwks(format!(
            "{} JWK '{kid}' must have a {expected_len}-byte base64url 'pub' parameter",
            alg.as_str()
        )));
    }

    let key = match alg {
        SupportedAlg::MlDsa44 => {
            let parsed =
                ParsedPublicKey::new(&ML_DSA_44, &raw_pub[..expected_len]).map_err(|_| {
                    VerifierError::InvalidJwks(format!("invalid ML-DSA-44 JWK '{kid}'"))
                })?;
            VerificationKey::MlDsa44(Arc::new(parsed))
        }
        SupportedAlg::MlDsa65 => {
            let parsed =
                ParsedPublicKey::new(&ML_DSA_65, &raw_pub[..expected_len]).map_err(|_| {
                    VerifierError::InvalidJwks(format!("invalid ML-DSA-65 JWK '{kid}'"))
                })?;
            VerificationKey::MlDsa65(Arc::new(parsed))
        }
        SupportedAlg::EdDsa => unreachable!("index_akp_key only handles ML-DSA"),
    };
    alg_keys.insert(kid.to_owned(), key);
    Ok(())
}
