use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::ops::Deref;
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::hmac::{self, HMAC_SHA256};
use aws_lc_rs::signature::{
    ED25519, Ed25519KeyPair, KeyPair, ML_DSA_44, ML_DSA_44_SIGNING, ML_DSA_65, ML_DSA_65_SIGNING,
    ParsedPublicKey, PqdsaKeyPair, PqdsaSigningAlgorithm, UnparsedPublicKey,
};
use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use domain_auth::{
    AccessTokenClaims, DomainError, IdTokenClaims, OAuthTokenParams, OAuthTokenSet, PublicJwk,
    RefreshTokenClaims, SigningAlg, TokenPair, TokenSigner, UserId,
};
use hkdf::Hkdf;
use jiff::Timestamp;
use serde::de::{self, DeserializeOwned, IgnoredAny};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};

use crate::config::JwtConfig;

const ACCESS_TOKEN_DURATION: Duration = Duration::from_secs(5 * 60);
const REFRESH_TOKEN_DURATION: Duration = Duration::from_secs(24 * 60 * 60);
const MIN_SECRET_LEN: usize = 32;
/// Clock-skew tolerance enforced uniformly across all signing algorithms on `exp`.
const EXP_LEEWAY_SECS: i64 = 60;
/// Defensive bounds applied prior to base64/JSON decoding so untrusted tokens
/// cannot trigger unbounded allocations (ML-DSA-65 JWTs are ~5 KiB).
const MAX_JWT_LEN: usize = 16 * 1024;
const MAX_JWS_HEADER_B64_LEN: usize = 1024;
/// Exact decoded ceiling for `MAX_JWS_HEADER_B64_LEN` base64url bytes (with 3-byte headroom).
const MAX_JWS_HEADER_DECODED_LEN: usize = (MAX_JWS_HEADER_B64_LEN / 4 + 1) * 3;
/// Stack-buffer fast path for typical JWT payloads (~200–350 bytes); larger
/// payloads fall back transparently to a heap `Vec<u8>`.
const STACK_PAYLOAD_BUF_LEN: usize = 1024;
const STACK_PAYLOAD_MAX_B64_LEN: usize = (STACK_PAYLOAD_BUF_LEN / 3) * 4;

const ED25519_PUBLIC_KEY_LEN: usize = 32;
const ED25519_SIGNATURE_LEN: usize = 64;
const HS256_SIGNATURE_LEN: usize = 32;

/// FIPS 204 ML-DSA-44 and ML-DSA-65 raw byte lengths.
pub(crate) const ML_DSA_44_PUBLIC_KEY_LEN: usize = 1312;
pub(crate) const ML_DSA_44_SIGNATURE_LEN: usize = 2420;
pub(crate) const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1952;
pub(crate) const ML_DSA_65_SIGNATURE_LEN: usize = 3309;

enum AccessSigningKey {
    EdDsa(Ed25519KeyPair),
    MlDsa44(Arc<PqdsaKeyPair>),
    MlDsa65(Arc<PqdsaKeyPair>),
}

enum AccessVerificationKey {
    EdDsa([u8; ED25519_PUBLIC_KEY_LEN]),
    MlDsa44(Arc<ParsedPublicKey>),
    MlDsa65(Arc<ParsedPublicKey>),
}

struct ActiveAccessKey {
    kid: String,
    key: AccessSigningKey,
}

struct ActiveRefreshKey {
    kid: String,
    key: hmac::Key,
}

#[derive(Serialize)]
struct JwsProtectedHeader<'a> {
    typ: &'a str,
    alg: &'a str,
    kid: &'a str,
}

/// Header fields borrow from the caller's decoded header buffer: they only
/// route the `(alg, kid)` key lookup and never outlive verification.
#[derive(Deserialize)]
struct RawJwsHeader<'a> {
    #[serde(borrow)]
    alg: JsonStr<'a>,
    #[serde(default, borrow)]
    typ: Option<JsonStr<'a>>,
    #[serde(default, borrow)]
    kid: Option<JsonStr<'a>>,
    /// RFC 7515 §4.1.11: no critical extensions are supported and an empty list
    /// is invalid, so a token carrying any `crit` header is rejected.
    #[serde(default)]
    crit: Option<IgnoredAny>,
}

/// JSON string that borrows from the input unless it contains escapes, which
/// fall back to an owned copy so escaped header values stay accepted.
/// `Option<Cow<str>>` with `#[serde(borrow)]` would always allocate
/// (serde-rs/serde#1497).
struct JsonStr<'a>(Cow<'a, str>);

impl Deref for JsonStr<'_> {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl<'de: 'a, 'a> Deserialize<'de> for JsonStr<'a> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct JsonStrVisitor;

        impl<'de> de::Visitor<'de> for JsonStrVisitor {
            type Value = JsonStr<'de>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a string")
            }

            fn visit_borrowed_str<E: de::Error>(self, v: &'de str) -> Result<Self::Value, E> {
                Ok(JsonStr(Cow::Borrowed(v)))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(JsonStr(Cow::Owned(v.to_owned())))
            }
        }

        deserializer.deserialize_str(JsonStrVisitor)
    }
}

/// Signature-verification inputs of an access-class JWS whose `(alg, kid)`
/// resolved to a key in the ring.
struct ResolvedAccessJws<'a> {
    alg: SigningAlg,
    key: &'a AccessVerificationKey,
    signing_input: &'a str,
    payload_b64: &'a str,
    sig_b64: &'a str,
}

/// Crypto-agile JWT signing and verification key ring keyed by `(kid, alg)`.
///
/// Holds one active asymmetric signing key per supported algorithm (`EdDSA`,
/// `ML-DSA-44`, `ML-DSA-65`) plus any optional previous verification keys for
/// zero-downtime rotation, alongside active + retained symmetric `HS256`
/// refresh-token keys.
///
/// All crypto concerns (HKDF derivation, RFC 7638 / RFC 9964 JWK thumbprints,
/// Ed25519 / FIPS 204 ML-DSA / HS256 keys, compact JWS signing/verification)
/// live here operating on `domain_auth::AccessTokenClaims`/`RefreshTokenClaims`'s
/// public fields — the claim structs themselves carry none of this (ADR-0005).
pub struct JwtCrypto {
    issuer: String,
    audience: String,
    active_access_keys: HashMap<SigningAlg, ActiveAccessKey>,
    access_verification_keys: HashMap<SigningAlg, HashMap<String, AccessVerificationKey>>,
    supported_signing_algs: Vec<SigningAlg>,
    public_jwks: Vec<PublicJwk>,
    active_refresh_key: ActiveRefreshKey,
    refresh_verification_keys: HashMap<String, hmac::Key>,
    access_token_duration: Duration,
    refresh_token_duration: Duration,
}

impl JwtCrypto {
    pub fn from_config(config: &JwtConfig) -> Result<Self, String> {
        let previous: Vec<&[u8]> = config
            .previous_secret_keys()
            .iter()
            .map(String::as_bytes)
            .collect();
        Self::from_secrets(
            config.secret_key(),
            &previous,
            config.issuer(),
            config.audience(),
        )
    }

    pub fn from_secrets(
        active_secret: &[u8],
        previous_secrets: &[&[u8]],
        issuer: &str,
        audience: &str,
    ) -> Result<Self, String> {
        if active_secret.len() < MIN_SECRET_LEN {
            return Err(format!(
                "active JWT secret must be at least {MIN_SECRET_LEN} bytes"
            ));
        }
        if issuer.trim().is_empty() {
            return Err("JWT issuer cannot be empty".into());
        }
        if audience.trim().is_empty() {
            return Err("JWT audience cannot be empty".into());
        }

        let active_gen = derive_generation(active_secret);

        let mut active_access_keys = HashMap::with_capacity(3);
        let mut access_verification_keys: HashMap<
            SigningAlg,
            HashMap<String, AccessVerificationKey>,
        > = HashMap::with_capacity(3);
        let mut public_jwks = Vec::with_capacity(3 * (1 + previous_secrets.len()));
        let mut refresh_verification_keys = HashMap::with_capacity(1 + previous_secrets.len());

        insert_active_asymmetric_key(
            &mut active_access_keys,
            &mut access_verification_keys,
            &mut public_jwks,
            SigningAlg::EdDsa,
            active_gen.ed25519,
        );
        insert_active_asymmetric_key(
            &mut active_access_keys,
            &mut access_verification_keys,
            &mut public_jwks,
            SigningAlg::MlDsa44,
            active_gen.ml_dsa_44,
        );
        insert_active_asymmetric_key(
            &mut active_access_keys,
            &mut access_verification_keys,
            &mut public_jwks,
            SigningAlg::MlDsa65,
            active_gen.ml_dsa_65,
        );

        refresh_verification_keys.insert(
            active_gen.refresh.kid.clone(),
            active_gen.refresh.key.clone(),
        );
        let active_refresh_key = ActiveRefreshKey {
            kid: active_gen.refresh.kid,
            key: active_gen.refresh.key,
        };

        for (idx, prev_secret) in previous_secrets.iter().enumerate() {
            if prev_secret.len() < MIN_SECRET_LEN {
                return Err(format!(
                    "previous JWT secret #{idx} must be at least {MIN_SECRET_LEN} bytes"
                ));
            }
            let prev_gen = derive_generation(prev_secret);

            insert_previous_asymmetric_key(
                &mut access_verification_keys,
                &mut public_jwks,
                SigningAlg::EdDsa,
                prev_gen.ed25519,
            )?;
            insert_previous_asymmetric_key(
                &mut access_verification_keys,
                &mut public_jwks,
                SigningAlg::MlDsa44,
                prev_gen.ml_dsa_44,
            )?;
            insert_previous_asymmetric_key(
                &mut access_verification_keys,
                &mut public_jwks,
                SigningAlg::MlDsa65,
                prev_gen.ml_dsa_65,
            )?;

            if refresh_verification_keys.contains_key(&prev_gen.refresh.kid) {
                return Err(format!(
                    "duplicate HS256 refresh key id '{}' in JWT key ring",
                    prev_gen.refresh.kid
                ));
            }
            refresh_verification_keys.insert(prev_gen.refresh.kid, prev_gen.refresh.key);
        }

        let supported_signing_algs =
            vec![SigningAlg::EdDsa, SigningAlg::MlDsa44, SigningAlg::MlDsa65];

        Ok(Self {
            issuer: issuer.to_owned(),
            audience: audience.to_owned(),
            active_access_keys,
            access_verification_keys,
            supported_signing_algs,
            public_jwks,
            active_refresh_key,
            refresh_verification_keys,
            access_token_duration: ACCESS_TOKEN_DURATION,
            refresh_token_duration: REFRESH_TOKEN_DURATION,
        })
    }

    pub fn encode_access(&self, claims: &AccessTokenClaims) -> String {
        self.encode_access_with_alg(claims, SigningAlg::EdDsa)
            .expect("EdDSA active signing key is always configured")
    }

    pub fn encode_access_with_alg(
        &self,
        claims: &AccessTokenClaims,
        alg: SigningAlg,
    ) -> Result<String, DomainError> {
        self.encode_jws_with_alg(claims, alg, "JWT")
    }

    /// Encodes a client-bound OAuth 2.1 access token with RFC 9068
    /// `typ: "at+jwt"` so it is cryptographically distinct from central SSO
    /// access tokens (`typ: "JWT"`) verified by `decode_access`.
    pub fn encode_oauth_access_with_alg(
        &self,
        claims: &AccessTokenClaims,
        alg: SigningAlg,
    ) -> Result<String, DomainError> {
        self.encode_jws_with_alg(claims, alg, "at+jwt")
    }

    fn encode_jws_with_alg<T: Serialize>(
        &self,
        claims: &T,
        alg: SigningAlg,
        typ: &str,
    ) -> Result<String, DomainError> {
        let active = self.active_access_keys.get(&alg).ok_or_else(|| {
            DomainError::Internal(anyhow::anyhow!(
                "no active signing key configured for algorithm {alg}"
            ))
        })?;

        match &active.key {
            AccessSigningKey::EdDsa(key_pair) => encode_jws(
                claims,
                alg.as_str(),
                typ,
                &active.kid,
                ED25519_SIGNATURE_LEN,
                |signing_input| Ok(key_pair.sign(signing_input)),
            ),
            AccessSigningKey::MlDsa44(key_pair) => encode_ml_dsa_jws(
                claims,
                alg,
                typ,
                &active.kid,
                key_pair,
                ML_DSA_44_SIGNATURE_LEN,
            ),
            AccessSigningKey::MlDsa65(key_pair) => encode_ml_dsa_jws(
                claims,
                alg,
                typ,
                &active.kid,
                key_pair,
                ML_DSA_65_SIGNATURE_LEN,
            ),
        }
    }

    /// Pure-crypto OAuth 2.1 / OIDC token minting exposed through
    /// `TokenSigner::mint_oauth_tokens` and integration tests.
    pub fn build_oauth_tokens(
        &self,
        params: &OAuthTokenParams<'_>,
    ) -> Result<OAuthTokenSet, DomainError> {
        let access_claims = AccessTokenClaims::new(
            params.user_id,
            params.username.to_owned(),
            &self.issuer,
            params.client_id,
            self.access_token_duration,
        );

        let access_token = self.encode_oauth_access_with_alg(&access_claims, params.signing_alg)?;
        let id_token = if params.include_id_token {
            let id_claims = IdTokenClaims::new(
                params.user_id,
                params.username.to_owned(),
                &self.issuer,
                params.client_id,
                self.access_token_duration,
                params.nonce.map(str::to_owned),
            );
            Some(self.encode_id_token_with_alg(&id_claims, params.signing_alg)?)
        } else {
            None
        };
        let refresh_claims = RefreshTokenClaims::new(
            params.user_id,
            params.username.to_owned(),
            Some(params.family_id.to_owned()),
            &self.issuer,
            params.client_id,
            self.refresh_token_duration,
        );
        let refresh_token = self.encode_refresh(&refresh_claims);

        Ok(OAuthTokenSet {
            access_token,
            id_token,
            refresh_token,
            expires_in: self.access_token_duration.as_secs(),
            refresh_jti: refresh_claims.jti,
            refresh_family_id: refresh_claims.family_id,
            refresh_exp: refresh_claims.exp,
        })
    }

    pub fn encode_id_token_with_alg(
        &self,
        claims: &IdTokenClaims,
        alg: SigningAlg,
    ) -> Result<String, DomainError> {
        self.encode_jws_with_alg(claims, alg, "JWT")
    }

    /// Decodes an OIDC `id_token_hint` verifying `typ: "JWT"`, `(kid, alg)`
    /// signature, and `iss` against the key ring while allowing expired tokens
    /// (OIDC RP-Initiated Logout 1.0 §2). Caller validates `aud` against
    /// registered clients.
    pub fn decode_id_token_hint(&self, token: &str) -> Result<IdTokenClaims, DomainError> {
        let claims: IdTokenClaims = self.verify_and_decode_jws(token, Some("JWT"))?;
        if claims.iss != self.issuer {
            return Err(DomainError::Unauthorized("Invalid token"));
        }
        Ok(claims)
    }

    pub fn decode_access(&self, token: &str) -> Result<AccessTokenClaims, DomainError> {
        let claims: AccessTokenClaims = self.verify_and_decode_jws(token, Some("JWT"))?;
        if claims.iss != self.issuer || claims.aud != self.audience {
            return Err(DomainError::Unauthorized("Invalid token"));
        }
        if is_expired(claims.exp) {
            return Err(DomainError::Unauthorized("Invalid token"));
        }
        Ok(claims)
    }

    /// Parses the header, enforces `typ`, and resolves `(alg, kid)` to an
    /// access verification key. Kept synchronous so the header decode buffer
    /// stays in this stack frame instead of the async verification future.
    fn resolve_access_jws<'a>(
        &'a self,
        token: &'a str,
        required_typ: Option<&str>,
    ) -> Result<ResolvedAccessJws<'a>, DomainError> {
        let mut header_buf = [0u8; MAX_JWS_HEADER_DECODED_LEN];
        let (header, signing_input, payload_b64, sig_b64) =
            parse_jws_parts_and_header(token, &mut header_buf)?;

        if let Some(expected_typ) = required_typ
            && header.typ.as_deref() != Some(expected_typ)
        {
            return Err(DomainError::Unauthorized("Invalid token"));
        }

        let alg = SigningAlg::try_from(&*header.alg)
            .map_err(|_| DomainError::Unauthorized("Invalid token"))?;
        let kid = header
            .kid
            .as_deref()
            .filter(|k| !k.is_empty())
            .ok_or(DomainError::Unauthorized("Invalid token"))?;

        let key = self
            .access_verification_keys
            .get(&alg)
            .and_then(|keys| keys.get(kid))
            .ok_or(DomainError::Unauthorized("Invalid token"))?;

        Ok(ResolvedAccessJws {
            alg,
            key,
            signing_input,
            payload_b64,
            sig_b64,
        })
    }

    fn verify_and_decode_jws<T: DeserializeOwned>(
        &self,
        token: &str,
        required_typ: Option<&str>,
    ) -> Result<T, DomainError> {
        let jws = self.resolve_access_jws(token, required_typ)?;

        match (jws.alg, jws.key) {
            (SigningAlg::EdDsa, AccessVerificationKey::EdDsa(pub_key)) => {
                verify_ed25519_signature(pub_key, jws.signing_input.as_bytes(), jws.sig_b64)?;
            }
            (SigningAlg::MlDsa44, AccessVerificationKey::MlDsa44(pub_key)) => {
                verify_ml_dsa_signature(
                    pub_key,
                    jws.signing_input.as_bytes(),
                    jws.sig_b64,
                    ML_DSA_44_SIGNATURE_LEN,
                )?;
            }
            (SigningAlg::MlDsa65, AccessVerificationKey::MlDsa65(pub_key)) => {
                verify_ml_dsa_signature(
                    pub_key,
                    jws.signing_input.as_bytes(),
                    jws.sig_b64,
                    ML_DSA_65_SIGNATURE_LEN,
                )?;
            }
            _ => return Err(DomainError::Unauthorized("Invalid token")),
        }
        decode_jws_payload(jws.payload_b64)
    }

    async fn verify_and_decode_jws_async<T: DeserializeOwned>(
        &self,
        token: &str,
        required_typ: Option<&str>,
    ) -> Result<T, DomainError> {
        let jws = self.resolve_access_jws(token, required_typ)?;

        match (jws.alg, jws.key) {
            (SigningAlg::EdDsa, AccessVerificationKey::EdDsa(pub_key)) => {
                verify_ed25519_signature(pub_key, jws.signing_input.as_bytes(), jws.sig_b64)?;
            }
            (SigningAlg::MlDsa44, AccessVerificationKey::MlDsa44(pub_key)) => {
                let pub_key = Arc::clone(pub_key);
                let input = jws.signing_input.as_bytes().to_vec();
                let sig = jws.sig_b64.to_owned();
                tokio::task::spawn_blocking(move || {
                    verify_ml_dsa_signature(&pub_key, &input, &sig, ML_DSA_44_SIGNATURE_LEN)
                })
                .await
                .map_err(|err| {
                    DomainError::Internal(anyhow::anyhow!(
                        "ML-DSA-44 verification worker panicked: {err}"
                    ))
                })??;
            }
            (SigningAlg::MlDsa65, AccessVerificationKey::MlDsa65(pub_key)) => {
                let pub_key = Arc::clone(pub_key);
                let input = jws.signing_input.as_bytes().to_vec();
                let sig = jws.sig_b64.to_owned();
                tokio::task::spawn_blocking(move || {
                    verify_ml_dsa_signature(&pub_key, &input, &sig, ML_DSA_65_SIGNATURE_LEN)
                })
                .await
                .map_err(|err| {
                    DomainError::Internal(anyhow::anyhow!(
                        "ML-DSA-65 verification worker panicked: {err}"
                    ))
                })??;
            }
            _ => return Err(DomainError::Unauthorized("Invalid token")),
        }
        decode_jws_payload(jws.payload_b64)
    }

    pub fn encode_refresh(&self, claims: &RefreshTokenClaims) -> String {
        encode_jws(
            claims,
            "HS256",
            "JWT",
            &self.active_refresh_key.kid,
            HS256_SIGNATURE_LEN,
            |signing_input| Ok(hmac::sign(&self.active_refresh_key.key, signing_input)),
        )
        .expect("Expected Refresh token claims")
    }

    /// Decodes and verifies signature/issuer/audience/expiry only — no Redis
    /// session/family lookup (`AuthService` pairs `TokenSigner::decode_refresh`
    /// with `SessionStore::verify_session_binding` or `rotate_session`).
    #[cfg(test)]
    pub fn decode_refresh_unchecked(&self, token: &str) -> Result<RefreshTokenClaims, DomainError> {
        let claims = self.decode_refresh_unchecked_any_aud(token, true)?;
        if claims.aud != self.audience {
            return Err(DomainError::Unauthorized("Invalid token"));
        }
        Ok(claims)
    }

    /// Decodes a refresh token verifying `(kid, HS256)` signature, `iss`, and
    /// optionally `exp`, without pinning `aud` to the central SSO audience so
    /// client-bound OAuth 2.1 refresh tokens (`aud = client_id`) can be
    /// verified and cross-client reuse can trigger `revoke_family`.
    pub fn decode_refresh_unchecked_any_aud(
        &self,
        token: &str,
        validate_exp: bool,
    ) -> Result<RefreshTokenClaims, DomainError> {
        let mut header_buf = [0u8; MAX_JWS_HEADER_DECODED_LEN];
        let (header, signing_input, payload_b64, sig_b64) =
            parse_jws_parts_and_header(token, &mut header_buf)?;
        if &*header.alg != "HS256" {
            return Err(DomainError::Unauthorized("Invalid token"));
        }
        let kid = header
            .kid
            .as_deref()
            .filter(|k| !k.is_empty())
            .ok_or(DomainError::Unauthorized("Invalid token"))?;

        let verification_key = self
            .refresh_verification_keys
            .get(kid)
            .ok_or(DomainError::Unauthorized("Invalid token"))?;

        let mut sig_buf = [0u8; HS256_SIGNATURE_LEN];
        let decoded_len = BASE64_URL_SAFE_NO_PAD
            .decode_slice(sig_b64, &mut sig_buf)
            .map_err(|_| DomainError::Unauthorized("Invalid token"))?;
        if decoded_len != HS256_SIGNATURE_LEN {
            return Err(DomainError::Unauthorized("Invalid token"));
        }
        hmac::verify(verification_key, signing_input.as_bytes(), &sig_buf)
            .map_err(|_| DomainError::Unauthorized("Invalid token"))?;

        let claims: RefreshTokenClaims = decode_jws_payload(payload_b64)?;
        if claims.iss != self.issuer {
            return Err(DomainError::Unauthorized("Invalid token"));
        }
        if validate_exp && is_expired(claims.exp) {
            return Err(DomainError::Unauthorized("Invalid token"));
        }
        Ok(claims)
    }

    pub fn build_sso_token_pair(
        &self,
        user_id: UserId,
        username: &str,
        family_id: Option<&str>,
    ) -> TokenPair {
        let access_claims = AccessTokenClaims::new(
            user_id,
            username.to_owned(),
            &self.issuer,
            &self.audience,
            self.access_token_duration,
        );
        let refresh_claims = RefreshTokenClaims::new(
            user_id,
            username.to_owned(),
            family_id.map(str::to_owned),
            &self.issuer,
            &self.audience,
            self.refresh_token_duration,
        );
        let access_token = self.encode_access(&access_claims);
        let refresh_token = self.encode_refresh(&refresh_claims);
        TokenPair {
            access_token,
            refresh_token,
            refresh_jti: refresh_claims.jti,
            refresh_family_id: refresh_claims.family_id,
            refresh_exp: refresh_claims.exp,
        }
    }

    pub fn public_jwks(&self) -> &[PublicJwk] {
        &self.public_jwks
    }

    pub fn supported_signing_algs(&self) -> &[SigningAlg] {
        &self.supported_signing_algs
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    pub fn audience(&self) -> &str {
        &self.audience
    }

    pub fn access_token_duration(&self) -> Duration {
        self.access_token_duration
    }

    pub fn refresh_token_duration(&self) -> Duration {
        self.refresh_token_duration
    }
}

impl TokenSigner for JwtCrypto {
    fn mint_sso_pair(&self, user_id: UserId, username: &str, family_id: Option<&str>) -> TokenPair {
        self.build_sso_token_pair(user_id, username, family_id)
    }

    async fn mint_oauth_tokens(
        &self,
        params: &OAuthTokenParams<'_>,
    ) -> Result<OAuthTokenSet, DomainError> {
        match params.signing_alg {
            SigningAlg::EdDsa => self.build_oauth_tokens(params),
            SigningAlg::MlDsa44 | SigningAlg::MlDsa65 => {
                let active = self
                    .active_access_keys
                    .get(&params.signing_alg)
                    .ok_or_else(|| {
                        DomainError::Internal(anyhow::anyhow!(
                            "no active signing key configured for algorithm {}",
                            params.signing_alg
                        ))
                    })?;
                let (key_pair, sig_len) = match &active.key {
                    AccessSigningKey::MlDsa44(kp) => (Arc::clone(kp), ML_DSA_44_SIGNATURE_LEN),
                    AccessSigningKey::MlDsa65(kp) => (Arc::clone(kp), ML_DSA_65_SIGNATURE_LEN),
                    AccessSigningKey::EdDsa(_) => unreachable!(),
                };
                let kid = active.kid.clone();
                let alg = params.signing_alg;
                let access_claims = AccessTokenClaims::new(
                    params.user_id,
                    params.username.to_owned(),
                    &self.issuer,
                    params.client_id,
                    self.access_token_duration,
                );
                let id_claims = params.include_id_token.then(|| {
                    IdTokenClaims::new(
                        params.user_id,
                        params.username.to_owned(),
                        &self.issuer,
                        params.client_id,
                        self.access_token_duration,
                        params.nonce.map(str::to_owned),
                    )
                });
                let refresh_claims = RefreshTokenClaims::new(
                    params.user_id,
                    params.username.to_owned(),
                    Some(params.family_id.to_owned()),
                    &self.issuer,
                    params.client_id,
                    self.refresh_token_duration,
                );
                let refresh_token = self.encode_refresh(&refresh_claims);
                let expires_in = self.access_token_duration.as_secs();

                let (access_token, id_token) = tokio::task::spawn_blocking(move || {
                    let at =
                        encode_ml_dsa_jws(&access_claims, alg, "at+jwt", &kid, &key_pair, sig_len)?;
                    let idt = id_claims
                        .as_ref()
                        .map(|c| encode_ml_dsa_jws(c, alg, "JWT", &kid, &key_pair, sig_len))
                        .transpose()?;
                    Ok::<_, DomainError>((at, idt))
                })
                .await
                .map_err(|err| {
                    DomainError::Internal(anyhow::anyhow!("ML-DSA signing worker panicked: {err}"))
                })??;

                Ok(OAuthTokenSet {
                    access_token,
                    id_token,
                    refresh_token,
                    expires_in,
                    refresh_jti: refresh_claims.jti,
                    refresh_family_id: refresh_claims.family_id,
                    refresh_exp: refresh_claims.exp,
                })
            }
        }
    }

    async fn verify_access(&self, token: &str) -> Result<AccessTokenClaims, DomainError> {
        let claims: AccessTokenClaims =
            self.verify_and_decode_jws_async(token, Some("JWT")).await?;
        if claims.iss != self.issuer || claims.aud != self.audience {
            return Err(DomainError::Unauthorized("Invalid token"));
        }
        if is_expired(claims.exp) {
            return Err(DomainError::Unauthorized("Invalid token"));
        }
        Ok(claims)
    }

    fn decode_refresh(
        &self,
        token: &str,
        validate_exp: bool,
    ) -> Result<RefreshTokenClaims, DomainError> {
        self.decode_refresh_unchecked_any_aud(token, validate_exp)
    }

    async fn decode_id_token_hint(&self, token: &str) -> Result<IdTokenClaims, DomainError> {
        let claims: IdTokenClaims = self.verify_and_decode_jws_async(token, Some("JWT")).await?;
        if claims.iss != self.issuer {
            return Err(DomainError::Unauthorized("Invalid token"));
        }
        Ok(claims)
    }

    fn sso_audience(&self) -> &str {
        self.audience()
    }

    fn public_jwks(&self) -> &[PublicJwk] {
        self.public_jwks()
    }

    fn supported_signing_algs(&self) -> &[SigningAlg] {
        self.supported_signing_algs()
    }
}

fn is_expired(exp: i64) -> bool {
    let now = Timestamp::now().as_second();
    now >= exp.saturating_add(EXP_LEEWAY_SECS)
}

fn parse_jws_parts_and_header<'t, 'b>(
    token: &'t str,
    header_buf: &'b mut [u8; MAX_JWS_HEADER_DECODED_LEN],
) -> Result<(RawJwsHeader<'b>, &'t str, &'t str, &'t str), DomainError> {
    if token.len() > MAX_JWT_LEN {
        return Err(DomainError::Unauthorized("Invalid token"));
    }

    let mut parts = token.split('.');
    let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(DomainError::Unauthorized("Invalid token"));
    };
    if header_b64.len() > MAX_JWS_HEADER_B64_LEN {
        return Err(DomainError::Unauthorized("Invalid token"));
    }

    let header_len = BASE64_URL_SAFE_NO_PAD
        .decode_slice(header_b64, header_buf)
        .map_err(|_| DomainError::Unauthorized("Invalid token"))?;
    let header: RawJwsHeader<'b> = serde_json::from_slice(&header_buf[..header_len])
        .map_err(|_| DomainError::Unauthorized("Invalid token"))?;

    if header.crit.is_some() {
        return Err(DomainError::Unauthorized("Invalid token"));
    }

    let signing_input = &token[..header_b64.len() + 1 + payload_b64.len()];
    Ok((header, signing_input, payload_b64, sig_b64))
}

fn encode_jws<T, S, F>(
    claims: &T,
    alg: &str,
    typ: &str,
    kid: &str,
    expected_sig_len: usize,
    sign: F,
) -> Result<String, DomainError>
where
    T: Serialize,
    S: AsRef<[u8]>,
    F: FnOnce(&[u8]) -> Result<S, DomainError>,
{
    let header = JwsProtectedHeader { typ, alg, kid };
    let header_json = serde_json::to_vec(&header).map_err(|e| {
        DomainError::Internal(anyhow::anyhow!("failed to serialize JWS header: {e}"))
    })?;
    let payload_json = serde_json::to_vec(claims).map_err(|e| {
        DomainError::Internal(anyhow::anyhow!("failed to serialize JWS payload: {e}"))
    })?;

    let base64url_no_pad_len = |n: usize| (n * 4).div_ceil(3);
    let mut token = String::with_capacity(
        base64url_no_pad_len(header_json.len())
            + 1
            + base64url_no_pad_len(payload_json.len())
            + 1
            + base64url_no_pad_len(expected_sig_len),
    );
    BASE64_URL_SAFE_NO_PAD.encode_string(&header_json, &mut token);
    token.push('.');
    BASE64_URL_SAFE_NO_PAD.encode_string(&payload_json, &mut token);

    let sig = sign(token.as_bytes())?;
    let sig_bytes = sig.as_ref();
    if sig_bytes.len() != expected_sig_len {
        return Err(DomainError::Internal(anyhow::anyhow!(
            "unexpected {alg} signature length: expected {expected_sig_len}, got {}",
            sig_bytes.len()
        )));
    }

    token.push('.');
    BASE64_URL_SAFE_NO_PAD.encode_string(sig_bytes, &mut token);
    Ok(token)
}

fn encode_ml_dsa_jws<T: Serialize>(
    claims: &T,
    alg: SigningAlg,
    typ: &str,
    kid: &str,
    key_pair: &PqdsaKeyPair,
    expected_sig_len: usize,
) -> Result<String, DomainError> {
    let mut sig_buf = [0u8; ML_DSA_65_SIGNATURE_LEN];
    encode_jws(
        claims,
        alg.as_str(),
        typ,
        kid,
        expected_sig_len,
        |signing_input| {
            let sig_len = key_pair
                .sign(signing_input, &mut sig_buf[..expected_sig_len])
                .map_err(|_| {
                    DomainError::Internal(anyhow::anyhow!("ML-DSA signing failed for {alg}"))
                })?;
            Ok(&sig_buf[..sig_len])
        },
    )
}

fn verify_ed25519_signature(
    public_key: &[u8; ED25519_PUBLIC_KEY_LEN],
    signing_input: &[u8],
    sig_b64: &str,
) -> Result<(), DomainError> {
    let mut sig_buf = [0u8; ED25519_SIGNATURE_LEN];
    let decoded_len = BASE64_URL_SAFE_NO_PAD
        .decode_slice(sig_b64, &mut sig_buf)
        .map_err(|_| DomainError::Unauthorized("Invalid token"))?;
    if decoded_len != ED25519_SIGNATURE_LEN {
        return Err(DomainError::Unauthorized("Invalid token"));
    }

    UnparsedPublicKey::new(&ED25519, public_key)
        .verify(signing_input, &sig_buf)
        .map_err(|_| DomainError::Unauthorized("Invalid token"))
}

fn verify_ml_dsa_signature(
    public_key: &ParsedPublicKey,
    signing_input: &[u8],
    sig_b64: &str,
    expected_sig_len: usize,
) -> Result<(), DomainError> {
    let mut sig_buf = [0u8; ML_DSA_65_SIGNATURE_LEN];
    let decoded_len = BASE64_URL_SAFE_NO_PAD
        .decode_slice(sig_b64, &mut sig_buf[..expected_sig_len])
        .map_err(|_| DomainError::Unauthorized("Invalid token"))?;
    if decoded_len != expected_sig_len {
        return Err(DomainError::Unauthorized("Invalid token"));
    }

    public_key
        .verify_sig(signing_input, &sig_buf[..expected_sig_len])
        .map_err(|_| DomainError::Unauthorized("Invalid token"))
}

fn decode_jws_payload<T: DeserializeOwned>(payload_b64: &str) -> Result<T, DomainError> {
    if payload_b64.len() <= STACK_PAYLOAD_MAX_B64_LEN {
        let mut buf = [0u8; STACK_PAYLOAD_BUF_LEN];
        let len = BASE64_URL_SAFE_NO_PAD
            .decode_slice(payload_b64, &mut buf)
            .map_err(|_| DomainError::Unauthorized("Invalid token"))?;
        return serde_json::from_slice(&buf[..len])
            .map_err(|_| DomainError::Unauthorized("Invalid token"));
    }

    let payload_bytes = BASE64_URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| DomainError::Unauthorized("Invalid token"))?;
    serde_json::from_slice(&payload_bytes).map_err(|_| DomainError::Unauthorized("Invalid token"))
}

struct DerivedAsymmetric {
    kid: String,
    signing_key: AccessSigningKey,
    verification_key: AccessVerificationKey,
    public_jwk: PublicJwk,
}

struct DerivedRefresh {
    kid: String,
    key: hmac::Key,
}

struct DerivedGeneration {
    ed25519: DerivedAsymmetric,
    ml_dsa_44: DerivedAsymmetric,
    ml_dsa_65: DerivedAsymmetric,
    refresh: DerivedRefresh,
}

fn insert_active_asymmetric_key(
    active_access_keys: &mut HashMap<SigningAlg, ActiveAccessKey>,
    access_verification_keys: &mut HashMap<SigningAlg, HashMap<String, AccessVerificationKey>>,
    public_jwks: &mut Vec<PublicJwk>,
    alg: SigningAlg,
    derived: DerivedAsymmetric,
) {
    active_access_keys.insert(
        alg,
        ActiveAccessKey {
            kid: derived.kid.clone(),
            key: derived.signing_key,
        },
    );
    access_verification_keys
        .entry(alg)
        .or_default()
        .insert(derived.kid, derived.verification_key);
    public_jwks.push(derived.public_jwk);
}

fn insert_previous_asymmetric_key(
    access_verification_keys: &mut HashMap<SigningAlg, HashMap<String, AccessVerificationKey>>,
    public_jwks: &mut Vec<PublicJwk>,
    alg: SigningAlg,
    derived: DerivedAsymmetric,
) -> Result<(), String> {
    let map = access_verification_keys.entry(alg).or_default();
    if map.contains_key(&derived.kid) {
        return Err(format!(
            "duplicate {alg} key id '{}' in JWT key ring",
            derived.kid
        ));
    }
    map.insert(derived.kid, derived.verification_key);
    public_jwks.push(derived.public_jwk);
    Ok(())
}

fn derive_generation(secret: &[u8]) -> DerivedGeneration {
    let hk = Hkdf::<Sha256>::new(None, secret);

    let mut access_key_bytes = [0u8; 32];
    hk.expand(b"access-token", &mut access_key_bytes)
        .expect("HKDF expand failed for Ed25519 access key");

    let mut ml_dsa_44_seed = [0u8; 32];
    hk.expand(b"access-token-ml-dsa-44", &mut ml_dsa_44_seed)
        .expect("HKDF expand failed for ML-DSA-44 access key");

    let mut ml_dsa_65_seed = [0u8; 32];
    hk.expand(b"access-token-ml-dsa-65", &mut ml_dsa_65_seed)
        .expect("HKDF expand failed for ML-DSA-65 access key");

    let mut refresh_key_bytes = [0u8; 32];
    hk.expand(b"refresh-token", &mut refresh_key_bytes)
        .expect("HKDF expand failed for refresh key");

    let mut refresh_kid_bytes = [0u8; 16];
    hk.expand(b"refresh-token-kid", &mut refresh_kid_bytes)
        .expect("HKDF expand failed for refresh kid");

    let ed_key_pair = Ed25519KeyPair::from_seed_unchecked(&access_key_bytes)
        .expect("Failed to derive Ed25519 key pair from 32-byte HKDF seed");
    let ed_pub_bytes: [u8; ED25519_PUBLIC_KEY_LEN] = ed_key_pair
        .public_key()
        .as_ref()
        .try_into()
        .expect("Ed25519 public key must be 32 bytes");

    let x = BASE64_URL_SAFE_NO_PAD.encode(ed_pub_bytes);
    let ed_kid = ed25519_jwk_thumbprint(&x);

    let ed_public_jwk = PublicJwk::Okp {
        kid: ed_kid.clone(),
        alg: SigningAlg::EdDsa,
        crv: "Ed25519",
        x,
    };

    let ml_dsa_44 = derive_ml_dsa_key(
        SigningAlg::MlDsa44,
        &ML_DSA_44_SIGNING,
        &ml_dsa_44_seed,
        ML_DSA_44_PUBLIC_KEY_LEN,
    );
    let ml_dsa_65 = derive_ml_dsa_key(
        SigningAlg::MlDsa65,
        &ML_DSA_65_SIGNING,
        &ml_dsa_65_seed,
        ML_DSA_65_PUBLIC_KEY_LEN,
    );

    let refresh_kid = BASE64_URL_SAFE_NO_PAD.encode(refresh_kid_bytes);
    let refresh_key = hmac::Key::new(HMAC_SHA256, &refresh_key_bytes);

    DerivedGeneration {
        ed25519: DerivedAsymmetric {
            kid: ed_kid,
            signing_key: AccessSigningKey::EdDsa(ed_key_pair),
            verification_key: AccessVerificationKey::EdDsa(ed_pub_bytes),
            public_jwk: ed_public_jwk,
        },
        ml_dsa_44,
        ml_dsa_65,
        refresh: DerivedRefresh {
            kid: refresh_kid,
            key: refresh_key,
        },
    }
}

fn derive_ml_dsa_key(
    alg: SigningAlg,
    signing_alg: &'static PqdsaSigningAlgorithm,
    seed: &[u8; 32],
    expected_pub_len: usize,
) -> DerivedAsymmetric {
    let key_pair = PqdsaKeyPair::from_seed(signing_alg, seed)
        .expect("Failed to derive FIPS 204 ML-DSA key pair from 32-byte HKDF seed");
    let pub_bytes = key_pair.public_key().as_ref();
    assert_eq!(
        pub_bytes.len(),
        expected_pub_len,
        "unexpected {alg} public key length"
    );

    let pub_key = BASE64_URL_SAFE_NO_PAD.encode(pub_bytes);
    let kid = akp_jwk_thumbprint(alg, &pub_key);
    let public_jwk = PublicJwk::Akp {
        kid: kid.clone(),
        alg,
        pub_key,
    };

    let verification_key = match alg {
        SigningAlg::MlDsa44 => AccessVerificationKey::MlDsa44(Arc::new(
            ParsedPublicKey::new(&ML_DSA_44, pub_bytes)
                .expect("valid derived ML-DSA-44 public key"),
        )),
        SigningAlg::MlDsa65 => AccessVerificationKey::MlDsa65(Arc::new(
            ParsedPublicKey::new(&ML_DSA_65, pub_bytes)
                .expect("valid derived ML-DSA-65 public key"),
        )),
        SigningAlg::EdDsa => unreachable!("derive_ml_dsa_key called with EdDSA"),
    };
    let signing_key = match alg {
        SigningAlg::MlDsa44 => AccessSigningKey::MlDsa44(Arc::new(key_pair)),
        SigningAlg::MlDsa65 => AccessSigningKey::MlDsa65(Arc::new(key_pair)),
        SigningAlg::EdDsa => unreachable!("derive_ml_dsa_key called with EdDSA"),
    };

    DerivedAsymmetric {
        kid,
        signing_key,
        verification_key,
        public_jwk,
    }
}

/// Computes the deterministic RFC 7638 / RFC 8037 SHA-256 JWK Thumbprint
/// (`base64url(SHA-256({"crv":"Ed25519","kty":"OKP","x":"<x>"}))`).
pub(crate) fn ed25519_jwk_thumbprint(x: &str) -> String {
    let canonical = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#);
    let digest = Sha256::digest(canonical.as_bytes());
    BASE64_URL_SAFE_NO_PAD.encode(digest)
}

/// Computes the deterministic RFC 7638 / RFC 9964 §6 SHA-256 JWK Thumbprint
/// (`base64url(SHA-256({"alg":"<alg>","kty":"AKP","pub":"<pub>"}))`).
pub(crate) fn akp_jwk_thumbprint(alg: SigningAlg, pub_key: &str) -> String {
    let canonical = format!(
        r#"{{"alg":"{}","kty":"AKP","pub":"{pub_key}"}}"#,
        alg.as_str()
    );
    let digest = Sha256::digest(canonical.as_bytes());
    BASE64_URL_SAFE_NO_PAD.encode(digest)
}
