use std::collections::HashMap;
use std::time::Duration;

use base64::Engine;
use base64::prelude::{BASE64_STANDARD, BASE64_URL_SAFE_NO_PAD};
use domain_auth::{
    AccessTokenClaims, DomainError, IdTokenClaims, OAuthTokenParams, OAuthTokenSet, PublicJwk,
    RefreshTokenClaims, SigningAlg, TokenPair, TokenSigner, UserId,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use hkdf::Hkdf;
use jsonwebtoken::{
    Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, decode_header, encode,
};
use sha2::{Digest, Sha256};

use crate::config::JwtConfig;

const ACCESS_TOKEN_DURATION: Duration = Duration::from_secs(5 * 60);
const REFRESH_TOKEN_DURATION: Duration = Duration::from_secs(24 * 60 * 60);
const MIN_SECRET_LEN: usize = 32;

struct ActiveAccessKey {
    kid: String,
    encoding_key: EncodingKey,
}

struct ActiveRefreshKey {
    kid: String,
    encoding_key: EncodingKey,
}

/// Crypto-agile JWT signing and verification key ring keyed by `(kid, alg)`.
///
/// Holds one active asymmetric signing key per configured algorithm (starting
/// with `EdDSA`) plus any optional previous verification keys for zero-downtime
/// rotation, alongside active + retained symmetric `HS256` refresh-token keys.
///
/// All crypto concerns (HKDF derivation, RFC 7638 JWK thumbprints, Ed25519 /
/// HS256 keys, PKCS8/SPKI PEM wrapping) live here operating on
/// `domain_auth::AccessTokenClaims`/`RefreshTokenClaims`'s public fields — the
/// claim structs themselves carry none of this (ADR-0005).
pub struct JwtCrypto {
    issuer: String,
    audience: String,
    active_access_keys: HashMap<SigningAlg, ActiveAccessKey>,
    access_verification_keys: HashMap<SigningAlg, HashMap<String, DecodingKey>>,
    supported_signing_algs: Vec<SigningAlg>,
    public_jwks: Vec<PublicJwk>,
    active_refresh_key: ActiveRefreshKey,
    refresh_verification_keys: HashMap<String, DecodingKey>,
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

        let mut active_access_keys = HashMap::new();
        let mut access_verification_keys: HashMap<SigningAlg, HashMap<String, DecodingKey>> =
            HashMap::new();
        let mut public_jwks = Vec::with_capacity(1 + previous_secrets.len());
        let mut refresh_verification_keys = HashMap::with_capacity(1 + previous_secrets.len());

        active_access_keys.insert(
            SigningAlg::EdDsa,
            ActiveAccessKey {
                kid: active_gen.ed25519.kid.clone(),
                encoding_key: active_gen.ed25519.encoding_key,
            },
        );
        access_verification_keys
            .entry(SigningAlg::EdDsa)
            .or_default()
            .insert(
                active_gen.ed25519.kid.clone(),
                active_gen.ed25519.decoding_key,
            );
        public_jwks.push(active_gen.ed25519.public_jwk);

        refresh_verification_keys.insert(
            active_gen.refresh.kid.clone(),
            active_gen.refresh.decoding_key,
        );
        let active_refresh_key = ActiveRefreshKey {
            kid: active_gen.refresh.kid,
            encoding_key: active_gen.refresh.encoding_key,
        };

        for (idx, prev_secret) in previous_secrets.iter().enumerate() {
            if prev_secret.len() < MIN_SECRET_LEN {
                return Err(format!(
                    "previous JWT secret #{idx} must be at least {MIN_SECRET_LEN} bytes"
                ));
            }
            let prev_gen = derive_generation(prev_secret);

            let ed_map = access_verification_keys
                .entry(SigningAlg::EdDsa)
                .or_default();
            if ed_map.contains_key(&prev_gen.ed25519.kid) {
                return Err(format!(
                    "duplicate EdDSA key id '{}' in JWT key ring",
                    prev_gen.ed25519.kid
                ));
            }
            ed_map.insert(prev_gen.ed25519.kid, prev_gen.ed25519.decoding_key);
            public_jwks.push(prev_gen.ed25519.public_jwk);

            if refresh_verification_keys.contains_key(&prev_gen.refresh.kid) {
                return Err(format!(
                    "duplicate HS256 refresh key id '{}' in JWT key ring",
                    prev_gen.refresh.kid
                ));
            }
            refresh_verification_keys.insert(prev_gen.refresh.kid, prev_gen.refresh.decoding_key);
        }

        let supported_signing_algs = vec![SigningAlg::EdDsa];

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
        self.encode_access_with_alg_and_typ(claims, alg, "JWT")
    }

    /// Encodes a client-bound OAuth 2.1 access token with RFC 9068
    /// `typ: "at+jwt"` so it is cryptographically distinct from central SSO
    /// access tokens (`typ: "JWT"`) verified by `decode_access`.
    pub fn encode_oauth_access_with_alg(
        &self,
        claims: &AccessTokenClaims,
        alg: SigningAlg,
    ) -> Result<String, DomainError> {
        self.encode_access_with_alg_and_typ(claims, alg, "at+jwt")
    }

    fn encode_access_with_alg_and_typ(
        &self,
        claims: &AccessTokenClaims,
        alg: SigningAlg,
        typ: &str,
    ) -> Result<String, DomainError> {
        let active = self.active_access_keys.get(&alg).ok_or_else(|| {
            DomainError::Internal(anyhow::anyhow!(
                "no active signing key configured for algorithm {alg}"
            ))
        })?;

        let mut header = Header::new(to_jwt_alg(alg));
        header.typ = Some(typ.to_string());
        header.kid = Some(active.kid.clone());

        encode(&header, claims, &active.encoding_key)
            .map_err(|e| DomainError::Internal(anyhow::anyhow!("failed to encode JWT: {e}")))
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

        let id_claims = IdTokenClaims::new(
            params.user_id,
            params.username.to_owned(),
            &self.issuer,
            params.client_id,
            self.access_token_duration,
            params.nonce.map(str::to_owned),
        );

        let refresh_claims = RefreshTokenClaims::new(
            params.user_id,
            params.username.to_owned(),
            Some(params.family_id.to_owned()),
            &self.issuer,
            params.client_id,
            self.refresh_token_duration,
        );

        let access_token = self.encode_oauth_access_with_alg(&access_claims, params.signing_alg)?;
        let id_token = self.encode_id_token_with_alg(&id_claims, params.signing_alg)?;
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
        let active = self.active_access_keys.get(&alg).ok_or_else(|| {
            DomainError::Internal(anyhow::anyhow!(
                "no active signing key configured for algorithm {alg}"
            ))
        })?;

        let mut header = Header::new(to_jwt_alg(alg));
        header.typ = Some("JWT".to_string());
        header.kid = Some(active.kid.clone());

        encode(&header, claims, &active.encoding_key)
            .map_err(|e| DomainError::Internal(anyhow::anyhow!("failed to encode ID token: {e}")))
    }

    /// Decodes an OIDC `id_token_hint` verifying `(kid, alg)` signature and
    /// `iss` against the key ring while allowing expired tokens (OIDC
    /// RP-Initiated Logout 1.0 §2). Caller validates `aud` against registered
    /// clients.
    pub fn decode_id_token_hint(&self, token: &str) -> Result<IdTokenClaims, DomainError> {
        let header =
            decode_header(token).map_err(|_| DomainError::Unauthorized("Invalid token"))?;
        let alg = from_jwt_alg(header.alg).ok_or(DomainError::Unauthorized("Invalid token"))?;
        let kid = header
            .kid
            .as_deref()
            .ok_or(DomainError::Unauthorized("Invalid token"))?;

        let decoding_key = self
            .access_verification_keys
            .get(&alg)
            .and_then(|keys| keys.get(kid))
            .ok_or(DomainError::Unauthorized("Invalid token"))?;

        let mut validation = Validation::new(to_jwt_alg(alg));
        validation.set_issuer(&[&self.issuer]);
        validation.validate_aud = false;
        validation.validate_exp = false;

        let token_data = decode::<IdTokenClaims>(token, decoding_key, &validation)
            .map_err(|_| DomainError::Unauthorized("Invalid token"))?;
        Ok(token_data.claims)
    }

    pub fn decode_access(&self, token: &str) -> Result<AccessTokenClaims, DomainError> {
        let header =
            decode_header(token).map_err(|_| DomainError::Unauthorized("Invalid token"))?;
        if header.typ.as_deref() != Some("JWT") {
            return Err(DomainError::Unauthorized("Invalid token"));
        }
        let alg = from_jwt_alg(header.alg).ok_or(DomainError::Unauthorized("Invalid token"))?;
        let kid = header
            .kid
            .as_deref()
            .ok_or(DomainError::Unauthorized("Invalid token"))?;

        let decoding_key = self
            .access_verification_keys
            .get(&alg)
            .and_then(|keys| keys.get(kid))
            .ok_or(DomainError::Unauthorized("Invalid token"))?;

        let mut validation = Validation::new(to_jwt_alg(alg));
        validation.set_issuer(&[&self.issuer]);
        validation.set_audience(&[&self.audience]);

        let token_data = decode::<AccessTokenClaims>(token, decoding_key, &validation)
            .map_err(|_| DomainError::Unauthorized("Invalid token"))?;
        Ok(token_data.claims)
    }

    pub fn encode_refresh(&self, claims: &RefreshTokenClaims) -> String {
        let mut header = Header::new(Algorithm::HS256);
        header.typ = Some("JWT".to_string());
        header.kid = Some(self.active_refresh_key.kid.clone());

        encode(&header, claims, &self.active_refresh_key.encoding_key)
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
        let header =
            decode_header(token).map_err(|_| DomainError::Unauthorized("Invalid token"))?;
        if header.alg != Algorithm::HS256 {
            return Err(DomainError::Unauthorized("Invalid token"));
        }
        let kid = header
            .kid
            .as_deref()
            .ok_or(DomainError::Unauthorized("Invalid token"))?;

        let decoding_key = self
            .refresh_verification_keys
            .get(kid)
            .ok_or(DomainError::Unauthorized("Invalid token"))?;

        let mut validation = Validation::new(Algorithm::HS256);
        validation.set_issuer(&[&self.issuer]);
        validation.validate_aud = false;
        validation.validate_exp = validate_exp;

        let token_data = decode::<RefreshTokenClaims>(token, decoding_key, &validation)
            .map_err(|_| DomainError::Unauthorized("Invalid token"))?;
        Ok(token_data.claims)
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

    fn mint_oauth_tokens(
        &self,
        params: &OAuthTokenParams<'_>,
    ) -> Result<OAuthTokenSet, DomainError> {
        self.build_oauth_tokens(params)
    }

    fn verify_access(&self, token: &str) -> Result<AccessTokenClaims, DomainError> {
        self.decode_access(token)
    }

    fn decode_refresh(
        &self,
        token: &str,
        validate_exp: bool,
    ) -> Result<RefreshTokenClaims, DomainError> {
        self.decode_refresh_unchecked_any_aud(token, validate_exp)
    }

    fn decode_id_token_hint(&self, token: &str) -> Result<IdTokenClaims, DomainError> {
        self.decode_id_token_hint(token)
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

struct DerivedEd25519 {
    kid: String,
    encoding_key: EncodingKey,
    decoding_key: DecodingKey,
    public_jwk: PublicJwk,
}

struct DerivedRefresh {
    kid: String,
    encoding_key: EncodingKey,
    decoding_key: DecodingKey,
}

struct DerivedGeneration {
    ed25519: DerivedEd25519,
    refresh: DerivedRefresh,
}

fn derive_generation(secret: &[u8]) -> DerivedGeneration {
    let hk = Hkdf::<Sha256>::new(None, secret);

    let mut access_key_bytes = [0u8; 32];
    hk.expand(b"access-token", &mut access_key_bytes)
        .expect("HKDF expand failed for access key");

    let mut refresh_key_bytes = [0u8; 32];
    hk.expand(b"refresh-token", &mut refresh_key_bytes)
        .expect("HKDF expand failed for refresh key");

    let mut refresh_kid_bytes = [0u8; 16];
    hk.expand(b"refresh-token-kid", &mut refresh_kid_bytes)
        .expect("HKDF expand failed for refresh kid");

    let signing_key = SigningKey::from_bytes(&access_key_bytes);
    let verifying_key = signing_key.verifying_key();

    let x = BASE64_URL_SAFE_NO_PAD.encode(verifying_key.to_bytes());
    let ed_kid = ed25519_jwk_thumbprint(&x);

    let ed_encoding_key = EncodingKey::from_ed_pem(&ed25519_to_pem(&signing_key))
        .expect("Failed to create encoding key from Ed25519 private key");
    let ed_decoding_key = DecodingKey::from_ed_pem(&ed25519_public_to_pem(&verifying_key))
        .expect("Failed to create decoding key from Ed25519 public key");

    let public_jwk = PublicJwk::Okp {
        kid: ed_kid.clone(),
        alg: SigningAlg::EdDsa,
        crv: "Ed25519",
        x,
    };

    let refresh_kid = BASE64_URL_SAFE_NO_PAD.encode(refresh_kid_bytes);
    let refresh_encoding_key = EncodingKey::from_secret(&refresh_key_bytes)
        .expect("Failed to create encoding key from refresh secret");
    let refresh_decoding_key = DecodingKey::from_secret(&refresh_key_bytes)
        .expect("Failed to create decoding key from refresh secret");

    DerivedGeneration {
        ed25519: DerivedEd25519 {
            kid: ed_kid,
            encoding_key: ed_encoding_key,
            decoding_key: ed_decoding_key,
            public_jwk,
        },
        refresh: DerivedRefresh {
            kid: refresh_kid,
            encoding_key: refresh_encoding_key,
            decoding_key: refresh_decoding_key,
        },
    }
}

/// Computes the deterministic RFC 7638 / RFC 8037 SHA-256 JWK Thumbprint
/// (`base64url(SHA-256({"crv":"Ed25519","kty":"OKP","x":"<x>"}))`).
pub(crate) fn ed25519_jwk_thumbprint(x: &str) -> String {
    let canonical = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#);
    let digest = Sha256::digest(canonical.as_bytes());
    BASE64_URL_SAFE_NO_PAD.encode(digest)
}

const fn to_jwt_alg(alg: SigningAlg) -> Algorithm {
    match alg {
        SigningAlg::EdDsa => Algorithm::EdDSA,
    }
}

const fn from_jwt_alg(alg: Algorithm) -> Option<SigningAlg> {
    match alg {
        Algorithm::EdDSA => Some(SigningAlg::EdDsa),
        _ => None,
    }
}

pub(crate) fn ed25519_to_pem(signing_key: &SigningKey) -> Vec<u8> {
    let private_key_bytes = signing_key.to_bytes();

    let mut pkcs8 = vec![
        0x30, 0x2e, // SEQUENCE (46 bytes)
        0x02, 0x01, 0x00, // INTEGER (version = 0)
        0x30, 0x05, // SEQUENCE (5 bytes)
        0x06, 0x03, 0x2b, 0x65, 0x70, // OID for Ed25519
        0x04, 0x22, // OCTET STRING (34 bytes)
        0x04, 0x20, // OCTET STRING (32 bytes)
    ];
    pkcs8.extend_from_slice(&private_key_bytes);

    let encoded = BASE64_STANDARD.encode(&pkcs8);

    let mut pem = Vec::new();
    pem.extend_from_slice(b"-----BEGIN PRIVATE KEY-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        pem.extend_from_slice(chunk);
        pem.push(b'\n');
    }
    pem.extend_from_slice(b"-----END PRIVATE KEY-----\n");
    pem
}

fn ed25519_public_to_pem(verifying_key: &VerifyingKey) -> Vec<u8> {
    let public_key_bytes = verifying_key.to_bytes();

    let mut spki = vec![
        0x30, 0x2a, // SEQUENCE (42 bytes)
        0x30, 0x05, // SEQUENCE (5 bytes)
        0x06, 0x03, 0x2b, 0x65, 0x70, // OID for Ed25519
        0x03, 0x21, // BIT STRING (33 bytes)
        0x00, // no unused bits
    ];
    spki.extend_from_slice(&public_key_bytes);

    let encoded = BASE64_STANDARD.encode(&spki);

    let mut pem = Vec::new();
    pem.extend_from_slice(b"-----BEGIN PUBLIC KEY-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        pem.extend_from_slice(chunk);
        pem.push(b'\n');
    }
    pem.extend_from_slice(b"-----END PUBLIC KEY-----\n");
    pem
}
