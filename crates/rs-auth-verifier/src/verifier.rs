use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::signature::ParsedPublicKey;
use base64::{DecodeSliceError, Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, Validation, decode, errors::ErrorKind};
use serde::Deserialize;
use tokio::sync::Mutex;

use crate::claims::{UserId, VerifiedClaims};
use crate::error::VerifierError;
use crate::jwks::{
    JwksFetcher, KeyRing, ML_DSA_44_SIGNATURE_LEN, ML_DSA_65_SIGNATURE_LEN, SupportedAlg,
    VerificationKey, index_signing_keys,
};

const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(300);
const DEFAULT_REFRESH_COOLDOWN: Duration = Duration::from_secs(30);
const DEFAULT_LEEWAY_SECS: u64 = 30;
/// Defensive bounds applied before base64/JSON decoding so non-HTTP callers
/// cannot be forced into unbounded allocations (ML-DSA-65 JWTs are ~5 KiB).
const MAX_JWT_LEN: usize = 16 * 1024;
const MAX_JWS_HEADER_B64_LEN: usize = 1024;

/// Injectable clock for deterministic expiration, cache-TTL, and
/// refresh-cooldown checks without wall-clock sleeps.
pub trait Clock: Send + Sync + 'static {
    /// Current UTC Unix timestamp in seconds.
    fn now_unix_secs(&self) -> u64;
}

impl<C: Clock> Clock for Arc<C> {
    fn now_unix_secs(&self) -> u64 {
        (**self).now_unix_secs()
    }
}

/// Default wall-clock implementation backed by [`SystemTime::now`].
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_unix_secs(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock predates UNIX_EPOCH")
            .as_secs()
    }
}

/// Configuration for [`JwksVerifier`].
#[derive(Debug, Clone)]
pub struct VerifierConfig {
    issuer: String,
    audience: String,
    cache_ttl: Duration,
    refresh_cooldown: Duration,
    leeway_secs: u64,
    accepted_typs: Vec<String>,
}

impl VerifierConfig {
    /// Creates a new verifier configuration validating exact `iss` and `aud`.
    ///
    /// By default:
    /// - `cache_ttl`: 300s (matches `rs-server`'s `/.well-known/jwks.json` cache header)
    /// - `refresh_cooldown`: 30s (rate-limits forced JWKS refreshes on unknown `kid`)
    /// - `leeway_secs`: 30s (small clock-skew leeway for `exp`)
    /// - `accepted_typs`: `["at+jwt"]` (RFC 9068 OAuth 2.1 access tokens)
    pub fn new(issuer: &str, audience: &str) -> Result<Self, VerifierError> {
        let issuer = issuer.trim().trim_end_matches('/');
        if issuer.is_empty() {
            return Err(VerifierError::InvalidConfig("issuer cannot be empty"));
        }
        let audience = audience.trim();
        if audience.is_empty() {
            return Err(VerifierError::InvalidConfig("audience cannot be empty"));
        }

        Ok(Self {
            issuer: issuer.to_owned(),
            audience: audience.to_owned(),
            cache_ttl: DEFAULT_CACHE_TTL,
            refresh_cooldown: DEFAULT_REFRESH_COOLDOWN,
            leeway_secs: DEFAULT_LEEWAY_SECS,
            accepted_typs: vec!["at+jwt".to_owned()],
        })
    }

    pub fn with_cache_ttl(mut self, ttl: Duration) -> Self {
        self.cache_ttl = ttl;
        self
    }

    pub fn with_refresh_cooldown(mut self, cooldown: Duration) -> Self {
        self.refresh_cooldown = cooldown;
        self
    }

    pub fn with_leeway_secs(mut self, leeway_secs: u64) -> Self {
        self.leeway_secs = leeway_secs;
        self
    }

    /// Overrides the accepted JWT `typ` header values (compared
    /// case-insensitively, stripping an optional `application/` media-type
    /// prefix per RFC 9068 §2.1).
    pub fn with_accepted_typs<I, S>(mut self, typs: I) -> Result<Self, VerifierError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let collected: Vec<String> = typs
            .into_iter()
            .map(Into::into)
            .filter_map(|t| {
                let normalized = normalize_typ(t.trim());
                (!normalized.is_empty()).then(|| normalized.to_owned())
            })
            .collect();
        if collected.is_empty() {
            return Err(VerifierError::InvalidConfig(
                "accepted_typs cannot be empty",
            ));
        }
        self.accepted_typs = collected;
        Ok(self)
    }

    /// Also accepts central SSO access tokens carrying `typ: "JWT"` in
    /// addition to RFC 9068 `"at+jwt"` OAuth access tokens.
    pub fn also_accept_jwt_typ(mut self) -> Self {
        if !self
            .accepted_typs
            .iter()
            .any(|t| t.eq_ignore_ascii_case("jwt"))
        {
            self.accepted_typs.push("JWT".to_owned());
        }
        self
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    pub fn audience(&self) -> &str {
        &self.audience
    }

    pub fn jwks_uri(&self) -> String {
        format!("{}/.well-known/jwks.json", self.issuer)
    }
}

#[derive(Default)]
struct CacheState {
    keys: KeyRing,
    fetched_at: Option<u64>,
    last_refresh_attempt: Option<u64>,
    last_fetch_failure: Option<(u64, String)>,
}

impl CacheState {
    fn is_fresh(&self, now: u64, ttl: Duration) -> bool {
        let Some(fetched_at) = self.fetched_at else {
            return false;
        };
        now.saturating_sub(fetched_at) < ttl.as_secs()
    }

    fn can_force_refresh(&self, now: u64, cooldown: Duration) -> bool {
        match self.last_refresh_attempt {
            None => true,
            Some(last) => now.saturating_sub(last) >= cooldown.as_secs(),
        }
    }

    fn active_failure_cooldown(&self, now: u64, cooldown: Duration) -> Option<&str> {
        let (failed_at, reason) = self.last_fetch_failure.as_ref()?;
        (now.saturating_sub(*failed_at) < cooldown.as_secs()).then_some(reason.as_str())
    }

    fn get_key(&self, alg: SupportedAlg, kid: &str) -> Option<VerificationKey> {
        self.keys.get(&alg).and_then(|keys| keys.get(kid)).cloned()
    }
}

fn normalize_typ(raw_typ: &str) -> &str {
    // RFC 9068 §2.1: strip optional "application/" prefix before comparing
    // case-insensitively.
    raw_typ
        .split_once('/')
        .filter(|(prefix, _)| prefix.eq_ignore_ascii_case("application"))
        .map_or(raw_typ, |(_, sub)| sub)
}

#[derive(Debug, Deserialize)]
struct RawJwsHeader {
    alg: Option<String>,
    #[serde(default)]
    typ: Option<String>,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    crit: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
struct RawAccessClaims {
    iss: Option<String>,
    aud: Option<String>,
    sub: Option<UserId>,
    username: Option<String>,
    iat: Option<i64>,
    exp: Option<i64>,
    nbf: Option<i64>,
}

/// Caching `EdDSA` and `ML-DSA` (`ML-DSA-44` / `ML-DSA-65`) JWKS verifier with
/// singleflight refresh and rate-limited unknown-`(kid, alg)` reloading.
pub struct JwksVerifier<F, C = SystemClock> {
    config: VerifierConfig,
    fetcher: F,
    clock: C,
    cache: RwLock<CacheState>,
    refresh_lock: Mutex<()>,
}

impl<F: JwksFetcher> JwksVerifier<F, SystemClock> {
    pub fn with_fetcher(config: VerifierConfig, fetcher: F) -> Self {
        Self::with_fetcher_and_clock(config, fetcher, SystemClock)
    }
}

#[cfg(feature = "reqwest")]
impl JwksVerifier<crate::ReqwestJwksFetcher, SystemClock> {
    /// Builds a production verifier that fetches keys from
    /// `<issuer>/.well-known/jwks.json` using `reqwest` over `rustls`.
    pub fn new(config: VerifierConfig) -> Result<Self, VerifierError> {
        let fetcher = crate::ReqwestJwksFetcher::new(&config.jwks_uri())?;
        Ok(Self::with_fetcher(config, fetcher))
    }
}

impl<F, C> JwksVerifier<F, C>
where
    F: JwksFetcher,
    C: Clock,
{
    pub fn with_fetcher_and_clock(config: VerifierConfig, fetcher: F, clock: C) -> Self {
        Self {
            config,
            fetcher,
            clock,
            cache: RwLock::new(CacheState::default()),
            refresh_lock: Mutex::new(()),
        }
    }

    pub fn config(&self) -> &VerifierConfig {
        &self.config
    }

    /// Forces an immediate JWKS fetch to warm or refresh the key cache.
    pub async fn refresh(&self) -> Result<(), VerifierError> {
        let _guard = self.refresh_lock.lock().await;
        self.fetch_and_store().await
    }

    /// Verifies an `EdDSA`, `ML-DSA-44`, or `ML-DSA-65` JWT access token and
    /// returns its validated claims.
    pub async fn verify(&self, token: &str) -> Result<VerifiedClaims, VerifierError> {
        if token.is_empty() || token.len() > MAX_JWT_LEN {
            return Err(VerifierError::MalformedToken);
        }

        let mut parts = token.split('.');
        let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(VerifierError::MalformedToken);
        };
        if header_b64.len() > MAX_JWS_HEADER_B64_LEN {
            return Err(VerifierError::MalformedToken);
        }

        let header_bytes = URL_SAFE_NO_PAD
            .decode(header_b64)
            .map_err(|_| VerifierError::MalformedToken)?;
        let header: RawJwsHeader =
            serde_json::from_slice(&header_bytes).map_err(|_| VerifierError::MalformedToken)?;

        // RFC 7515 §4.1.11: we support no critical extensions and empty `crit` is invalid.
        if header.crit.is_some() {
            return Err(VerifierError::MalformedToken);
        }

        let raw_alg = header.alg.as_deref().ok_or(VerifierError::MalformedToken)?;
        let alg = SupportedAlg::parse(raw_alg).ok_or(VerifierError::UnsupportedAlgorithm)?;

        let typ = header
            .typ
            .as_deref()
            .ok_or(VerifierError::InvalidTokenType)?;
        if !self.is_accepted_typ(typ) {
            return Err(VerifierError::InvalidTokenType);
        }

        let kid = header
            .kid
            .as_deref()
            .filter(|k| !k.is_empty())
            .ok_or(VerifierError::MissingKeyId)?;

        let verification_key = self.resolve_key(alg, kid).await?;
        let signing_input = &token[..header_b64.len() + 1 + payload_b64.len()];
        self.decode_and_validate(
            token,
            signing_input,
            payload_b64,
            sig_b64,
            alg,
            &verification_key,
        )
    }

    fn is_accepted_typ(&self, raw_typ: &str) -> bool {
        let normalized = normalize_typ(raw_typ);

        self.config
            .accepted_typs
            .iter()
            .any(|expected| normalized.eq_ignore_ascii_case(expected))
    }

    async fn resolve_key(
        &self,
        alg: SupportedAlg,
        kid: &str,
    ) -> Result<VerificationKey, VerifierError> {
        let now = self.clock.now_unix_secs();

        // Fast path: cache is fresh and contains the (alg, kid) key, or a
        // cold/stale fetch recently failed within `refresh_cooldown` (fail fast
        // without hitting `refresh_lock` or amplifying upstream outage traffic).
        let (is_fresh, can_force_refresh) = {
            let state = self
                .cache
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let fresh = state.is_fresh(now, self.config.cache_ttl);
            if fresh && let Some(key) = state.get_key(alg, kid) {
                return Ok(key);
            }
            if !fresh
                && let Some(reason) =
                    state.active_failure_cooldown(now, self.config.refresh_cooldown)
            {
                return Err(VerifierError::JwksFetch(reason.to_owned()));
            }
            (
                fresh,
                state.can_force_refresh(now, self.config.refresh_cooldown),
            )
        };

        // Slow path: either cache is empty/expired, or `(alg, kid)` is unknown
        // and the cooldown allows a forced refresh. Serialize refreshes via
        // `refresh_lock` so concurrent requests coalesce into one fetch.
        if !is_fresh || can_force_refresh {
            let _guard = self.refresh_lock.lock().await;
            let now = self.clock.now_unix_secs();

            let should_fetch = {
                let state = self
                    .cache
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let fresh = state.is_fresh(now, self.config.cache_ttl);
                if fresh && let Some(key) = state.get_key(alg, kid) {
                    return Ok(key);
                }
                if !fresh
                    && let Some(reason) =
                        state.active_failure_cooldown(now, self.config.refresh_cooldown)
                {
                    return Err(VerifierError::JwksFetch(reason.to_owned()));
                }
                !fresh || state.can_force_refresh(now, self.config.refresh_cooldown)
            };

            if should_fetch {
                self.fetch_and_store().await?;
            }
        }

        let state = self
            .cache
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.get_key(alg, kid).ok_or(VerifierError::UnknownKeyId)
    }

    async fn fetch_and_store(&self) -> Result<(), VerifierError> {
        // Record the refresh attempt timestamp before calling the fetcher so
        // failed fetches also respect `refresh_cooldown` and cannot amplify
        // traffic during unknown-kid floods or upstream outages.
        let attempt_time = self.clock.now_unix_secs();
        {
            let mut state = self
                .cache
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.last_refresh_attempt = Some(attempt_time);
        }

        let indexed = match self
            .fetcher
            .fetch_jwks()
            .await
            .and_then(|jwks| index_signing_keys(&jwks))
        {
            Ok(indexed) => indexed,
            Err(err) => {
                let failed_at = self.clock.now_unix_secs();
                let mut state = self
                    .cache
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                state.last_refresh_attempt = Some(failed_at);
                state.last_fetch_failure = Some((failed_at, err.to_string()));
                return Err(err);
            }
        };

        let fetched_at = self.clock.now_unix_secs();
        let mut state = self
            .cache
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.keys = indexed;
        state.fetched_at = Some(fetched_at);
        state.last_refresh_attempt = Some(fetched_at);
        state.last_fetch_failure = None;
        Ok(())
    }

    fn decode_and_validate(
        &self,
        token: &str,
        signing_input: &str,
        payload_b64: &str,
        sig_b64: &str,
        alg: SupportedAlg,
        verification_key: &VerificationKey,
    ) -> Result<VerifiedClaims, VerifierError> {
        let raw = match (alg, verification_key) {
            (SupportedAlg::EdDsa, VerificationKey::EdDsa(decoding_key)) => {
                // Pin algorithm to EdDSA strictly; validate `iss`, `aud`, and
                // `exp` explicitly below so `exp` uses our injected `Clock`
                // deterministically and each rejection maps to an exact
                // `VerifierError` variant.
                let mut validation = Validation::new(Algorithm::EdDSA);
                validation.validate_exp = false;
                validation.validate_nbf = false;
                validation.validate_aud = false;
                validation.required_spec_claims.clear();

                decode::<RawAccessClaims>(token, decoding_key, &validation)
                    .map_err(|err| match err.kind() {
                        ErrorKind::InvalidSignature => VerifierError::InvalidSignature,
                        ErrorKind::InvalidToken
                        | ErrorKind::Base64(_)
                        | ErrorKind::Utf8(_)
                        | ErrorKind::Json(_) => VerifierError::MalformedToken,
                        ErrorKind::InvalidAlgorithm => VerifierError::UnsupportedAlgorithm,
                        _ => VerifierError::InvalidClaims,
                    })?
                    .claims
            }
            (SupportedAlg::MlDsa44, VerificationKey::MlDsa44(pub_key)) => {
                verify_ml_dsa_signature(
                    pub_key,
                    signing_input.as_bytes(),
                    sig_b64,
                    ML_DSA_44_SIGNATURE_LEN,
                )?;
                decode_payload_claims(payload_b64)?
            }
            (SupportedAlg::MlDsa65, VerificationKey::MlDsa65(pub_key)) => {
                verify_ml_dsa_signature(
                    pub_key,
                    signing_input.as_bytes(),
                    sig_b64,
                    ML_DSA_65_SIGNATURE_LEN,
                )?;
                decode_payload_claims(payload_b64)?
            }
            _ => return Err(VerifierError::UnsupportedAlgorithm),
        };

        let iss = raw.iss.ok_or(VerifierError::InvalidIssuer)?;
        if iss != self.config.issuer {
            return Err(VerifierError::InvalidIssuer);
        }

        let aud = raw.aud.ok_or(VerifierError::InvalidAudience)?;
        if aud != self.config.audience {
            return Err(VerifierError::InvalidAudience);
        }

        let exp = raw.exp.ok_or(VerifierError::InvalidClaims)?;
        let now = self.clock.now_unix_secs();
        let leeway = self.config.leeway_secs;

        let Ok(exp_u64) = u64::try_from(exp) else {
            return Err(VerifierError::TokenExpired);
        };
        if now >= exp_u64.saturating_add(leeway) {
            return Err(VerifierError::TokenExpired);
        }

        if let Some(nbf) = raw.nbf
            && let Ok(nbf_u64) = u64::try_from(nbf)
            && now.saturating_add(leeway) < nbf_u64
        {
            return Err(VerifierError::InvalidClaims);
        }

        let sub = raw.sub.ok_or(VerifierError::InvalidClaims)?;
        let username = raw
            .username
            .filter(|u| !u.trim().is_empty())
            .ok_or(VerifierError::InvalidClaims)?;
        let iat = raw.iat.ok_or(VerifierError::InvalidClaims)?;

        Ok(VerifiedClaims {
            sub,
            username,
            aud,
            iss,
            iat,
            exp,
        })
    }
}

fn verify_ml_dsa_signature(
    public_key: &ParsedPublicKey,
    signing_input: &[u8],
    sig_b64: &str,
    expected_sig_len: usize,
) -> Result<(), VerifierError> {
    let mut sig_buf = [0u8; ML_DSA_65_SIGNATURE_LEN];
    let decoded_len = match URL_SAFE_NO_PAD.decode_slice(sig_b64, &mut sig_buf[..expected_sig_len])
    {
        Ok(len) => len,
        Err(DecodeSliceError::OutputSliceTooSmall) => return Err(VerifierError::InvalidSignature),
        Err(DecodeSliceError::DecodeError(_)) => return Err(VerifierError::MalformedToken),
    };
    if decoded_len != expected_sig_len {
        return Err(VerifierError::InvalidSignature);
    }

    public_key
        .verify_sig(signing_input, &sig_buf[..expected_sig_len])
        .map_err(|_| VerifierError::InvalidSignature)
}

fn decode_payload_claims(payload_b64: &str) -> Result<RawAccessClaims, VerifierError> {
    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| VerifierError::MalformedToken)?;
    serde_json::from_slice(&payload_bytes).map_err(|_| VerifierError::MalformedToken)
}
