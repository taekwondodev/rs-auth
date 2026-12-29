use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use base64::prelude::{BASE64_STANDARD, BASE64_URL_SAFE_NO_PAD};
use ed25519_dalek::SigningKey;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use rs_auth_verifier::{
    Clock, Jwk, Jwks, JwksFetcher, JwksVerifier, UserId, VerifierConfig, VerifierError,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;

const ISSUER: &str = "https://auth.example.com";
const AUDIENCE: &str = "billing-api";
const BASE_NOW: u64 = 1_750_000_000;

struct FakeClock {
    now: AtomicU64,
}

impl FakeClock {
    fn new(unix_secs: u64) -> Self {
        Self {
            now: AtomicU64::new(unix_secs),
        }
    }

    fn advance(&self, secs: u64) {
        self.now.fetch_add(secs, Ordering::SeqCst);
    }
}

impl Clock for FakeClock {
    fn now_unix_secs(&self) -> u64 {
        self.now.load(Ordering::SeqCst)
    }
}

struct FakeFetcher {
    responses: Mutex<VecDeque<Result<Jwks, VerifierError>>>,
    fallback: Mutex<Option<Jwks>>,
    calls: AtomicUsize,
}

impl FakeFetcher {
    fn static_jwks(jwks: Jwks) -> Arc<Self> {
        Arc::new(Self {
            responses: Mutex::new(VecDeque::new()),
            fallback: Mutex::new(Some(jwks)),
            calls: AtomicUsize::new(0),
        })
    }

    fn sequence(items: Vec<Result<Jwks, VerifierError>>) -> Arc<Self> {
        Arc::new(Self {
            responses: Mutex::new(items.into()),
            fallback: Mutex::new(None),
            calls: AtomicUsize::new(0),
        })
    }

    fn set_jwks(&self, jwks: Jwks) {
        *self.fallback.lock().unwrap() = Some(jwks);
    }

    fn fetch_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl JwksFetcher for FakeFetcher {
    async fn fetch_jwks(&self) -> Result<Jwks, VerifierError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if let Some(next) = self.responses.lock().unwrap().pop_front() {
            return next;
        }
        self.fallback
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| VerifierError::JwksFetch("no fixture configured".to_owned()))
    }
}

struct TestEdKey {
    kid: String,
    encoding_key: EncodingKey,
    public_jwk: Jwk,
}

impl TestEdKey {
    fn from_seed(seed_byte: u8) -> Self {
        let signing_key = SigningKey::from_bytes(&[seed_byte; 32]);
        let verifying_key = signing_key.verifying_key();
        let x = BASE64_URL_SAFE_NO_PAD.encode(verifying_key.to_bytes());
        let canonical = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#);
        let kid = BASE64_URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()));
        let encoding_key = EncodingKey::from_ed_pem(&ed25519_to_pkcs8_pem(&signing_key))
            .expect("valid test Ed25519 key");

        let public_jwk = Jwk {
            kty: "OKP".to_owned(),
            kid: Some(kid.clone()),
            alg: Some("EdDSA".to_owned()),
            key_use: Some("sig".to_owned()),
            crv: Some("Ed25519".to_owned()),
            x: Some(x),
            pub_key: None,
        };

        Self {
            kid,
            encoding_key,
            public_jwk,
        }
    }

    fn sign(&self, claims: &TestClaims, typ: Option<&str>, kid_override: Option<&str>) -> String {
        let mut header = Header::new(Algorithm::EdDSA);
        header.typ = typ.map(str::to_owned);
        header.kid = kid_override.map(str::to_owned);
        encode(&header, claims, &self.encoding_key).expect("encode EdDSA JWT")
    }
}

fn ed25519_to_pkcs8_pem(signing_key: &SigningKey) -> Vec<u8> {
    let mut pkcs8 = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    pkcs8.extend_from_slice(&signing_key.to_bytes());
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

#[derive(Serialize)]
struct TestClaims {
    iss: String,
    aud: String,
    sub: UserId,
    username: String,
    iat: i64,
    exp: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    nbf: Option<i64>,
}

impl TestClaims {
    fn valid(now: u64) -> Self {
        Self {
            iss: ISSUER.to_owned(),
            aud: AUDIENCE.to_owned(),
            sub: UserId::new(Uuid::new_v4()),
            username: "alice".to_owned(),
            iat: now as i64,
            exp: (now + 300) as i64,
            nbf: None,
        }
    }
}

fn default_config() -> VerifierConfig {
    VerifierConfig::new(ISSUER, AUDIENCE)
        .unwrap()
        .with_leeway_secs(0)
        .with_cache_ttl(Duration::from_secs(300))
        .with_refresh_cooldown(Duration::from_secs(30))
}

#[tokio::test]
async fn verifies_valid_eddsa_token_and_caches_jwks() {
    let key = TestEdKey::from_seed(1);
    let fetcher = FakeFetcher::static_jwks(Jwks {
        keys: vec![key.public_jwk.clone()],
    });
    let clock = Arc::new(FakeClock::new(BASE_NOW));
    let verifier =
        JwksVerifier::with_fetcher_and_clock(default_config(), Arc::clone(&fetcher), clock);

    let claims_in = TestClaims::valid(BASE_NOW);
    let token = key.sign(&claims_in, Some("at+jwt"), Some(&key.kid));

    let verified = verifier
        .verify(&token)
        .await
        .expect("valid EdDSA token verifies");
    assert_eq!(verified.sub, claims_in.sub);
    assert_eq!(verified.user_id(), claims_in.sub);
    assert_eq!(verified.username(), "alice");
    assert_eq!(verified.audience(), AUDIENCE);
    assert_eq!(verified.issuer(), ISSUER);
    assert_eq!(fetcher.fetch_count(), 1);

    let verified_again = verifier.verify(&token).await.expect("cached verify");
    assert_eq!(verified_again, verified);
    assert_eq!(
        fetcher.fetch_count(),
        1,
        "second verification must hit the cache without re-fetching JWKS"
    );

    let rfc_typ_token = key.sign(&claims_in, Some("application/AT+JWT"), Some(&key.kid));
    verifier
        .verify(&rfc_typ_token)
        .await
        .expect("RFC 9068 §2.1: application/at+jwt media type must be accepted case-insensitively");
}

#[tokio::test]
async fn selects_matching_kid_and_ignores_future_unsupported_jwks() {
    let key_old = TestEdKey::from_seed(10);
    let key_new = TestEdKey::from_seed(11);
    let future_pq_jwk = Jwk {
        kty: "AKP".to_owned(),
        kid: Some("pq-key-future".to_owned()),
        alg: Some("ML-DSA-87".to_owned()),
        key_use: Some("sig".to_owned()),
        crv: None,
        x: None,
        pub_key: None,
    };

    let fetcher = FakeFetcher::static_jwks(Jwks {
        keys: vec![
            future_pq_jwk,
            key_old.public_jwk.clone(),
            key_new.public_jwk.clone(),
        ],
    });
    let clock = Arc::new(FakeClock::new(BASE_NOW));
    let verifier = JwksVerifier::with_fetcher_and_clock(default_config(), fetcher, clock);

    let claims_in = TestClaims::valid(BASE_NOW);
    let old_token = key_old.sign(&claims_in, Some("at+jwt"), Some(&key_old.kid));
    let new_token = key_new.sign(&claims_in, Some("at+jwt"), Some(&key_new.kid));

    assert_eq!(
        verifier.verify(&old_token).await.unwrap().sub,
        claims_in.sub
    );
    assert_eq!(
        verifier.verify(&new_token).await.unwrap().sub,
        claims_in.sub
    );

    let wrong_sig = key_new.sign(&claims_in, Some("at+jwt"), Some(&key_old.kid));
    assert!(
        matches!(
            verifier.verify(&wrong_sig).await,
            Err(VerifierError::InvalidSignature)
        ),
        "signature created by key_new claiming key_old's kid must fail signature verification"
    );
}

#[tokio::test]
async fn rejects_mismatched_iss_aud_and_expired_tokens_with_injected_clock() {
    let key = TestEdKey::from_seed(2);
    let fetcher = FakeFetcher::static_jwks(Jwks {
        keys: vec![key.public_jwk.clone()],
    });
    let clock = Arc::new(FakeClock::new(BASE_NOW));
    let verifier =
        JwksVerifier::with_fetcher_and_clock(default_config(), fetcher, Arc::clone(&clock));

    let mut bad_iss = TestClaims::valid(BASE_NOW);
    bad_iss.iss = "https://evil.example.com".to_owned();
    let tok = key.sign(&bad_iss, Some("at+jwt"), Some(&key.kid));
    assert!(
        matches!(
            verifier.verify(&tok).await,
            Err(VerifierError::InvalidIssuer)
        ),
        "token with a wrong issuer must be rejected"
    );

    let mut bad_aud = TestClaims::valid(BASE_NOW);
    bad_aud.aud = "other-service".to_owned();
    let tok = key.sign(&bad_aud, Some("at+jwt"), Some(&key.kid));
    assert!(
        matches!(
            verifier.verify(&tok).await,
            Err(VerifierError::InvalidAudience)
        ),
        "token with a wrong audience must be rejected"
    );

    let mut expiring = TestClaims::valid(BASE_NOW);
    expiring.exp = (BASE_NOW + 60) as i64;
    let tok = key.sign(&expiring, Some("at+jwt"), Some(&key.kid));

    clock.advance(59);
    assert!(
        verifier.verify(&tok).await.is_ok(),
        "token must still be valid at exp - 1 with zero leeway"
    );

    clock.advance(1);
    assert!(
        matches!(
            verifier.verify(&tok).await,
            Err(VerifierError::TokenExpired)
        ),
        "token must be expired at exp with zero leeway"
    );

    let mut future_nbf = TestClaims::valid(BASE_NOW + 60);
    future_nbf.nbf = Some((BASE_NOW + 120) as i64);
    let tok = key.sign(&future_nbf, Some("at+jwt"), Some(&key.kid));
    assert!(
        matches!(
            verifier.verify(&tok).await,
            Err(VerifierError::InvalidClaims)
        ),
        "token with a future nbf must be rejected"
    );
}

#[tokio::test]
async fn unknown_kid_triggers_rate_limited_refresh_and_recovers_after_rotation() {
    let key_v1 = TestEdKey::from_seed(20);
    let key_v2 = TestEdKey::from_seed(21);

    let fetcher = FakeFetcher::static_jwks(Jwks {
        keys: vec![key_v1.public_jwk.clone()],
    });
    let clock = Arc::new(FakeClock::new(BASE_NOW));
    let verifier = JwksVerifier::with_fetcher_and_clock(
        default_config()
            .with_cache_ttl(Duration::from_secs(300))
            .with_refresh_cooldown(Duration::from_secs(30)),
        Arc::clone(&fetcher),
        Arc::clone(&clock),
    );

    let claims_in = TestClaims::valid(BASE_NOW);
    let tok_v1 = key_v1.sign(&claims_in, Some("at+jwt"), Some(&key_v1.kid));
    verifier.verify(&tok_v1).await.expect("initial v1 verifies");
    assert_eq!(fetcher.fetch_count(), 1);

    fetcher.set_jwks(Jwks {
        keys: vec![key_v1.public_jwk.clone(), key_v2.public_jwk.clone()],
    });
    let tok_v2 = key_v2.sign(&claims_in, Some("at+jwt"), Some(&key_v2.kid));

    clock.advance(10);
    assert!(
        matches!(
            verifier.verify(&tok_v2).await,
            Err(VerifierError::UnknownKeyId)
        ),
        "unknown kid inside the cooldown window (10s < 30s) must be rejected"
    );
    assert_eq!(
        fetcher.fetch_count(),
        1,
        "unknown kid inside the cooldown window must not re-fetch"
    );

    clock.advance(20);
    verifier
        .verify(&tok_v2)
        .await
        .expect("v2 verifies after rate-limited refresh");
    assert_eq!(
        fetcher.fetch_count(),
        2,
        "once cooldown elapses (total 30s >= 30s) an unknown kid must trigger exactly one refresh"
    );

    let forged = key_v2.sign(&claims_in, Some("at+jwt"), Some("forged-kid-1"));
    assert!(
        matches!(
            verifier.verify(&forged).await,
            Err(VerifierError::UnknownKeyId)
        ),
        "forged unknown kid within cooldown must be rejected"
    );
    assert_eq!(
        fetcher.fetch_count(),
        2,
        "forged unknown kids within cooldown must not cause extra fetches"
    );

    fetcher.set_jwks(Jwks {
        keys: vec![key_v2.public_jwk.clone()],
    });
    clock.advance(300);
    let fresh_claims = TestClaims::valid(BASE_NOW + 330);
    let retired_v1 = key_v1.sign(&fresh_claims, Some("at+jwt"), Some(&key_v1.kid));
    assert!(
        matches!(
            verifier.verify(&retired_v1).await,
            Err(VerifierError::UnknownKeyId)
        ),
        "after the cache TTL expires (300s after the second fetch) the next verify must refresh even for a known kid"
    );
    assert_eq!(
        fetcher.fetch_count(),
        3,
        "cache TTL expiry must trigger exactly one more fetch"
    );
}

#[tokio::test]
async fn rejects_mismatched_alg_missing_kid_and_wrong_typ_before_fetching() {
    let key = TestEdKey::from_seed(30);
    let fetcher = FakeFetcher::static_jwks(Jwks {
        keys: vec![key.public_jwk.clone()],
    });
    let clock = Arc::new(FakeClock::new(BASE_NOW));
    let verifier =
        JwksVerifier::with_fetcher_and_clock(default_config(), Arc::clone(&fetcher), clock);

    let claims_in = TestClaims::valid(BASE_NOW);

    let mut hs_header = Header::new(Algorithm::HS256);
    hs_header.typ = Some("at+jwt".to_owned());
    hs_header.kid = Some(key.kid.clone());
    let hs_token = encode(
        &hs_header,
        &claims_in,
        &EncodingKey::from_secret(b"not-an-ed25519-key").unwrap(),
    )
    .unwrap();
    assert!(
        matches!(
            verifier.verify(&hs_token).await,
            Err(VerifierError::UnsupportedAlgorithm)
        ),
        "symmetric HS256 token (algorithm-confusion attempt) must be rejected"
    );
    assert_eq!(
        fetcher.fetch_count(),
        0,
        "HS256 rejection must happen before any JWKS fetch"
    );

    let no_kid = key.sign(&claims_in, Some("at+jwt"), None);
    assert!(
        matches!(
            verifier.verify(&no_kid).await,
            Err(VerifierError::MissingKeyId)
        ),
        "token without kid must be rejected"
    );
    assert_eq!(
        fetcher.fetch_count(),
        0,
        "missing kid must be rejected before any JWKS fetch"
    );

    let jwt_typ = key.sign(&claims_in, Some("JWT"), Some(&key.kid));
    assert!(
        matches!(
            verifier.verify(&jwt_typ).await,
            Err(VerifierError::InvalidTokenType)
        ),
        "OIDC id_token / central JWT typ must be rejected by default"
    );
    assert_eq!(
        fetcher.fetch_count(),
        0,
        "JWT typ rejection must happen before any JWKS fetch"
    );

    let permissive = JwksVerifier::with_fetcher_and_clock(
        default_config().also_accept_jwt_typ(),
        Arc::clone(&fetcher),
        Arc::new(FakeClock::new(BASE_NOW)),
    );
    assert!(
        permissive.verify(&jwt_typ).await.is_ok(),
        "explicitly opting into central SSO \"JWT\" typ must allow it"
    );
}

#[tokio::test]
async fn config_rejects_empty_issuer_or_audience_and_strips_trailing_slash() {
    assert!(matches!(
        VerifierConfig::new("", AUDIENCE),
        Err(VerifierError::InvalidConfig(_))
    ));
    assert!(matches!(
        VerifierConfig::new(ISSUER, "  "),
        Err(VerifierError::InvalidConfig(_))
    ));

    let cfg = VerifierConfig::new("https://auth.example.com/", AUDIENCE).unwrap();
    assert_eq!(cfg.issuer(), "https://auth.example.com");
    assert_eq!(
        cfg.jwks_uri(),
        "https://auth.example.com/.well-known/jwks.json"
    );
}

#[tokio::test]
async fn cold_and_stale_fetch_failures_coalesce_and_respect_cooldown() {
    let key = TestEdKey::from_seed(35);
    let fetcher = FakeFetcher::sequence(vec![
        Err(VerifierError::JwksFetch("upstream 503".to_owned())),
        Ok(Jwks {
            keys: vec![key.public_jwk.clone()],
        }),
    ]);
    let clock = Arc::new(FakeClock::new(BASE_NOW));
    let verifier = Arc::new(JwksVerifier::with_fetcher_and_clock(
        default_config().with_refresh_cooldown(Duration::from_secs(30)),
        Arc::clone(&fetcher),
        Arc::clone(&clock),
    ));

    let token = key.sign(&TestClaims::valid(BASE_NOW), Some("at+jwt"), Some(&key.kid));

    let mut handles = Vec::with_capacity(8);
    for _ in 0..8 {
        let v = Arc::clone(&verifier);
        let t = token.clone();
        handles.push(tokio::spawn(async move { v.verify(&t).await }));
    }
    for h in handles {
        assert!(
            matches!(h.await.unwrap(), Err(VerifierError::JwksFetch(_))),
            "cold-cache request during an outage must fail with JwksFetch"
        );
    }
    assert_eq!(
        fetcher.fetch_count(),
        1,
        "8 concurrent cold-cache requests during an outage must coalesce into 1 upstream fetch"
    );

    clock.advance(15);
    assert!(
        matches!(
            verifier.verify(&token).await,
            Err(VerifierError::JwksFetch(_))
        ),
        "request within cooldown must fail fast"
    );
    assert_eq!(
        fetcher.fetch_count(),
        1,
        "request within cooldown must not hit upstream"
    );

    clock.advance(15);
    verifier
        .verify(&token)
        .await
        .expect("verifier recovers after failure cooldown");
    assert_eq!(
        fetcher.fetch_count(),
        2,
        "after cooldown expires the verifier must retry exactly once"
    );
}

#[tokio::test]
async fn rejects_malformed_ed25519_jwk_and_duplicate_kids_and_normalizes_typs() {
    let key = TestEdKey::from_seed(36);
    let claims = TestClaims::valid(BASE_NOW);
    let token = key.sign(&claims, Some("at+jwt"), Some(&key.kid));

    let mut bad_x = key.public_jwk.clone();
    bad_x.x = Some("AAAA".to_owned());
    let verifier = JwksVerifier::with_fetcher_and_clock(
        default_config(),
        FakeFetcher::static_jwks(Jwks { keys: vec![bad_x] }),
        Arc::new(FakeClock::new(BASE_NOW)),
    );
    assert!(
        matches!(
            verifier.verify(&token).await,
            Err(VerifierError::InvalidJwks(_))
        ),
        "Ed25519 `x` shorter than 32 bytes must fail JWKS indexing with InvalidJwks"
    );

    let verifier = JwksVerifier::with_fetcher_and_clock(
        default_config(),
        FakeFetcher::static_jwks(Jwks {
            keys: vec![key.public_jwk.clone(), key.public_jwk.clone()],
        }),
        Arc::new(FakeClock::new(BASE_NOW)),
    );
    assert!(
        matches!(
            verifier.verify(&token).await,
            Err(VerifierError::InvalidJwks(_))
        ),
        "duplicate `kid` in JWKS must fail with InvalidJwks"
    );

    let verifier = JwksVerifier::with_fetcher_and_clock(
        default_config()
            .with_accepted_typs(["application/at+jwt"])
            .unwrap(),
        FakeFetcher::static_jwks(Jwks {
            keys: vec![key.public_jwk.clone()],
        }),
        Arc::new(FakeClock::new(BASE_NOW)),
    );
    verifier
        .verify(&token)
        .await
        .expect("`with_accepted_typs([\"application/at+jwt\"])` must normalize the media-type prefix so at+jwt is accepted");
}

struct TestMlDsaKey {
    alg: &'static str,
    sig_len: usize,
    kid: String,
    key_pair: aws_lc_rs::signature::PqdsaKeyPair,
    public_jwk: Jwk,
}

impl TestMlDsaKey {
    fn from_seed(alg: &'static str, seed_byte: u8) -> Self {
        use aws_lc_rs::signature::{KeyPair, ML_DSA_44_SIGNING, ML_DSA_65_SIGNING, PqdsaKeyPair};

        let (signing_alg, sig_len) = match alg {
            "ML-DSA-44" => (&ML_DSA_44_SIGNING, 2420),
            "ML-DSA-65" => (&ML_DSA_65_SIGNING, 3309),
            other => panic!("unsupported test alg {other}"),
        };
        let key_pair =
            PqdsaKeyPair::from_seed(signing_alg, &[seed_byte; 32]).expect("valid ML-DSA test key");
        let pub_b64 = BASE64_URL_SAFE_NO_PAD.encode(key_pair.public_key().as_ref());
        let canonical = format!(r#"{{"alg":"{alg}","kty":"AKP","pub":"{pub_b64}"}}"#);
        let kid = BASE64_URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()));

        let public_jwk = Jwk {
            kty: "AKP".to_owned(),
            kid: Some(kid.clone()),
            alg: Some(alg.to_owned()),
            key_use: Some("sig".to_owned()),
            crv: None,
            x: None,
            pub_key: Some(pub_b64),
        };

        Self {
            alg,
            sig_len,
            kid,
            key_pair,
            public_jwk,
        }
    }

    fn sign(
        &self,
        claims: &TestClaims,
        alg_override: Option<&str>,
        typ: Option<&str>,
        kid_override: Option<&str>,
    ) -> String {
        let mut header = serde_json::Map::new();
        header.insert(
            "alg".to_owned(),
            serde_json::Value::String(alg_override.unwrap_or(self.alg).to_owned()),
        );
        if let Some(t) = typ {
            header.insert("typ".to_owned(), serde_json::Value::String(t.to_owned()));
        }
        if let Some(k) = kid_override {
            header.insert("kid".to_owned(), serde_json::Value::String(k.to_owned()));
        }
        self.sign_raw_header(&serde_json::to_vec(&header).expect("header json"), claims)
    }

    /// Signs a verbatim protected-header JSON so tests can exercise wire forms
    /// (e.g. RFC 8259 escapes) that `serde_json` never emits.
    fn sign_raw_header(&self, header_json: &[u8], claims: &TestClaims) -> String {
        let header_b64 = BASE64_URL_SAFE_NO_PAD.encode(header_json);
        let payload_b64 =
            BASE64_URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).expect("claims json"));
        let signing_input = format!("{header_b64}.{payload_b64}");

        let mut sig = vec![0u8; self.sig_len];
        let written = self
            .key_pair
            .sign(signing_input.as_bytes(), &mut sig)
            .expect("sign ML-DSA test JWT");
        assert_eq!(written, self.sig_len);
        let sig_b64 = BASE64_URL_SAFE_NO_PAD.encode(&sig);
        format!("{signing_input}.{sig_b64}")
    }
}

#[tokio::test]
async fn verifies_ml_dsa_44_and_65_against_akp_jwks_and_rejects_tampering_and_alg_confusion() {
    let ed_key = TestEdKey::from_seed(50);
    let ml44_key = TestMlDsaKey::from_seed("ML-DSA-44", 51);
    let ml65_key = TestMlDsaKey::from_seed("ML-DSA-65", 52);

    let jwks_json = serde_json::json!({
        "keys": [
            {
                "kty": "OKP",
                "crv": "Ed25519",
                "use": "sig",
                "alg": "EdDSA",
                "kid": ed_key.kid,
                "x": ed_key.public_jwk.x,
            },
            {
                "kty": "AKP",
                "use": "sig",
                "alg": "ML-DSA-44",
                "kid": ml44_key.kid,
                "pub": ml44_key.public_jwk.pub_key,
            },
            {
                "kty": "AKP",
                "use": "sig",
                "alg": "ML-DSA-65",
                "kid": ml65_key.kid,
                "pub": ml65_key.public_jwk.pub_key,
            },
        ]
    });
    let jwks = Jwks::from_json_str(&jwks_json.to_string())
        .expect("raw RFC 9964 JSON wire format must parse, verifying the `pub` serde rename");

    let fetcher = FakeFetcher::static_jwks(jwks);
    let clock = Arc::new(FakeClock::new(BASE_NOW));
    let verifier = JwksVerifier::with_fetcher_and_clock(
        default_config(),
        Arc::clone(&fetcher),
        Arc::clone(&clock),
    );

    let claims_in = TestClaims::valid(BASE_NOW);

    for key in [&ml44_key, &ml65_key] {
        let token = key.sign(&claims_in, None, Some("at+jwt"), Some(&key.kid));
        let verified = verifier
            .verify(&token)
            .await
            .expect("valid ML-DSA token must verify alongside EdDSA");
        assert_eq!(verified.sub, claims_in.sub);
        assert_eq!(verified.username(), "alice");
        assert_eq!(verified.audience(), AUDIENCE);
        assert_eq!(verified.issuer(), ISSUER);

        let parts: Vec<&str> = token.split('.').collect();
        let mut sig_bytes = BASE64_URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
        sig_bytes[17] ^= 0x80;
        let tampered = format!(
            "{}.{}.{}",
            parts[0],
            parts[1],
            BASE64_URL_SAFE_NO_PAD.encode(sig_bytes)
        );
        assert!(
            matches!(
                verifier.verify(&tampered).await,
                Err(VerifierError::InvalidSignature)
            ),
            "tampered signature byte must be rejected with InvalidSignature"
        );

        let short_sig = format!(
            "{}.{}.{}",
            parts[0],
            parts[1],
            BASE64_URL_SAFE_NO_PAD.encode([0u8; 64])
        );
        assert!(
            matches!(
                verifier.verify(&short_sig).await,
                Err(VerifierError::InvalidSignature)
            ),
            "truncated signature must be rejected with InvalidSignature"
        );
    }
    assert_eq!(fetcher.fetch_count(), 1);

    let ml44_claiming_65_same_kid = ml44_key.sign(
        &claims_in,
        Some("ML-DSA-65"),
        Some("at+jwt"),
        Some(&ml44_key.kid),
    );
    assert!(
        matches!(
            verifier.verify(&ml44_claiming_65_same_kid).await,
            Err(VerifierError::UnknownKeyId)
        ),
        "ML-DSA-44 signature claiming ML-DSA-65 with its own kid must not resolve a key"
    );

    let ml44_claiming_65_other_kid = ml44_key.sign(
        &claims_in,
        Some("ML-DSA-65"),
        Some("at+jwt"),
        Some(&ml65_key.kid),
    );
    assert!(
        matches!(
            verifier.verify(&ml44_claiming_65_other_kid).await,
            Err(VerifierError::InvalidSignature)
        ),
        "ML-DSA-44 signature claiming ML-DSA-65 with the ML-DSA-65 kid must fail signature verification"
    );

    let ed_claiming_ml44_kid = ed_key.sign(&claims_in, Some("at+jwt"), Some(&ml44_key.kid));
    assert!(
        matches!(
            verifier.verify(&ed_claiming_ml44_kid).await,
            Err(VerifierError::UnknownKeyId)
        ),
        "EdDSA token carrying the ML-DSA-44 kid must not resolve a key"
    );

    let ml44_claiming_ed_alg =
        ml44_key.sign(&claims_in, Some("EdDSA"), Some("at+jwt"), Some(&ed_key.kid));
    assert!(
        matches!(
            verifier.verify(&ml44_claiming_ed_alg).await,
            Err(VerifierError::InvalidSignature)
        ),
        "ML-DSA-44 signature claiming EdDSA with the Ed25519 kid must fail signature verification"
    );

    let ml87_token = ml65_key.sign(
        &claims_in,
        Some("ML-DSA-87"),
        Some("at+jwt"),
        Some(&ml65_key.kid),
    );
    assert!(
        matches!(
            verifier.verify(&ml87_token).await,
            Err(VerifierError::UnsupportedAlgorithm)
        ),
        "unsupported ML-DSA-87 must be rejected before touching JWKS"
    );

    let cold_fetcher = FakeFetcher::static_jwks(Jwks {
        keys: vec![ml44_key.public_jwk.clone()],
    });
    let cold_verifier = JwksVerifier::with_fetcher_and_clock(
        default_config(),
        Arc::clone(&cold_fetcher),
        Arc::new(FakeClock::new(BASE_NOW)),
    );
    let empty_crit_hdr = serde_json::json!({
        "typ": "at+jwt",
        "alg": "ML-DSA-44",
        "kid": ml44_key.kid,
        "crit": [],
    });
    let empty_crit_tok = format!(
        "{}.{}.{}",
        BASE64_URL_SAFE_NO_PAD.encode(serde_json::to_vec(&empty_crit_hdr).unwrap()),
        BASE64_URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims_in).unwrap()),
        BASE64_URL_SAFE_NO_PAD.encode([0u8; 64]),
    );
    assert!(
        matches!(
            cold_verifier.verify(&empty_crit_tok).await,
            Err(VerifierError::MalformedToken)
        ),
        "RFC 7515 §4.1.11: empty `crit: []` header must be rejected as MalformedToken"
    );
    let huge_hdr = format!("{}.payload.sig", "a".repeat(1025));
    assert!(
        matches!(
            cold_verifier.verify(&huge_hdr).await,
            Err(VerifierError::MalformedToken)
        ),
        "header over 1 KiB must be rejected as MalformedToken"
    );
    let huge_tok = format!("hdr.{}.sig", "b".repeat(17 * 1024));
    assert!(
        matches!(
            cold_verifier.verify(&huge_tok).await,
            Err(VerifierError::MalformedToken)
        ),
        "token over 16 KiB must be rejected as MalformedToken"
    );
    assert_eq!(
        cold_fetcher.fetch_count(),
        0,
        "malformed tokens must be rejected without fetching JWKS"
    );

    let mut expiring = TestClaims::valid(BASE_NOW);
    expiring.exp = (BASE_NOW + 60) as i64;
    let tok = ml65_key.sign(&expiring, None, Some("at+jwt"), Some(&ml65_key.kid));
    clock.advance(59);
    assert!(
        verifier.verify(&tok).await.is_ok(),
        "ML-DSA token must still be valid at exp - 1"
    );
    clock.advance(1);
    assert!(
        matches!(
            verifier.verify(&tok).await,
            Err(VerifierError::TokenExpired)
        ),
        "ML-DSA token must be expired at exp"
    );
}

/// RFC 8259 escapes in protected-header values decode to the same `alg`,
/// `typ`, and `kid` as their plain form, and any non-null `crit` value is rejected.
#[tokio::test]
async fn accepts_json_escaped_header_values_and_rejects_any_crit_value() {
    let key = TestMlDsaKey::from_seed("ML-DSA-44", 53);
    let verifier = JwksVerifier::with_fetcher_and_clock(
        default_config(),
        FakeFetcher::static_jwks(Jwks {
            keys: vec![key.public_jwk.clone()],
        }),
        Arc::new(FakeClock::new(BASE_NOW)),
    );
    let claims_in = TestClaims::valid(BASE_NOW);
    let escaped_kid: String = key
        .kid
        .chars()
        .map(|ch| format!("\\u{:04x}", u32::from(ch)))
        .collect();

    let escaped_hdr =
        format!(r#"{{"alg":"ML-DSA-\u0034\u0034","typ":"at\u002bjwt","kid":"{escaped_kid}"}}"#);
    let verified = verifier
        .verify(&key.sign_raw_header(escaped_hdr.as_bytes(), &claims_in))
        .await
        .expect("escaped alg/typ/kid must verify like their unescaped form");
    assert_eq!(verified.sub, claims_in.sub);
    assert_eq!(verified.username(), "alice");

    for crit in [r#"["exp"]"#, r#""exp""#, "{}"] {
        let crit_hdr = format!(
            r#"{{"alg":"ML-DSA-44","typ":"at+jwt","kid":"{}","crit":{crit}}}"#,
            key.kid
        );
        assert!(
            matches!(
                verifier
                    .verify(&key.sign_raw_header(crit_hdr.as_bytes(), &claims_in))
                    .await,
                Err(VerifierError::MalformedToken)
            ),
            "RFC 7515 §4.1.11: `crit: {crit}` must be rejected as MalformedToken"
        );
    }
}

#[tokio::test]
async fn rejects_malformed_akp_jwks_and_rotates_ml_dsa_keys() {
    let ml44_v1 = TestMlDsaKey::from_seed("ML-DSA-44", 60);
    let ml44_v2 = TestMlDsaKey::from_seed("ML-DSA-44", 61);
    let claims = TestClaims::valid(BASE_NOW);
    let tok_v1 = ml44_v1.sign(&claims, None, Some("at+jwt"), Some(&ml44_v1.kid));
    let tok_v2 = ml44_v2.sign(&claims, None, Some("at+jwt"), Some(&ml44_v2.kid));

    let mut missing_pub = ml44_v1.public_jwk.clone();
    missing_pub.pub_key = None;
    let verifier = JwksVerifier::with_fetcher_and_clock(
        default_config(),
        FakeFetcher::static_jwks(Jwks {
            keys: vec![missing_pub],
        }),
        Arc::new(FakeClock::new(BASE_NOW)),
    );
    assert!(
        matches!(
            verifier.verify(&tok_v1).await,
            Err(VerifierError::InvalidJwks(_))
        ),
        "missing `pub` in ML-DSA-44 AKP JWK must fail with InvalidJwks"
    );

    let mut wrong_len_pub = ml44_v1.public_jwk.clone();
    wrong_len_pub.pub_key = Some(BASE64_URL_SAFE_NO_PAD.encode([0u8; 32]));
    let verifier = JwksVerifier::with_fetcher_and_clock(
        default_config(),
        FakeFetcher::static_jwks(Jwks {
            keys: vec![wrong_len_pub],
        }),
        Arc::new(FakeClock::new(BASE_NOW)),
    );
    assert!(
        matches!(
            verifier.verify(&tok_v1).await,
            Err(VerifierError::InvalidJwks(_))
        ),
        "wrong-length `pub` in ML-DSA-44 AKP JWK must fail with InvalidJwks"
    );

    let fetcher = FakeFetcher::static_jwks(Jwks {
        keys: vec![ml44_v1.public_jwk.clone()],
    });
    let clock = Arc::new(FakeClock::new(BASE_NOW));
    let verifier = JwksVerifier::with_fetcher_and_clock(
        default_config().with_refresh_cooldown(Duration::from_secs(30)),
        Arc::clone(&fetcher),
        Arc::clone(&clock),
    );
    verifier.verify(&tok_v1).await.expect("v1 verifies");
    fetcher.set_jwks(Jwks {
        keys: vec![ml44_v1.public_jwk.clone(), ml44_v2.public_jwk.clone()],
    });
    clock.advance(30);
    verifier
        .verify(&tok_v2)
        .await
        .expect("unknown ML-DSA kid must verify after the post-cooldown refresh");
    assert_eq!(
        fetcher.fetch_count(),
        2,
        "unknown ML-DSA kid after cooldown must trigger exactly one refresh"
    );
}

#[cfg(feature = "axum")]
mod axum_tests {
    use super::*;
    use axum::body::Body;
    use axum::extract::Extension;
    use axum::http::{Method, Request, StatusCode, header};
    use axum::middleware;
    use axum::routing::get;
    use axum::{Json, Router};
    use rs_auth_verifier::VerifiedClaims;
    use rs_auth_verifier::axum_support::{VerifierState, require_auth};
    use tower::ServiceExt;

    #[derive(Clone)]
    struct CustomAppState {
        verifier: Arc<JwksVerifier<Arc<FakeFetcher>, Arc<FakeClock>>>,
    }

    impl VerifierState for CustomAppState {
        type Fetcher = Arc<FakeFetcher>;
        type Clock = Arc<FakeClock>;

        fn verifier(&self) -> &JwksVerifier<Self::Fetcher, Self::Clock> {
            &self.verifier
        }
    }

    #[tokio::test]
    async fn axum_extractor_verifies_bearer_and_sanitizes_rejections() {
        let key = TestEdKey::from_seed(40);
        let fetcher = FakeFetcher::static_jwks(Jwks {
            keys: vec![key.public_jwk.clone()],
        });
        let clock = Arc::new(FakeClock::new(BASE_NOW));
        let verifier = Arc::new(JwksVerifier::with_fetcher_and_clock(
            default_config(),
            fetcher,
            clock,
        ));

        let app = Router::new()
            .route(
                "/me",
                get(|claims: VerifiedClaims| async move {
                    Json(serde_json::json!({
                        "user_id": claims.sub,
                        "username": claims.username,
                        "aud": claims.aud,
                    }))
                }),
            )
            .with_state(verifier);

        let claims_in = TestClaims::valid(BASE_NOW);
        let token = key.sign(&claims_in, Some("at+jwt"), Some(&key.kid));

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/me")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "valid Bearer token must succeed"
        );
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["user_id"], claims_in.sub.to_string());
        assert_eq!(json["username"], "alice");
        assert_eq!(json["aud"], AUDIENCE);

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/me")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "missing Authorization header must yield 401"
        );
        assert_eq!(
            resp.headers().get(header::WWW_AUTHENTICATE).unwrap(),
            "Bearer",
            "401 must carry WWW-Authenticate: Bearer"
        );
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            serde_json::json!({"error": "unauthorized"})
        );
    }

    #[tokio::test]
    async fn axum_middleware_populates_extension_and_handles_jwks_outage_as_503() {
        let key = TestEdKey::from_seed(41);
        let fetcher = FakeFetcher::sequence(vec![
            Err(VerifierError::JwksFetch("upstream timeout".to_owned())),
            Ok(Jwks {
                keys: vec![key.public_jwk.clone()],
            }),
        ]);
        let clock = Arc::new(FakeClock::new(BASE_NOW));
        let verifier = Arc::new(JwksVerifier::with_fetcher_and_clock(
            default_config().with_refresh_cooldown(Duration::from_secs(0)),
            fetcher,
            clock,
        ));
        let state = CustomAppState { verifier };

        let app = Router::new()
            .route(
                "/protected",
                get(|Extension(claims): Extension<VerifiedClaims>| async move { claims.username }),
            )
            .route_layer(middleware::from_fn_with_state(
                state.clone(),
                require_auth::<CustomAppState>,
            ))
            .with_state(state);

        let claims_in = TestClaims::valid(BASE_NOW);
        let token = key.sign(&claims_in, Some("at+jwt"), Some(&key.kid));

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/protected")
                    .header(header::AUTHORIZATION, format!("bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "JWKS fetch failure must yield 503"
        );
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            serde_json::json!({"error": "auth_service_unavailable"}),
            "503 body must be sanitized without leaking upstream error text"
        );

        let resp = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/protected")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "second call must fetch JWKS successfully and yield 200"
        );
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(body.as_ref(), b"alice");
    }
}

#[tokio::test]
async fn stale_if_error_serves_cached_keys_until_max_stale_and_honors_zero_opt_out() {
    static CALLBACK_ERRORS: AtomicUsize = AtomicUsize::new(0);
    fn count_error(_err: &VerifierError) {
        CALLBACK_ERRORS.fetch_add(1, Ordering::SeqCst);
    }
    CALLBACK_ERRORS.store(0, Ordering::SeqCst);

    let key = TestEdKey::from_seed(0x42);
    let clock = Arc::new(FakeClock::new(BASE_NOW));
    let jwks = Jwks {
        keys: vec![key.public_jwk.clone()],
    };
    let fetcher = FakeFetcher::sequence(vec![
        Ok(jwks.clone()),
        Err(VerifierError::JwksFetch("auth restarting".to_owned())),
        Err(VerifierError::JwksFetch("still restarting".to_owned())),
        Ok(jwks.clone()),
    ]);

    let config = VerifierConfig::new(ISSUER, AUDIENCE)
        .unwrap()
        .with_cache_ttl(Duration::from_secs(60))
        .with_max_stale(Duration::from_secs(600))
        .with_refresh_cooldown(Duration::from_secs(30))
        .with_on_fetch_error(count_error);
    let verifier =
        JwksVerifier::with_fetcher_and_clock(config, Arc::clone(&fetcher), Arc::clone(&clock));

    let token_at = |t: u64| {
        let claims = TestClaims::valid(t);
        key.sign(&claims, Some("at+jwt"), Some(&key.kid))
    };

    assert!(verifier.verify(&token_at(BASE_NOW)).await.is_ok());
    assert_eq!(fetcher.fetch_count(), 1);
    assert_eq!(CALLBACK_ERRORS.load(Ordering::SeqCst), 0);
    assert!(verifier.last_fetch_failure().is_none());

    clock.advance(61);
    assert!(verifier.verify(&token_at(BASE_NOW + 61)).await.is_ok());
    assert_eq!(fetcher.fetch_count(), 2);
    assert_eq!(CALLBACK_ERRORS.load(Ordering::SeqCst), 1);
    assert!(verifier.last_fetch_failure().is_some());

    clock.advance(10);
    assert!(verifier.verify(&token_at(BASE_NOW + 71)).await.is_ok());
    assert_eq!(fetcher.fetch_count(), 2);
    assert_eq!(CALLBACK_ERRORS.load(Ordering::SeqCst), 1);

    clock.advance(600);
    let expired_stale = verifier.verify(&token_at(BASE_NOW + 671)).await;
    assert!(matches!(expired_stale, Err(VerifierError::JwksFetch(_))));
    assert_eq!(fetcher.fetch_count(), 3);
    assert_eq!(CALLBACK_ERRORS.load(Ordering::SeqCst), 2);

    clock.advance(31);
    assert!(verifier.verify(&token_at(BASE_NOW + 702)).await.is_ok());
    assert_eq!(fetcher.fetch_count(), 4);
    assert!(verifier.last_fetch_failure().is_none());

    let strict_clock = Arc::new(FakeClock::new(BASE_NOW));
    let strict_fetcher = FakeFetcher::sequence(vec![
        Ok(jwks),
        Err(VerifierError::JwksFetch("upstream down".to_owned())),
    ]);
    let strict_cfg = VerifierConfig::new(ISSUER, AUDIENCE)
        .unwrap()
        .with_cache_ttl(Duration::from_secs(60))
        .with_max_stale(Duration::ZERO);
    let strict_verifier =
        JwksVerifier::with_fetcher_and_clock(strict_cfg, strict_fetcher, Arc::clone(&strict_clock));
    assert!(strict_verifier.verify(&token_at(BASE_NOW)).await.is_ok());
    strict_clock.advance(61);
    assert!(matches!(
        strict_verifier.verify(&token_at(BASE_NOW + 61)).await,
        Err(VerifierError::JwksFetch(_))
    ));
}
