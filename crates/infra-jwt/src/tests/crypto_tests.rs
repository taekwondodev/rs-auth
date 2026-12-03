//! Crypto-dependent claim behavior (encode/decode roundtrips, `(kid, alg)`
//! key-ring rotation, tampering, wrong issuer/audience, expiry, cross-algorithm
//! rejection, and `JwtConfig` validation). Pure claim-data invariants
//! (fields/new()/getters) live in `domain-auth`'s test suite instead — this
//! crate only owns the crypto layer wrapped around those claim structs.
use std::time::Duration;

use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use domain_auth::{AccessTokenClaims, PublicJwk, RefreshTokenClaims, SigningAlg, UserId};
use ed25519_dalek::SigningKey;
use hkdf::Hkdf;
use jsonwebtoken::{
    Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, decode_header, encode,
};
use sha2::Sha256;
use uuid::Uuid;

use crate::config::{JwtConfig, parse_previous_secret_keys};
use crate::crypto::{JwtCrypto, ed25519_jwk_thumbprint, ed25519_to_pem};

const ACTIVE_SECRET: &[u8] = b"active-secret-key-at-least-32-bytes!!";
const PREVIOUS_SECRET: &[u8] = b"previous-secret-key-at-least-32-bytes!";
const RETIRED_SECRET: &[u8] = b"retired-secret-key-at-least-32-bytes!!";
const ISSUER: &str = "https://auth.example.com";
const AUDIENCE: &str = "https://api.example.com";

fn crypto() -> JwtCrypto {
    JwtCrypto::from_secrets(ACTIVE_SECRET, &[], ISSUER, AUDIENCE).unwrap()
}

fn user() -> (UserId, &'static str) {
    (UserId::from(Uuid::new_v4()), "alice")
}

fn sample_access_claims(id: UserId, username: &str) -> AccessTokenClaims {
    AccessTokenClaims::new(
        id,
        username.to_string(),
        ISSUER,
        AUDIENCE,
        Duration::from_secs(300),
    )
}

fn sample_refresh_claims(id: UserId, username: &str) -> RefreshTokenClaims {
    RefreshTokenClaims::new(
        id,
        username.to_string(),
        None,
        ISSUER,
        AUDIENCE,
        Duration::from_secs(300),
    )
}

#[test]
fn access_token_roundtrip_preserves_claims_and_emits_kid_and_alg() {
    let (id, username) = user();
    let c = crypto();
    let claims = sample_access_claims(id, username);

    let token = c.encode_access(&claims);
    let header = decode_header(&*token).expect("valid JWT header");
    assert_eq!(header.alg, Algorithm::EdDSA);
    assert_eq!(header.typ.as_deref(), Some("JWT"));

    let PublicJwk::Okp { kid, alg, crv, .. } = &c.public_jwks()[0];
    assert_eq!(header.kid.as_deref(), Some(kid.as_ref()));
    assert_eq!(*alg, SigningAlg::EdDsa);
    assert_eq!(crv.as_ref(), "Ed25519");

    let decoded = c.decode_access(&token).unwrap();
    assert_eq!(decoded.sub, id);
    assert_eq!(decoded.username.as_ref(), username);
    assert_eq!(decoded.iss.as_ref(), ISSUER);
    assert_eq!(decoded.aud.as_ref(), AUDIENCE);
}

#[test]
fn access_token_wrong_issuer_rejected() {
    let (id, username) = user();
    let c = crypto();
    let claims = AccessTokenClaims::new(
        id,
        username.to_string(),
        "https://evil.com",
        AUDIENCE,
        Duration::from_secs(300),
    );
    let token = c.encode_access(&claims);

    assert!(c.decode_access(&token).is_err());
}

#[test]
fn access_token_wrong_audience_rejected() {
    let (id, username) = user();
    let c = crypto();
    let claims = AccessTokenClaims::new(
        id,
        username.to_string(),
        ISSUER,
        "https://evil.com",
        Duration::from_secs(300),
    );
    let token = c.encode_access(&claims);

    assert!(c.decode_access(&token).is_err());
}

#[test]
fn access_token_expired_rejected() {
    let (id, username) = user();
    let c = crypto();
    let mut claims = sample_access_claims(id, username);
    claims.exp = claims.iat - 120;

    let token = c.encode_access(&claims);
    assert!(c.decode_access(&token).is_err());
}

#[test]
fn access_token_tampered_signature_rejected() {
    let (id, username) = user();
    let c = crypto();
    let claims = sample_access_claims(id, username);
    let token = c.encode_access(&claims);

    let mut parts: Vec<&str> = token.splitn(3, '.').collect();
    let mut bad_sig = parts[2].to_string();
    bad_sig.push('X');
    parts[2] = &bad_sig;
    let tampered = parts.join(".");

    assert!(c.decode_access(&tampered).is_err());
}

#[test]
fn key_rotation_accepts_previous_kid_while_retained_and_rejects_after_retirement() {
    let (id, username) = user();
    let claims = sample_access_claims(id, username);

    let before_rotation = JwtCrypto::from_secrets(PREVIOUS_SECRET, &[], ISSUER, AUDIENCE).unwrap();
    let old_token = before_rotation.encode_access(&claims);
    let old_kid = decode_header(&*old_token).unwrap().kid.unwrap();

    // During rotation: new active secret + previous secret retained.
    let during_rotation =
        JwtCrypto::from_secrets(ACTIVE_SECRET, &[PREVIOUS_SECRET], ISSUER, AUDIENCE).unwrap();
    assert_eq!(during_rotation.public_jwks().len(), 2);
    assert_eq!(
        during_rotation.supported_signing_algs(),
        &[SigningAlg::EdDsa]
    );

    // Tokens signed with the previous kid still verify cleanly.
    let decoded_old = during_rotation
        .decode_access(&old_token)
        .expect("previous kid verifies while retained");
    assert_eq!(decoded_old.sub, id);

    // Fresh tokens are minted with the new active kid, not the previous one.
    let new_token = during_rotation.encode_access(&claims);
    let new_kid = decode_header(&*new_token).unwrap().kid.unwrap();
    assert_ne!(new_kid, old_kid);
    assert!(during_rotation.decode_access(&new_token).is_ok());

    // After retirement: previous secret removed from key ring.
    let after_retirement = JwtCrypto::from_secrets(ACTIVE_SECRET, &[], ISSUER, AUDIENCE).unwrap();
    assert_eq!(after_retirement.public_jwks().len(), 1);
    assert!(
        after_retirement.decode_access(&old_token).is_err(),
        "retired kid must be rejected"
    );
    assert!(after_retirement.decode_access(&new_token).is_ok());
}

#[test]
fn refresh_token_rotation_accepts_previous_kid_while_retained_and_rejects_once_retired() {
    let (id, username) = user();
    let claims = sample_refresh_claims(id, username);

    let before_rotation = JwtCrypto::from_secrets(PREVIOUS_SECRET, &[], ISSUER, AUDIENCE).unwrap();
    let old_refresh = before_rotation.encode_refresh(&claims);
    assert!(decode_header(&*old_refresh).unwrap().kid.is_some());

    let during_rotation =
        JwtCrypto::from_secrets(ACTIVE_SECRET, &[PREVIOUS_SECRET], ISSUER, AUDIENCE).unwrap();
    let decoded = during_rotation
        .decode_refresh_unchecked(&old_refresh)
        .expect("previous refresh key verifies while retained");
    assert_eq!(decoded.sub, id);

    let after_retirement = JwtCrypto::from_secrets(ACTIVE_SECRET, &[], ISSUER, AUDIENCE).unwrap();
    assert!(
        after_retirement
            .decode_refresh_unchecked(&old_refresh)
            .is_err()
    );
}

#[test]
fn access_token_unknown_kid_rejected() {
    let (id, username) = user();
    let claims = sample_access_claims(id, username);

    let other = JwtCrypto::from_secrets(RETIRED_SECRET, &[], ISSUER, AUDIENCE).unwrap();
    let foreign_token = other.encode_access(&claims);

    let active = crypto();
    assert!(active.decode_access(&foreign_token).is_err());
}

#[test]
fn ed25519_thumbprint_matches_rfc8037_appendix_a3_vector() {
    // Independent known-answer vector from RFC 8037 Appendix A.2 / A.3.
    let rfc_x = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";
    let rfc_thumbprint = "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k";
    assert_eq!(ed25519_jwk_thumbprint(rfc_x).as_ref(), rfc_thumbprint);
}

#[test]
fn access_token_missing_kid_header_rejected() {
    let (id, username) = user();
    let claims = sample_access_claims(id, username);
    let c = crypto();

    // Sign with the real active Ed25519 private key but omit `kid` from the
    // header so the signature itself is cryptographically valid and only the
    // missing `kid` causes rejection.
    let hk = Hkdf::<Sha256>::new(None, ACTIVE_SECRET);
    let mut seed = [0u8; 32];
    hk.expand(b"access-token", &mut seed).unwrap();
    let signing_key = SigningKey::from_bytes(&seed);
    let encoding_key = EncodingKey::from_ed_pem(&ed25519_to_pem(&signing_key)).unwrap();

    let mut header = Header::new(Algorithm::EdDSA);
    header.typ = Some("JWT".to_string());
    header.kid = None;
    let valid_sig_no_kid = encode(&header, &claims, &encoding_key).unwrap();

    // Control: raw signature + claims ARE valid under the active public key.
    let PublicJwk::Okp { x, .. } = &c.public_jwks()[0];
    let mut validation = Validation::new(Algorithm::EdDSA);
    validation.set_issuer(&[ISSUER]);
    validation.set_audience(&[AUDIENCE]);
    assert!(
        decode::<AccessTokenClaims>(
            &valid_sig_no_kid,
            &DecodingKey::from_ed_components(x).unwrap(),
            &validation,
        )
        .is_ok(),
        "negative control must have a cryptographically valid signature"
    );

    assert!(c.decode_access(&valid_sig_no_kid).is_err());
}

#[test]
fn access_token_mismatched_alg_with_valid_kid_rejected() {
    let (id, username) = user();
    let claims = sample_access_claims(id, username);
    let c = crypto();

    // Algorithm confusion probe: craft an HS256 token carrying the active
    // Ed25519 key's `kid` and signed with the Ed25519 public key bytes.
    let PublicJwk::Okp { kid, x, .. } = &c.public_jwks()[0];
    let pub_bytes = BASE64_URL_SAFE_NO_PAD.decode(x.as_ref()).unwrap();

    let mut header = Header::new(Algorithm::HS256);
    header.typ = Some("JWT".to_string());
    header.kid = Some(kid.to_string());
    let hmac_key = EncodingKey::from_secret(&pub_bytes).unwrap();
    let forged = encode(&header, &claims, &hmac_key).unwrap();

    assert!(c.decode_access(&forged).is_err());
}

#[test]
fn refresh_token_not_accepted_as_access_token_and_vice_versa() {
    let (id, username) = user();
    let c = crypto();
    let refresh_token = c.encode_refresh(&sample_refresh_claims(id, username));
    let access_token = c.encode_access(&sample_access_claims(id, username));

    assert!(c.decode_access(&refresh_token).is_err());
    assert!(c.decode_refresh_unchecked(&access_token).is_err());
}

#[test]
fn jwt_config_validates_rotation_secrets_and_redacts_debug() {
    let active = "active-secret-key-at-least-32-bytes!!";
    let prev1 = "previous-secret-key-one-32-bytes!!!!!";
    let prev2 = "previous-secret-key-two-32-bytes!!!!!";

    let parsed = parse_previous_secret_keys(&format!(" {prev1} , {prev2} ")).unwrap();
    assert_eq!(parsed.len(), 2);
    assert!(parse_previous_secret_keys("   ").unwrap().is_empty());
    assert!(parse_previous_secret_keys(&format!("{prev1},")).is_err());

    let cfg = JwtConfig::new(active, parsed, ISSUER, AUDIENCE).unwrap();
    let debug = format!("{cfg:?}");
    assert!(!debug.contains(active));
    assert!(!debug.contains(prev1));
    assert!(debug.contains("<redacted>"));

    // Short secret rejected.
    assert!(JwtConfig::new("too-short", vec![], ISSUER, AUDIENCE).is_err());
    assert!(JwtConfig::new(active, vec!["short".into()], ISSUER, AUDIENCE).is_err());
    // Duplicate active secret in previous list rejected.
    assert!(JwtConfig::new(active, vec![active.into()], ISSUER, AUDIENCE).is_err());
    // Duplicate entries in previous list rejected.
    assert!(JwtConfig::new(active, vec![prev1.into(), prev1.into()], ISSUER, AUDIENCE).is_err());
}

#[test]
fn session_redis_key_helpers_namespace_by_user_family_and_jti() {
    let uid = UserId::new(Uuid::nil());
    assert_eq!(crate::queries::session::key("jti-1"), "session:jti-1");
    assert_eq!(crate::queries::session::family_key("fam-1"), "family:fam-1");
    assert_eq!(
        crate::queries::session::user_families_key(uid),
        "user_families:00000000-0000-0000-0000-000000000000"
    );
    assert_eq!(
        crate::queries::session::user_revoked_before_key(uid),
        "user_revoked_before:00000000-0000-0000-0000-000000000000"
    );
    assert_eq!(
        crate::queries::session::family_revoked_key("fam-1"),
        "family_revoked:fam-1"
    );
    assert_eq!(crate::queries::auth_code::key("hash-1"), "auth_code:hash-1");
}

#[test]
fn id_token_roundtrip_and_expired_hint_verification() {
    let (id, username) = user();
    let c = crypto();
    let mut claims = domain_auth::IdTokenClaims::new(
        id,
        username.to_string(),
        ISSUER,
        "web-client",
        Duration::from_secs(300),
        Some("nonce-abc".to_string()),
    );

    let token = c
        .encode_id_token_with_alg(&claims, SigningAlg::EdDsa)
        .unwrap();
    let decoded = c.decode_id_token_hint(&token).unwrap();
    assert_eq!(decoded.sub, id);
    assert_eq!(decoded.aud.as_ref(), "web-client");
    assert_eq!(decoded.preferred_username.as_ref(), username);
    assert_eq!(decoded.nonce.as_deref(), Some("nonce-abc"));

    // OIDC RP-Initiated Logout 1.0 §2: expired id_token_hint still verifies signature + iss.
    claims.exp = claims.iat - 120;
    let expired = c
        .encode_id_token_with_alg(&claims, SigningAlg::EdDsa)
        .unwrap();
    assert_eq!(
        c.decode_id_token_hint(&expired).unwrap().aud.as_ref(),
        "web-client"
    );

    // Client-bound refresh token decodes via decode_refresh_unchecked_any_aud but
    // is rejected by SSO-pinned decode_refresh_unchecked.
    let client_refresh = RefreshTokenClaims::new(
        id,
        username.to_string(),
        None,
        ISSUER,
        "web-client",
        Duration::from_secs(300),
    );
    let rt = c.encode_refresh(&client_refresh);
    assert!(c.decode_refresh_unchecked(&rt).is_err());
    let any = c.decode_refresh_unchecked_any_aud(&rt, true).unwrap();
    assert_eq!(any.aud.as_ref(), "web-client");
}

#[test]
fn oauth_access_token_uses_at_jwt_typ_and_is_rejected_by_sso_decode_access() {
    let (id, username) = user();
    let c = crypto();

    // Even if `client_id` somehow matched the central SSO AUDIENCE, an OAuth
    // access token carries RFC 9068 `typ: "at+jwt"` and MUST be rejected by
    // `decode_access` (which guards central `/v1/auth/*` endpoints).
    let tokens = c
        .build_oauth_tokens(&domain_auth::OAuthTokenParams {
            user_id: id,
            username,
            client_id: AUDIENCE,
            signing_alg: SigningAlg::EdDsa,
            family_id: "fam-1",
            nonce: None,
        })
        .unwrap();
    let header = decode_header(&*tokens.access_token).unwrap();
    assert_eq!(header.typ.as_deref(), Some("at+jwt"));
    assert_eq!(header.alg, Algorithm::EdDSA);
    assert!(c.decode_access(&tokens.access_token).is_err());
}
