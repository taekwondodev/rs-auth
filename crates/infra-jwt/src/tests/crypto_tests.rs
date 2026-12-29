//! Crypto-dependent claim behavior (encode/decode roundtrips, `(kid, alg)`
//! key-ring rotation, tampering, wrong issuer/audience, expiry, cross-algorithm
//! rejection, and `JwtConfig` validation). Pure claim-data invariants
//! (fields/new()/getters) live in `domain-auth`'s test suite instead — this
//! crate only owns the crypto layer wrapped around those claim structs.
use std::time::Duration;

use base64::Engine;
use base64::prelude::{BASE64_STANDARD, BASE64_URL_SAFE_NO_PAD};
use domain_auth::{AccessTokenClaims, PublicJwk, RefreshTokenClaims, SigningAlg, UserId};
use ed25519_dalek::SigningKey;
use hkdf::Hkdf;
use jsonwebtoken::{
    Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, decode_header, encode,
};
use sha2::Sha256;
use uuid::Uuid;

use crate::config::{JwtConfig, parse_previous_secret_keys};
use crate::crypto::{
    JwtCrypto, ML_DSA_44_PUBLIC_KEY_LEN, ML_DSA_44_SIGNATURE_LEN, ML_DSA_65_PUBLIC_KEY_LEN,
    ML_DSA_65_SIGNATURE_LEN, akp_jwk_thumbprint, ed25519_jwk_thumbprint,
};

fn ed25519_to_pem(signing_key: &SigningKey) -> Vec<u8> {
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

    let PublicJwk::Okp { kid, alg, crv, .. } = &c.public_jwks()[0] else {
        panic!("expected first JWK to be Ed25519 OKP");
    };
    assert_eq!(header.kid.as_deref(), Some(kid.as_str()));
    assert_eq!(*alg, SigningAlg::EdDsa);
    assert_eq!(*crv, "Ed25519");

    let decoded = c.decode_access(&token).unwrap();
    assert_eq!(decoded.sub, id);
    assert_eq!(decoded.username, username);
    assert_eq!(decoded.iss, ISSUER);
    assert_eq!(decoded.aud, AUDIENCE);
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

    let during_rotation =
        JwtCrypto::from_secrets(ACTIVE_SECRET, &[PREVIOUS_SECRET], ISSUER, AUDIENCE).unwrap();
    assert_eq!(
        during_rotation.public_jwks().len(),
        6,
        "new active secret plus retained previous secret must expose 3 algs x 2 generations"
    );
    assert_eq!(
        during_rotation.supported_signing_algs(),
        &[SigningAlg::EdDsa, SigningAlg::MlDsa44, SigningAlg::MlDsa65]
    );

    let decoded_old = during_rotation
        .decode_access(&old_token)
        .expect("previous kid verifies while retained");
    assert_eq!(decoded_old.sub, id);

    let new_token = during_rotation.encode_access(&claims);
    let new_kid = decode_header(&*new_token).unwrap().kid.unwrap();
    assert_ne!(
        new_kid, old_kid,
        "fresh tokens must be minted with the new active kid, not the previous one"
    );
    assert!(during_rotation.decode_access(&new_token).is_ok());

    let after_retirement = JwtCrypto::from_secrets(ACTIVE_SECRET, &[], ISSUER, AUDIENCE).unwrap();
    assert_eq!(
        after_retirement.public_jwks().len(),
        3,
        "retired previous secret must be removed from the key ring, leaving 3 active algs"
    );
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

/// Independent known-answer vector from RFC 8037 Appendix A.2 / A.3.
#[test]
fn ed25519_thumbprint_matches_rfc8037_appendix_a3_vector() {
    let rfc_x = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";
    let rfc_thumbprint = "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k";
    assert_eq!(
        ed25519_jwk_thumbprint(rfc_x),
        rfc_thumbprint,
        "thumbprint must match the RFC 8037 known-answer vector"
    );
}

/// The token is signed with the real active Ed25519 private key but its header omits `kid`,
/// so the signature is cryptographically valid and only the missing `kid` causes rejection.
#[test]
fn access_token_missing_kid_header_rejected() {
    let (id, username) = user();
    let claims = sample_access_claims(id, username);
    let c = crypto();

    let hk = Hkdf::<Sha256>::new(None, ACTIVE_SECRET);
    let mut seed = [0u8; 32];
    hk.expand(b"access-token", &mut seed).unwrap();
    let signing_key = SigningKey::from_bytes(&seed);
    let encoding_key = EncodingKey::from_ed_pem(&ed25519_to_pem(&signing_key)).unwrap();

    let mut header = Header::new(Algorithm::EdDSA);
    header.typ = Some("JWT".to_string());
    header.kid = None;
    let valid_sig_no_kid = encode(&header, &claims, &encoding_key).unwrap();

    let PublicJwk::Okp { x, .. } = &c.public_jwks()[0] else {
        panic!("expected Ed25519 OKP key");
    };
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
        "negative control: raw signature and claims must be valid under the active public key"
    );

    assert!(
        c.decode_access(&valid_sig_no_kid).is_err(),
        "missing kid must be rejected even with a valid signature"
    );
}

/// Algorithm confusion probe: an HS256 token carrying the active Ed25519 key's `kid`,
/// signed with the Ed25519 public key bytes.
#[test]
fn access_token_mismatched_alg_with_valid_kid_rejected() {
    let (id, username) = user();
    let claims = sample_access_claims(id, username);
    let c = crypto();

    let PublicJwk::Okp { kid, x, .. } = &c.public_jwks()[0] else {
        panic!("expected Ed25519 OKP key");
    };
    let pub_bytes = BASE64_URL_SAFE_NO_PAD.decode(x).unwrap();

    let mut header = Header::new(Algorithm::HS256);
    header.typ = Some("JWT".to_string());
    header.kid = Some(kid.clone());
    let hmac_key = EncodingKey::from_secret(&pub_bytes).unwrap();
    let forged = encode(&header, &claims, &hmac_key).unwrap();

    assert!(
        c.decode_access(&forged).is_err(),
        "HS256 token with a valid kid must be rejected as algorithm confusion"
    );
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

    assert!(
        JwtConfig::new("too-short", vec![], ISSUER, AUDIENCE).is_err(),
        "short active secret must be rejected"
    );
    assert!(
        JwtConfig::new(active, vec!["short".into()], ISSUER, AUDIENCE).is_err(),
        "short previous secret must be rejected"
    );
    assert!(
        JwtConfig::new(active, vec![active.into()], ISSUER, AUDIENCE).is_err(),
        "active secret repeated in the previous list must be rejected"
    );
    assert!(
        JwtConfig::new(active, vec![prev1.into(), prev1.into()], ISSUER, AUDIENCE).is_err(),
        "duplicate entries in the previous list must be rejected"
    );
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
    assert_eq!(decoded.aud, "web-client");
    assert_eq!(decoded.preferred_username, username);
    assert_eq!(decoded.nonce.as_deref(), Some("nonce-abc"));

    claims.exp = claims.iat - 120;
    let expired = c
        .encode_id_token_with_alg(&claims, SigningAlg::EdDsa)
        .unwrap();
    assert_eq!(
        c.decode_id_token_hint(&expired).unwrap().aud,
        "web-client",
        "OIDC RP-Initiated Logout 1.0 §2: expired id_token_hint must still verify signature and iss"
    );

    let client_refresh = RefreshTokenClaims::new(
        id,
        username.to_string(),
        None,
        ISSUER,
        "web-client",
        Duration::from_secs(300),
    );
    let rt = c.encode_refresh(&client_refresh);
    assert!(
        c.decode_refresh_unchecked(&rt).is_err(),
        "client-bound refresh token must be rejected by the SSO-pinned decode_refresh_unchecked"
    );
    let any = c.decode_refresh_unchecked_any_aud(&rt, true).unwrap();
    assert_eq!(any.aud, "web-client");
}

/// Even if `client_id` somehow matched the central SSO AUDIENCE, an OAuth access token
/// carries RFC 9068 `typ: "at+jwt"` and MUST be rejected by `decode_access`, which guards
/// the central `/v1/auth/*` endpoints.
#[test]
fn oauth_access_token_uses_at_jwt_typ_and_is_rejected_by_sso_decode_access() {
    let (id, username) = user();
    let c = crypto();

    let tokens = c
        .build_oauth_tokens(&domain_auth::OAuthTokenParams {
            user_id: id,
            username,
            client_id: AUDIENCE,
            signing_alg: SigningAlg::EdDsa,
            family_id: "fam-1",
            nonce: None,
            include_id_token: true,
        })
        .unwrap();
    let header = decode_header(&*tokens.access_token).unwrap();
    assert_eq!(header.typ.as_deref(), Some("at+jwt"));
    assert_eq!(header.alg, Algorithm::EdDSA);
    assert!(
        c.decode_access(&tokens.access_token).is_err(),
        "at+jwt access token must be rejected by SSO decode_access"
    );
}

fn decode_raw_header(token: &str) -> serde_json::Value {
    let header_b64 = token.split('.').next().expect("JWS header segment");
    let header_bytes = BASE64_URL_SAFE_NO_PAD
        .decode(header_b64)
        .expect("valid base64url JWS header");
    serde_json::from_slice(&header_bytes).expect("valid JSON JWS header")
}

fn find_akp_jwk(c: &JwtCrypto, target_alg: SigningAlg) -> (&str, &str) {
    c.public_jwks()
        .iter()
        .find_map(|jwk| match jwk {
            PublicJwk::Akp { kid, alg, pub_key } if *alg == target_alg => {
                Some((kid.as_str(), pub_key.as_str()))
            }
            _ => None,
        })
        .expect("expected AKP JWK for algorithm")
}

#[test]
fn ml_dsa_44_and_65_roundtrip_emits_rfc9964_akp_thumbprint_and_valid_sizes() {
    let (id, username) = user();
    let c = crypto();
    let replica = crypto();
    assert_eq!(
        c.public_jwks(),
        replica.public_jwks(),
        "stateless HA replicas must derive identical JWKs and kids"
    );

    for (alg, expected_pub_len, expected_sig_len) in [
        (
            SigningAlg::MlDsa44,
            ML_DSA_44_PUBLIC_KEY_LEN,
            ML_DSA_44_SIGNATURE_LEN,
        ),
        (
            SigningAlg::MlDsa65,
            ML_DSA_65_PUBLIC_KEY_LEN,
            ML_DSA_65_SIGNATURE_LEN,
        ),
    ] {
        let (kid, pub_key) = find_akp_jwk(&c, alg);
        assert_eq!(
            BASE64_URL_SAFE_NO_PAD.decode(pub_key).unwrap().len(),
            expected_pub_len
        );
        assert_eq!(kid, akp_jwk_thumbprint(alg, pub_key));

        let claims = sample_access_claims(id, username);
        let token = c.encode_access_with_alg(&claims, alg).unwrap();
        let header = decode_raw_header(&token);
        assert_eq!(header["alg"], alg.as_str());
        assert_eq!(header["typ"], "JWT");
        assert_eq!(header["kid"], kid);

        let sig_b64 = token.split('.').nth(2).unwrap();
        assert_eq!(
            BASE64_URL_SAFE_NO_PAD.decode(sig_b64).unwrap().len(),
            expected_sig_len
        );

        let decoded = c.decode_access(&token).unwrap();
        assert_eq!(decoded.sub, id);
        assert_eq!(decoded.username, username);
        assert_eq!(decoded.iss, ISSUER);
        assert_eq!(decoded.aud, AUDIENCE);

        let oauth = c
            .build_oauth_tokens(&domain_auth::OAuthTokenParams {
                user_id: id,
                username,
                client_id: "pq-client",
                signing_alg: alg,
                family_id: "fam-pq",
                nonce: Some("nonce-pq"),
                include_id_token: true,
            })
            .unwrap();
        let access_hdr = decode_raw_header(&oauth.access_token);
        assert_eq!(
            access_hdr["alg"],
            alg.as_str(),
            "OAuth tokens (`at+jwt` access + `JWT` id_token) must sign with the client's ML-DSA alg"
        );
        assert_eq!(access_hdr["typ"], "at+jwt");
        assert_eq!(access_hdr["kid"], kid);
        assert!(c.decode_access(&oauth.access_token).is_err());

        let id_token = oauth
            .id_token
            .as_deref()
            .expect("include_id_token=true must mint id_token");
        let id_decoded = c.decode_id_token_hint(id_token).unwrap();
        assert_eq!(id_decoded.sub, id);
        assert_eq!(id_decoded.aud, "pq-client");
        assert_eq!(id_decoded.nonce.as_deref(), Some("nonce-pq"));

        let refresh_oauth = c
            .build_oauth_tokens(&domain_auth::OAuthTokenParams {
                user_id: id,
                username,
                client_id: "pq-client",
                signing_alg: alg,
                family_id: "fam-pq",
                nonce: None,
                include_id_token: false,
            })
            .unwrap();
        assert!(
            refresh_oauth.id_token.is_none(),
            "refresh path (`include_id_token = false`) must skip id_token signing entirely"
        );
    }
}

#[test]
fn ml_dsa_key_rotation_verifies_previous_kid_while_retained_and_rejects_after_retirement() {
    let (id, username) = user();
    let claims = sample_access_claims(id, username);

    let before_rotation = JwtCrypto::from_secrets(PREVIOUS_SECRET, &[], ISSUER, AUDIENCE).unwrap();
    let during_rotation =
        JwtCrypto::from_secrets(ACTIVE_SECRET, &[PREVIOUS_SECRET], ISSUER, AUDIENCE).unwrap();
    let after_retirement = JwtCrypto::from_secrets(ACTIVE_SECRET, &[], ISSUER, AUDIENCE).unwrap();

    for alg in [SigningAlg::MlDsa44, SigningAlg::MlDsa65] {
        let old_token = before_rotation
            .encode_access_with_alg(&claims, alg)
            .unwrap();
        let old_kid = decode_raw_header(&old_token)["kid"]
            .as_str()
            .unwrap()
            .to_owned();

        let decoded_old = during_rotation
            .decode_access(&old_token)
            .expect("previous ML-DSA kid must verify while retained");
        assert_eq!(decoded_old.sub, id);

        let new_token = during_rotation
            .encode_access_with_alg(&claims, alg)
            .unwrap();
        let new_kid = decode_raw_header(&new_token)["kid"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_ne!(new_kid, old_kid);
        assert!(during_rotation.decode_access(&new_token).is_ok());

        assert!(
            after_retirement.decode_access(&old_token).is_err(),
            "retired {alg} kid must be rejected"
        );
        assert!(after_retirement.decode_access(&new_token).is_ok());
    }
}

/// Algorithm confusion uses REAL, cryptographically valid signatures: the active Ed25519 and
/// ML-DSA-44 signing keys are derived directly via HKDF, spoofed headers carry mismatched
/// `alg` values, each raw signature is verified under its true public key (negative control),
/// and `decode_access` must still reject every one.
#[test]
fn ml_dsa_rejects_tampering_expiry_and_algorithm_confusion() {
    let (id, username) = user();
    let c = crypto();
    let claims = sample_access_claims(id, username);

    let ml44_token = c
        .encode_access_with_alg(&claims, SigningAlg::MlDsa44)
        .unwrap();
    let ml65_token = c
        .encode_access_with_alg(&claims, SigningAlg::MlDsa65)
        .unwrap();

    for token in [&ml44_token, &ml65_token] {
        let mut parts: Vec<&str> = token.split('.').collect();
        let mut sig_bytes = BASE64_URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
        sig_bytes[0] ^= 0xff;
        let bad_sig = BASE64_URL_SAFE_NO_PAD.encode(sig_bytes);
        parts[2] = &bad_sig;
        assert!(
            c.decode_access(&parts.join(".")).is_err(),
            "tampered ML-DSA signature must be rejected"
        );
    }

    let mut expired_claims = sample_access_claims(id, username);
    expired_claims.exp = expired_claims.iat - 120;
    let expired_ml44 = c
        .encode_access_with_alg(&expired_claims, SigningAlg::MlDsa44)
        .unwrap();
    assert!(
        c.decode_access(&expired_ml44).is_err(),
        "expired ML-DSA token must be rejected"
    );

    let PublicJwk::Okp {
        kid: ed_kid,
        x: ed_x,
        ..
    } = &c.public_jwks()[0]
    else {
        panic!("expected Ed25519 OKP key");
    };
    let (ml44_kid, ml44_pub) = find_akp_jwk(&c, SigningAlg::MlDsa44);
    let (ml65_kid, _) = find_akp_jwk(&c, SigningAlg::MlDsa65);

    let hk = Hkdf::<Sha256>::new(None, ACTIVE_SECRET);
    let mut ed_seed = [0u8; 32];
    hk.expand(b"access-token", &mut ed_seed).unwrap();
    let ed_signing_key = SigningKey::from_bytes(&ed_seed);
    let ed_verifying_key = ed_signing_key.verifying_key();
    assert_eq!(
        BASE64_URL_SAFE_NO_PAD.encode(ed_verifying_key.to_bytes()),
        *ed_x
    );

    use aws_lc_rs::signature::{
        KeyPair, ML_DSA_44, ML_DSA_44_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
    };

    let mut ml44_seed = [0u8; 32];
    hk.expand(b"access-token-ml-dsa-44", &mut ml44_seed)
        .unwrap();
    let ml44_kp = PqdsaKeyPair::from_seed(&ML_DSA_44_SIGNING, &ml44_seed).unwrap();
    let ml44_pub_bytes = BASE64_URL_SAFE_NO_PAD.decode(ml44_pub).unwrap();
    assert_eq!(ml44_kp.public_key().as_ref(), ml44_pub_bytes.as_slice());

    let payload_b64 = BASE64_URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());

    for (spoofed_alg, spoofed_kid) in [
        ("ML-DSA-65", ml44_kid),
        ("EdDSA", ml44_kid),
        ("ML-DSA-65", ml65_kid),
        ("EdDSA", ed_kid.as_str()),
    ] {
        let hdr = serde_json::json!({ "typ": "JWT", "alg": spoofed_alg, "kid": spoofed_kid });
        let hdr_b64 = BASE64_URL_SAFE_NO_PAD.encode(serde_json::to_vec(&hdr).unwrap());
        let signing_input = format!("{hdr_b64}.{payload_b64}");
        let mut sig = [0u8; ML_DSA_44_SIGNATURE_LEN];
        let written = ml44_kp.sign(signing_input.as_bytes(), &mut sig).unwrap();
        assert_eq!(written, ML_DSA_44_SIGNATURE_LEN);

        UnparsedPublicKey::new(&ML_DSA_44, &ml44_pub_bytes)
            .verify(signing_input.as_bytes(), &sig)
            .expect("negative control: raw ML-DSA-44 signature must verify under active key");

        let confused_token = format!("{signing_input}.{}", BASE64_URL_SAFE_NO_PAD.encode(sig));
        assert!(
            c.decode_access(&confused_token).is_err(),
            "ML-DSA-44 signature spoofed as ({spoofed_alg}, {spoofed_kid}) must be rejected"
        );
    }

    for (spoofed_alg, spoofed_kid) in [
        ("ML-DSA-44", ed_kid.as_str()),
        ("ML-DSA-65", ed_kid.as_str()),
        ("EdDSA", ml44_kid),
    ] {
        use ed25519_dalek::{Signer, Verifier};

        let hdr = serde_json::json!({ "typ": "JWT", "alg": spoofed_alg, "kid": spoofed_kid });
        let hdr_b64 = BASE64_URL_SAFE_NO_PAD.encode(serde_json::to_vec(&hdr).unwrap());
        let signing_input = format!("{hdr_b64}.{payload_b64}");
        let sig = ed_signing_key.sign(signing_input.as_bytes());

        ed_verifying_key
            .verify(signing_input.as_bytes(), &sig)
            .expect("negative control: raw Ed25519 signature must verify under active key");

        let confused_token = format!(
            "{signing_input}.{}",
            BASE64_URL_SAFE_NO_PAD.encode(sig.to_bytes())
        );
        assert!(
            c.decode_access(&confused_token).is_err(),
            "Ed25519 signature spoofed as ({spoofed_alg}, {spoofed_kid}) must be rejected"
        );
    }

    let mut hmac_hdr = Header::new(Algorithm::HS256);
    hmac_hdr.typ = Some("JWT".to_string());
    hmac_hdr.kid = Some(ml44_kid.to_owned());
    let hmac_key = EncodingKey::from_secret(&ml44_pub_bytes).unwrap();
    let forged_hmac = encode(&hmac_hdr, &claims, &hmac_key).unwrap();
    assert!(
        c.decode_access(&forged_hmac).is_err(),
        "HS256 token keyed with the ML-DSA public key bytes must be rejected"
    );
}

/// Independent verification of RFC 9964 §6 / RFC 7638 §3.3 canonical JSON:
/// `{"alg":"ML-DSA-65","kty":"AKP","pub":"AQID"}`
#[test]
fn akp_jwk_thumbprint_uses_rfc9964_canonical_lexicographic_json() {
    use sha2::Digest;
    let canonical = br#"{"alg":"ML-DSA-65","kty":"AKP","pub":"AQID"}"#;
    let expected = BASE64_URL_SAFE_NO_PAD.encode(Sha256::digest(canonical));
    assert_eq!(akp_jwk_thumbprint(SigningAlg::MlDsa65, "AQID"), expected);
}

/// Even if an `at+jwt` token carried valid `IdTokenClaims` JSON, `decode_id_token_hint`
/// MUST reject it because `typ` is not `"JWT"`.
#[test]
fn decode_id_token_hint_rejects_at_jwt_and_jws_rejects_empty_crit_and_oversized_inputs() {
    let (id, username) = user();
    let c = crypto();

    let oauth = c
        .build_oauth_tokens(&domain_auth::OAuthTokenParams {
            user_id: id,
            username,
            client_id: "pq-client",
            signing_alg: SigningAlg::MlDsa44,
            family_id: "fam-1",
            nonce: None,
            include_id_token: false,
        })
        .unwrap();
    assert!(
        c.decode_id_token_hint(&oauth.access_token).is_err(),
        "at+jwt token must be rejected as an id_token_hint because typ is not JWT"
    );

    let (ml44_kid, _) = find_akp_jwk(&c, SigningAlg::MlDsa44);
    let claims = sample_access_claims(id, username);
    let empty_crit_hdr = serde_json::json!({
        "typ": "JWT",
        "alg": "ML-DSA-44",
        "kid": ml44_kid,
        "crit": [],
    });
    let hdr_b64 = BASE64_URL_SAFE_NO_PAD.encode(serde_json::to_vec(&empty_crit_hdr).unwrap());
    let payload_b64 = BASE64_URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
    let empty_crit_tok = format!(
        "{hdr_b64}.{payload_b64}.{}",
        BASE64_URL_SAFE_NO_PAD.encode([0u8; ML_DSA_44_SIGNATURE_LEN])
    );
    assert!(
        c.decode_access(&empty_crit_tok).is_err(),
        "RFC 7515 §4.1.11: empty `crit: []` header must be rejected"
    );

    let huge_hdr = "a".repeat(1025);
    assert!(
        c.decode_access(&format!("{huge_hdr}.{payload_b64}.sig"))
            .is_err(),
        "header over 1 KiB must be rejected before decode"
    );
    let huge_tok = format!("a.{}.c", "b".repeat(17 * 1024));
    assert!(
        c.decode_access(&huge_tok).is_err(),
        "token over 16 KiB must be rejected before decode"
    );
}

/// RFC 8259 escapes in protected-header values decode to the same `typ`,
/// `alg`, and `kid` as their plain form, and any non-null `crit` value is rejected.
#[test]
fn decode_access_accepts_json_escaped_header_values_and_rejects_any_crit_value() {
    use ed25519_dalek::Signer;

    let (id, username) = user();
    let c = crypto();
    let PublicJwk::Okp { kid: ed_kid, .. } = &c.public_jwks()[0] else {
        panic!("expected Ed25519 OKP key");
    };
    let hk = Hkdf::<Sha256>::new(None, ACTIVE_SECRET);
    let mut ed_seed = [0u8; 32];
    hk.expand(b"access-token", &mut ed_seed).unwrap();
    let ed_signing_key = SigningKey::from_bytes(&ed_seed);
    let payload_b64 = BASE64_URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(&sample_access_claims(id, username)).unwrap());
    let sign = |header_json: &str| {
        let signing_input = format!(
            "{}.{payload_b64}",
            BASE64_URL_SAFE_NO_PAD.encode(header_json)
        );
        let sig = ed_signing_key.sign(signing_input.as_bytes());
        format!(
            "{signing_input}.{}",
            BASE64_URL_SAFE_NO_PAD.encode(sig.to_bytes())
        )
    };

    let escaped_kid: String = ed_kid
        .chars()
        .map(|ch| format!("\\u{:04x}", u32::from(ch)))
        .collect();
    let escaped_hdr = format!(r#"{{"typ":"J\u0057T","alg":"Ed\u0044SA","kid":"{escaped_kid}"}}"#);
    let decoded = c
        .decode_access(&sign(&escaped_hdr))
        .expect("escaped typ/alg/kid must verify like their unescaped form");
    assert_eq!(decoded.sub, id);
    assert_eq!(decoded.username, username);

    for crit in [r#"["exp"]"#, r#""exp""#, "{}"] {
        let crit_hdr = format!(r#"{{"typ":"JWT","alg":"EdDSA","kid":"{ed_kid}","crit":{crit}}}"#);
        assert!(
            matches!(
                c.decode_access(&sign(&crit_hdr)),
                Err(domain_auth::DomainError::Unauthorized(_))
            ),
            "RFC 7515 §4.1.11: `crit: {crit}` must be rejected as Unauthorized"
        );
    }
}
