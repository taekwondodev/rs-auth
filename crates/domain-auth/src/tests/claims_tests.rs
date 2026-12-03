//! Pure claim-data invariants (fields/new()/getters). Crypto-dependent
//! behavior (to_token/validate roundtrips, tampering, wrong issuer/audience,
//! expiry, cross-algorithm rejection) moved to `infra_jwt`'s test suite along
//! with `JwtCrypto`.
use std::collections::BTreeSet;
use std::time::Duration;

use domain_shared::UserId;
use uuid::Uuid;

use crate::claims::{AccessTokenClaims, RefreshTokenClaims};

const ISSUER: &str = "https://auth.example.com";
const AUDIENCE: &str = "https://api.example.com";

fn user() -> (UserId, &'static str) {
    (UserId::from(Uuid::new_v4()), "alice")
}

#[test]
fn access_claims_fields_set_correctly() {
    let (id, username) = user();
    let claims = AccessTokenClaims::new(
        id,
        username.to_string(),
        ISSUER,
        AUDIENCE,
        Duration::from_secs(300),
    );

    assert_eq!(claims.sub(), &id);
    assert_eq!(claims.username(), username);
    assert_eq!(claims.iss.as_ref(), ISSUER);
    assert_eq!(claims.aud.as_ref(), AUDIENCE);
    assert!(claims.exp > claims.iat);
}

#[test]
fn access_claims_serialize_minimal_auth_only_set() {
    let (id, username) = user();
    let claims = AccessTokenClaims::new(
        id,
        username.to_string(),
        ISSUER,
        AUDIENCE,
        Duration::from_secs(300),
    );
    let value = serde_json::to_value(&claims).unwrap();
    let keys: BTreeSet<&str> = value
        .as_object()
        .expect("claims serialize as JSON object")
        .keys()
        .map(String::as_str)
        .collect();
    let expected: BTreeSet<&str> = ["iss", "aud", "sub", "username", "iat", "exp"]
        .into_iter()
        .collect();

    assert_eq!(keys, expected);
    assert!(!keys.contains("role"));
}

#[test]
fn refresh_claims_serialize_minimal_auth_only_set() {
    let (id, username) = user();
    let claims = RefreshTokenClaims::new(
        id,
        username.to_string(),
        None,
        ISSUER,
        AUDIENCE,
        Duration::from_secs(300),
    );
    let value = serde_json::to_value(&claims).unwrap();
    let keys: BTreeSet<&str> = value
        .as_object()
        .expect("claims serialize as JSON object")
        .keys()
        .map(String::as_str)
        .collect();
    let expected: BTreeSet<&str> = [
        "iss",
        "aud",
        "sub",
        "username",
        "jti",
        "family_id",
        "iat",
        "exp",
    ]
    .into_iter()
    .collect();

    assert_eq!(keys, expected);
    assert!(!keys.contains("role"));
}

#[test]
fn refresh_claims_jti_is_unique_per_token() {
    let (id, username) = user();
    let c1 = RefreshTokenClaims::new(
        id,
        username.to_string(),
        None,
        ISSUER,
        AUDIENCE,
        Duration::from_secs(300),
    );
    let c2 = RefreshTokenClaims::new(
        id,
        username.to_string(),
        None,
        ISSUER,
        AUDIENCE,
        Duration::from_secs(300),
    );
    assert_ne!(c1.jti, c2.jti);
}

#[test]
fn refresh_claims_generates_family_id_when_none() {
    let (id, username) = user();
    let claims = RefreshTokenClaims::new(
        id,
        username.to_string(),
        None,
        ISSUER,
        AUDIENCE,
        Duration::from_secs(300),
    );
    assert!(!claims.family_id.is_empty());
}

#[test]
fn refresh_claims_preserves_provided_family_id() {
    let (id, username) = user();
    let family = "existing-family".to_string();
    let claims = RefreshTokenClaims::new(
        id,
        username.to_string(),
        Some(family.clone()),
        ISSUER,
        AUDIENCE,
        Duration::from_secs(300),
    );
    assert_eq!(claims.family_id.as_ref(), family);
}

#[test]
fn refresh_claims_carries_identity_fields() {
    let (id, username) = user();
    let claims = RefreshTokenClaims::new(
        id,
        username.to_string(),
        None,
        ISSUER,
        AUDIENCE,
        Duration::from_secs(300),
    );
    assert_eq!(claims.sub(), &id);
    assert_eq!(claims.username(), username);
}
