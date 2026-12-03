//! End-to-end HTTP integration tests at the composition root (`rs-server`)
//! verifying that real access tokens minted by `infra-jwt`'s key ring validate
//! cleanly against public keys fetched from `GET /.well-known/jwks.json` and
//! metadata served by `GET /.well-known/openid-configuration`.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use chrono::{DateTime, Utc};
use domain_auth::{
    AccessTokenClaims, AdminApiKey, AuthRepository, AuthService, ClientContext, Credential,
    DomainError, JwtService, NewOAuthClient, OAuthClient, OAuthClientPatch, PublicJwk,
    RecoveryCodeRecord, RecoveryLockout, RecoveryState, RefreshTokenClaims, RegistrationOutcome,
    SigningAlg, TokenPair, User, UserId, WebAuthnSession,
};
use http::{AppState, AuthHostConfig, CookieService, create_router};
use infra_jwt::{JwtConfig, JwtCrypto};
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use tower::Service;
use uuid::Uuid;
use webauthn_rs::prelude::Passkey;

const ACTIVE_SECRET: &str = "active-integration-secret-at-least-32-bytes!";
const PREVIOUS_SECRET: &str = "previous-integration-secret-at-least-32-bytes";
const PUBLIC_URL: &str = "https://auth.example.com";
const RP_ID: &str = "auth.example.com";
const AUDIENCE: &str = "https://api.example.com";

struct NoopAuthRepository;

impl AuthRepository for NoopAuthRepository {
    async fn create_user(&self, _username: &str) -> Result<RegistrationOutcome, DomainError> {
        unimplemented!()
    }
    async fn get_user_and_session(
        &self,
        _session_id: Uuid,
        _username: &str,
        _purpose: &str,
    ) -> Result<(User, WebAuthnSession), DomainError> {
        unimplemented!()
    }
    async fn get_user_and_session_by_id(
        &self,
        _session_id: Uuid,
        _user_id: UserId,
        _purpose: &str,
    ) -> Result<(User, WebAuthnSession), DomainError> {
        unimplemented!()
    }
    async fn get_active_user_with_credential(
        &self,
        _username: &str,
    ) -> Result<(User, Vec<Passkey>), DomainError> {
        unimplemented!()
    }
    async fn get_active_user_by_username(
        &self,
        _username: &str,
    ) -> Result<Option<User>, DomainError> {
        unimplemented!()
    }
    async fn list_credentials(&self, _user_id: UserId) -> Result<Vec<Credential>, DomainError> {
        unimplemented!()
    }
    async fn store_credential(
        &self,
        _user_id: UserId,
        _passkey: &Passkey,
        _name: Option<&str>,
    ) -> Result<(), DomainError> {
        unimplemented!()
    }
    async fn remove_credential(
        &self,
        _user_id: UserId,
        _cred_id: &[u8],
    ) -> Result<(), DomainError> {
        unimplemented!()
    }
    async fn create_webauthn_session(
        &self,
        _user_id: UserId,
        _data: serde_json::Value,
        _purpose: &str,
    ) -> Result<Uuid, DomainError> {
        unimplemented!()
    }
    async fn delete_webauthn_session(&self, _id: Uuid) -> Result<(), DomainError> {
        unimplemented!()
    }
    async fn update_credential(
        &self,
        _cred_id: &[u8],
        _new_counter: u32,
    ) -> Result<(), DomainError> {
        unimplemented!()
    }
    async fn complete_registration(
        &self,
        _user_id: UserId,
        _username: &str,
        _passkey: &Passkey,
        _name: Option<&str>,
    ) -> Result<(), DomainError> {
        unimplemented!()
    }
    async fn replace_recovery_batch(
        &self,
        _user_id: UserId,
        _codes: &[RecoveryCodeRecord],
        _last_rotated_at: DateTime<Utc>,
    ) -> Result<(), DomainError> {
        unimplemented!()
    }
    async fn get_recovery_state(
        &self,
        _user_id: UserId,
    ) -> Result<Option<RecoveryState>, DomainError> {
        unimplemented!()
    }
    async fn complete_recovery(
        &self,
        _user_id: UserId,
        _username: &str,
        _passkey: &Passkey,
        _name: Option<&str>,
    ) -> Result<(), DomainError> {
        unimplemented!()
    }
    async fn set_recovery_lockout(
        &self,
        _user_id: UserId,
        _lockout: &RecoveryLockout,
    ) -> Result<(), DomainError> {
        unimplemented!()
    }
    async fn create_oauth_client(
        &self,
        _client: &NewOAuthClient,
    ) -> Result<OAuthClient, DomainError> {
        unimplemented!()
    }
    async fn upsert_seed_oauth_client(
        &self,
        _client: &NewOAuthClient,
    ) -> Result<OAuthClient, DomainError> {
        unimplemented!()
    }
    async fn get_oauth_client(&self, _client_id: &str) -> Result<Option<OAuthClient>, DomainError> {
        unimplemented!()
    }
    async fn list_oauth_clients(&self) -> Result<Vec<OAuthClient>, DomainError> {
        unimplemented!()
    }
    async fn update_oauth_client(
        &self,
        _client_id: &str,
        _patch: &OAuthClientPatch,
    ) -> Result<Option<OAuthClient>, DomainError> {
        unimplemented!()
    }
    async fn delete_oauth_client(&self, _client_id: &str) -> Result<bool, DomainError> {
        unimplemented!()
    }
    async fn grant_user_app_access(
        &self,
        _user_id: UserId,
        _client_id: &str,
    ) -> Result<(), DomainError> {
        unimplemented!()
    }
    async fn revoke_user_app_access(
        &self,
        _user_id: UserId,
        _client_id: &str,
    ) -> Result<(), DomainError> {
        unimplemented!()
    }
    async fn has_user_app_access(
        &self,
        _user_id: UserId,
        _client_id: &str,
    ) -> Result<bool, DomainError> {
        unimplemented!()
    }
    async fn get_user_by_id(&self, _user_id: UserId) -> Result<Option<User>, DomainError> {
        unimplemented!()
    }
    async fn set_user_active(
        &self,
        _user_id: UserId,
        _is_active: bool,
    ) -> Result<Option<User>, DomainError> {
        unimplemented!()
    }
    async fn get_admin_api_key_by_hash(
        &self,
        _key_hash: &[u8],
    ) -> Result<Option<AdminApiKey>, DomainError> {
        unimplemented!()
    }
    async fn upsert_bootstrap_admin_key(
        &self,
        _name: &str,
        _key_hash: &[u8],
        _scopes: &[Box<str>],
    ) -> Result<AdminApiKey, DomainError> {
        unimplemented!()
    }
}

/// Real `infra_jwt::JwtCrypto` wrapped as a `JwtService` so integration tests
/// exercise production signing, key-ring lookup, and JWKS serialization
/// through the HTTP router without requiring a live Redis daemon.
struct CryptoJwtService {
    crypto: JwtCrypto,
}

impl CryptoJwtService {
    fn from_secrets(active: &str, previous: &[&str], auth_host: &AuthHostConfig) -> Self {
        let cfg = JwtConfig::new(
            active,
            previous.iter().map(|&s| s.into()).collect(),
            auth_host.issuer(),
            AUDIENCE,
        )
        .expect("valid JwtConfig");
        Self {
            crypto: JwtCrypto::from_config(&cfg).expect("valid JwtCrypto"),
        }
    }
}

impl JwtService for CryptoJwtService {
    fn generate_token_pair(&self, user_id: UserId, username: &str) -> TokenPair {
        let access_claims = AccessTokenClaims::new(
            user_id,
            username.to_string(),
            self.crypto.issuer(),
            self.crypto.audience(),
            self.crypto.access_token_duration(),
        );
        let refresh_claims = RefreshTokenClaims::new(
            user_id,
            username.to_string(),
            None,
            self.crypto.issuer(),
            self.crypto.audience(),
            self.crypto.refresh_token_duration(),
        );
        TokenPair {
            access_token: self.crypto.encode_access(&access_claims),
            refresh_token: self.crypto.encode_refresh(&refresh_claims),
            refresh_jti: refresh_claims.jti,
            refresh_family_id: refresh_claims.family_id,
            refresh_exp: refresh_claims.exp,
        }
    }

    fn generate_token_pair_with_family(
        &self,
        user_id: UserId,
        username: &str,
        _family_id: &str,
    ) -> TokenPair {
        self.generate_token_pair(user_id, username)
    }

    async fn validate_refresh(
        &self,
        token: &str,
        _client: &ClientContext,
    ) -> Result<RefreshTokenClaims, DomainError> {
        self.crypto.decode_refresh_unchecked(token)
    }

    async fn validate_access(&self, token: &str) -> Result<AccessTokenClaims, DomainError> {
        self.crypto.decode_access(token)
    }

    async fn store_session(
        &self,
        _user_id: UserId,
        _jti: &str,
        _family_id: &str,
        _exp: i64,
    ) -> Result<(), DomainError> {
        Ok(())
    }

    async fn validate_session(&self, _jti: &str) -> Result<(), DomainError> {
        Ok(())
    }

    async fn revoke_session(
        &self,
        _user_id: UserId,
        _jti: &str,
        _family_id: &str,
    ) -> Result<(), DomainError> {
        Ok(())
    }

    async fn revoke_family(&self, _user_id: UserId, _family_id: &str) -> Result<(), DomainError> {
        Ok(())
    }

    async fn revoke_user_sessions(&self, _user_id: UserId) -> Result<(), DomainError> {
        Ok(())
    }

    fn public_jwks(&self) -> &[PublicJwk] {
        self.crypto.public_jwks()
    }

    fn supported_signing_algs(&self) -> &[SigningAlg] {
        self.crypto.supported_signing_algs()
    }
}

fn build_app(active: &str, previous: &[&str]) -> (axum::Router, Arc<CryptoJwtService>) {
    let auth_host = Arc::new(AuthHostConfig::new(PUBLIC_URL, RP_ID).unwrap());
    let webauthn = webauthn_rs::WebauthnBuilder::new(auth_host.rp_id(), auth_host.rp_origin())
        .unwrap()
        .rp_name("rs-server")
        .build()
        .unwrap();
    let repo = Arc::new(NoopAuthRepository);
    let jwt = Arc::new(CryptoJwtService::from_secrets(active, previous, &auth_host));
    let auth_service = Arc::new(AuthService::new(webauthn, repo, Arc::clone(&jwt)));
    let cookie_service = Arc::new(CookieService::new(&auth_host));

    let router = create_router(AppState {
        auth_service,
        jwt_service: Arc::clone(&jwt),
        cookie_service,
        auth_host,
        health_indicators: Vec::new(),
    });
    (router, jwt)
}

async fn get_json(router: &mut axum::Router, uri: &str) -> serde_json::Value {
    let req = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .body(Body::empty())
        .unwrap();
    std::future::poll_fn(|cx| <axum::Router as Service<Request<Body>>>::poll_ready(router, cx))
        .await
        .expect("router ready");
    let resp = router.call(req).await.expect("infallible router response");
    assert_eq!(resp.status(), StatusCode::OK, "GET {uri}");
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn verify_token_against_jwks(token: &str, jwks: &JwkSet, issuer: &str) -> AccessTokenClaims {
    let header = decode_header(token).expect("valid JWT header");
    assert_eq!(header.alg, Algorithm::EdDSA);
    let kid = header.kid.as_deref().expect("token header must carry kid");

    let jwk = jwks
        .find(kid)
        .unwrap_or_else(|| panic!("kid '{kid}' missing from JWKS"));
    let decoding_key = DecodingKey::from_jwk(jwk).expect("valid OKP Ed25519 JWK");

    let mut validation = Validation::new(Algorithm::EdDSA);
    validation.set_issuer(&[issuer]);
    validation.set_audience(&[AUDIENCE]);

    decode::<AccessTokenClaims>(token, &decoding_key, &validation)
        .expect("access token must verify against public JWK")
        .claims
}

#[tokio::test]
async fn minted_access_token_verifies_against_jwks_and_openid_configuration() {
    let (mut router, jwt) = build_app(ACTIVE_SECRET, &[]);
    let user_id = UserId::from(Uuid::new_v4());

    // 1. Discover issuer and jwks_uri from /.well-known/openid-configuration.
    let discovery = get_json(&mut router, "/.well-known/openid-configuration").await;
    let issuer = discovery["issuer"].as_str().expect("issuer string");
    assert_eq!(issuer, PUBLIC_URL);
    assert_eq!(
        discovery["jwks_uri"],
        format!("{PUBLIC_URL}/.well-known/jwks.json")
    );
    assert_eq!(
        discovery["id_token_signing_alg_values_supported"],
        serde_json::json!(["EdDSA"])
    );

    // 2. Fetch public keys from /.well-known/jwks.json.
    let jwks_json = get_json(&mut router, "/.well-known/jwks.json").await;
    let jwks: JwkSet = serde_json::from_value(jwks_json).expect("valid RFC 7517 JwkSet");
    assert_eq!(jwks.keys.len(), 1);

    // 3. Mint an access token and verify it statelessly using the published JWK.
    let pair = jwt.generate_token_pair(user_id, "alice");
    let claims = verify_token_against_jwks(&pair.access_token, &jwks, issuer);
    assert_eq!(claims.sub, user_id);
    assert_eq!(claims.username.as_ref(), "alice");
    assert_eq!(claims.iss.as_ref(), issuer);
    assert_eq!(claims.aud.as_ref(), AUDIENCE);
}

#[tokio::test]
async fn rotated_key_ring_publishes_previous_jwk_and_removes_it_after_retirement() {
    let user_id = UserId::from(Uuid::new_v4());

    // Mint a token before rotation with PREVIOUS_SECRET.
    let (_, pre_rotation_jwt) = build_app(PREVIOUS_SECRET, &[]);
    let old_token = pre_rotation_jwt
        .generate_token_pair(user_id, "alice")
        .access_token;
    let old_kid = decode_header(&*old_token).unwrap().kid.unwrap();

    // During rotation: both active and previous keys are published in JWKS.
    let (mut rotated_router, rotated_jwt) = build_app(ACTIVE_SECRET, &[PREVIOUS_SECRET]);
    let rotated_jwks: JwkSet =
        serde_json::from_value(get_json(&mut rotated_router, "/.well-known/jwks.json").await)
            .unwrap();
    assert_eq!(rotated_jwks.keys.len(), 2);

    let new_token = rotated_jwt
        .generate_token_pair(user_id, "alice")
        .access_token;
    verify_token_against_jwks(&old_token, &rotated_jwks, PUBLIC_URL);
    verify_token_against_jwks(&new_token, &rotated_jwks, PUBLIC_URL);

    // After retirement: old kid disappears from JWKS and fails server verification.
    let (mut retired_router, retired_jwt) = build_app(ACTIVE_SECRET, &[]);
    let retired_jwks: JwkSet =
        serde_json::from_value(get_json(&mut retired_router, "/.well-known/jwks.json").await)
            .unwrap();
    assert_eq!(retired_jwks.keys.len(), 1);
    assert!(retired_jwks.find(&old_kid).is_none());
    assert!(retired_jwt.validate_access(&old_token).await.is_err());
    verify_token_against_jwks(&new_token, &retired_jwks, PUBLIC_URL);
}
