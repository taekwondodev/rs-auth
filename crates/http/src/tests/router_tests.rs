//! HTTP router boundary tests for the `/v1/auth/*` surface and OpenAPI spec.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use chrono::{DateTime, Utc};
use domain_auth::{
    AccessTokenClaims, AdminApiKey, AuthRepository, AuthService, ClientContext, Credential,
    DomainError, JwtService, NewOAuthClient, OAuthClient, OAuthClientPatch, PublicJwk,
    RecoveryCodeRecord, RecoveryLockout, RecoveryState, RefreshTokenClaims, RegistrationOutcome,
    SigningAlg, TokenPair, User, UserId, WebAuthnSession,
};
use tower::Service;
use uuid::Uuid;
use webauthn_rs::prelude::Passkey;

use crate::{AppState, AuthHostConfig, CookieService, UiBrandingConfig, create_router};

struct StubAuthRepository;

impl AuthRepository for StubAuthRepository {
    async fn create_user(&self, username: &str) -> Result<RegistrationOutcome, DomainError> {
        let now = Utc::now();
        Ok(RegistrationOutcome::Created(User {
            id: UserId::new(Uuid::new_v4()),
            username: username.into(),
            status: "pending".into(),
            created_at: now,
            updated_at: now,
            is_active: true,
        }))
    }

    async fn get_user_and_session(
        &self,
        _session_id: Uuid,
        _username: &str,
        _purpose: &str,
    ) -> Result<(User, WebAuthnSession), DomainError> {
        Err(DomainError::NotFound("User or session not found"))
    }

    async fn get_user_and_session_by_id(
        &self,
        _session_id: Uuid,
        _user_id: UserId,
        _purpose: &str,
    ) -> Result<(User, WebAuthnSession), DomainError> {
        Err(DomainError::NotFound("User or session not found"))
    }

    async fn get_active_user_with_credential(
        &self,
        _username: &str,
    ) -> Result<(User, Vec<Passkey>), DomainError> {
        Err(DomainError::Unauthorized("user or credentials not found"))
    }

    async fn get_active_user_by_username(
        &self,
        _username: &str,
    ) -> Result<Option<User>, DomainError> {
        Ok(None)
    }

    async fn list_credentials(&self, _user_id: UserId) -> Result<Vec<Credential>, DomainError> {
        Ok(Vec::new())
    }

    async fn store_credential(
        &self,
        _user_id: UserId,
        _passkey: &Passkey,
        _name: Option<&str>,
    ) -> Result<(), DomainError> {
        Ok(())
    }

    async fn remove_credential(
        &self,
        _user_id: UserId,
        _cred_id: &[u8],
    ) -> Result<(), DomainError> {
        Ok(())
    }

    async fn create_webauthn_session(
        &self,
        _user_id: UserId,
        _data: serde_json::Value,
        _purpose: &str,
    ) -> Result<Uuid, DomainError> {
        Ok(Uuid::new_v4())
    }

    async fn delete_webauthn_session(&self, _id: Uuid) -> Result<(), DomainError> {
        Ok(())
    }

    async fn update_credential(
        &self,
        _cred_id: &[u8],
        _new_counter: u32,
    ) -> Result<(), DomainError> {
        Ok(())
    }

    async fn complete_registration(
        &self,
        _user_id: UserId,
        _username: &str,
        _passkey: &Passkey,
        _name: Option<&str>,
    ) -> Result<(), DomainError> {
        Ok(())
    }

    async fn replace_recovery_batch(
        &self,
        _user_id: UserId,
        _codes: &[RecoveryCodeRecord],
        _last_rotated_at: DateTime<Utc>,
    ) -> Result<(), DomainError> {
        Ok(())
    }

    async fn get_recovery_state(
        &self,
        _user_id: UserId,
    ) -> Result<Option<RecoveryState>, DomainError> {
        Ok(None)
    }

    async fn complete_recovery(
        &self,
        _user_id: UserId,
        _username: &str,
        _passkey: &Passkey,
        _name: Option<&str>,
    ) -> Result<(), DomainError> {
        Ok(())
    }

    async fn set_recovery_lockout(
        &self,
        _user_id: UserId,
        _lockout: &RecoveryLockout,
    ) -> Result<(), DomainError> {
        Ok(())
    }

    async fn create_oauth_client(
        &self,
        _client: &NewOAuthClient,
    ) -> Result<OAuthClient, DomainError> {
        unimplemented!("not exercised by public router tests")
    }

    async fn upsert_seed_oauth_client(
        &self,
        _client: &NewOAuthClient,
    ) -> Result<OAuthClient, DomainError> {
        unimplemented!("not exercised by public router tests")
    }

    async fn get_oauth_client(&self, _client_id: &str) -> Result<Option<OAuthClient>, DomainError> {
        Ok(None)
    }

    async fn list_oauth_clients(&self) -> Result<Vec<OAuthClient>, DomainError> {
        Ok(Vec::new())
    }

    async fn update_oauth_client(
        &self,
        _client_id: &str,
        _patch: &OAuthClientPatch,
    ) -> Result<Option<OAuthClient>, DomainError> {
        Ok(None)
    }

    async fn delete_oauth_client(&self, _client_id: &str) -> Result<bool, DomainError> {
        Ok(false)
    }

    async fn grant_user_app_access(
        &self,
        _user_id: UserId,
        _client_id: &str,
    ) -> Result<(), DomainError> {
        Ok(())
    }

    async fn revoke_user_app_access(
        &self,
        _user_id: UserId,
        _client_id: &str,
    ) -> Result<(), DomainError> {
        Ok(())
    }

    async fn has_user_app_access(
        &self,
        _user_id: UserId,
        _client_id: &str,
    ) -> Result<bool, DomainError> {
        Ok(false)
    }

    async fn get_user_by_id(&self, _user_id: UserId) -> Result<Option<User>, DomainError> {
        Ok(None)
    }

    async fn set_user_active(
        &self,
        _user_id: UserId,
        _is_active: bool,
    ) -> Result<Option<User>, DomainError> {
        Ok(None)
    }

    async fn get_admin_api_key_by_hash(
        &self,
        _key_hash: &[u8],
    ) -> Result<Option<AdminApiKey>, DomainError> {
        Ok(None)
    }

    async fn upsert_bootstrap_admin_key(
        &self,
        _name: &str,
        _key_hash: &[u8],
        _scopes: &[String],
    ) -> Result<AdminApiKey, DomainError> {
        unimplemented!("not exercised by public router tests")
    }
}

struct StubJwtService {
    jwks: Vec<PublicJwk>,
    algs: Vec<SigningAlg>,
}

impl Default for StubJwtService {
    fn default() -> Self {
        Self {
            jwks: vec![
                PublicJwk::Okp {
                    kid: "active-kid".into(),
                    alg: SigningAlg::EdDsa,
                    crv: "Ed25519",
                    x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo".into(),
                },
                PublicJwk::Okp {
                    kid: "previous-kid".into(),
                    alg: SigningAlg::EdDsa,
                    crv: "Ed25519",
                    x: "22qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo".into(),
                },
                PublicJwk::Akp {
                    kid: "ml-dsa-44-kid".into(),
                    alg: SigningAlg::MlDsa44,
                    pub_key: "AQIDBAUGBwgJCgsMDQ4PEA".into(),
                },
                PublicJwk::Akp {
                    kid: "ml-dsa-65-kid".into(),
                    alg: SigningAlg::MlDsa65,
                    pub_key: "EBESExQVFhcYGRobHB0eHw".into(),
                },
            ],
            algs: vec![SigningAlg::EdDsa, SigningAlg::MlDsa44, SigningAlg::MlDsa65],
        }
    }
}

impl JwtService for StubJwtService {
    fn generate_token_pair(&self, _user_id: UserId, _username: &str) -> TokenPair {
        unimplemented!("not exercised by router tests")
    }

    fn generate_token_pair_with_family(
        &self,
        _user_id: UserId,
        _username: &str,
        _family_id: &str,
    ) -> TokenPair {
        unimplemented!("not exercised by router tests")
    }

    fn generate_oauth_tokens(
        &self,
        _params: &domain_auth::OAuthTokenParams<'_>,
    ) -> Result<domain_auth::OAuthTokenSet, DomainError> {
        unimplemented!("not exercised by router tests")
    }

    async fn validate_refresh(
        &self,
        _token: &str,
        _client: &ClientContext,
    ) -> Result<RefreshTokenClaims, DomainError> {
        Err(DomainError::Unauthorized("Invalid token"))
    }

    async fn validate_oauth_refresh(
        &self,
        _token: &str,
        _client_id: &str,
        _client: &ClientContext,
    ) -> Result<RefreshTokenClaims, DomainError> {
        Err(DomainError::Unauthorized("Invalid token"))
    }

    fn decode_refresh_for_revocation(
        &self,
        _token: &str,
    ) -> Result<RefreshTokenClaims, DomainError> {
        Err(DomainError::Unauthorized("Invalid token"))
    }

    fn decode_id_token_hint(
        &self,
        _token: &str,
    ) -> Result<domain_auth::IdTokenClaims, DomainError> {
        Err(DomainError::Unauthorized("Invalid token"))
    }

    async fn validate_access(&self, _token: &str) -> Result<AccessTokenClaims, DomainError> {
        Err(DomainError::Unauthorized("Invalid token"))
    }

    async fn store_session(
        &self,
        _user_id: UserId,
        _jti: &str,
        _family_id: &str,
        _audience: domain_auth::SessionAudience<'_>,
        _exp: i64,
    ) -> Result<(), DomainError> {
        Ok(())
    }

    async fn rotate_session(
        &self,
        _params: &domain_auth::RotateSessionParams<'_>,
        _client: &ClientContext,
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

    async fn revoke_oauth_family(
        &self,
        _user_id: UserId,
        _family_id: &str,
        _client_id: &str,
    ) -> Result<(), DomainError> {
        Ok(())
    }

    async fn revoke_user_sessions(&self, _user_id: UserId) -> Result<(), DomainError> {
        Ok(())
    }

    async fn store_authorization_code(
        &self,
        _code_hash: &str,
        _record: &domain_auth::AuthorizationCodeRecord,
        _ttl_secs: u64,
    ) -> Result<(), DomainError> {
        Ok(())
    }

    async fn consume_authorization_code(
        &self,
        _code_hash: &str,
        _family_id: &str,
    ) -> Result<domain_auth::AuthCodeConsumeOutcome, DomainError> {
        Ok(domain_auth::AuthCodeConsumeOutcome::NotFound)
    }

    fn sso_audience(&self) -> &str {
        "https://api.example.com"
    }

    fn public_jwks(&self) -> &[PublicJwk] {
        &self.jwks
    }

    fn supported_signing_algs(&self) -> &[SigningAlg] {
        &self.algs
    }
}

fn test_router() -> axum::Router {
    let auth_host =
        Arc::new(AuthHostConfig::new("https://auth.example.com", "auth.example.com").unwrap());
    let webauthn = webauthn_rs::WebauthnBuilder::new(auth_host.rp_id(), auth_host.rp_origin())
        .unwrap()
        .rp_name("rs-server")
        .build()
        .unwrap();
    let repo = Arc::new(StubAuthRepository);
    let jwt = Arc::new(StubJwtService::default());
    let auth_service = Arc::new(AuthService::new(webauthn, repo, Arc::clone(&jwt)));
    let cookie_service = Arc::new(CookieService::new(&auth_host));

    create_router(AppState {
        auth_service,
        jwt_service: jwt,
        cookie_service,
        auth_host,
        ui_branding: Arc::new(UiBrandingConfig::default()),
        health_indicators: Vec::new(),
    })
}

async fn send(router: &mut axum::Router, req: Request<Body>) -> axum::response::Response {
    std::future::poll_fn(|cx| <axum::Router as Service<Request<Body>>>::poll_ready(router, cx))
        .await
        .expect("router ready");
    router.call(req).await.expect("infallible router response")
}

#[tokio::test]
async fn v1_auth_register_begin_succeeds_and_legacy_auth_path_is_404() {
    let mut router = test_router();

    let v1_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/auth/register/begin")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"username":"alice"}"#))
        .unwrap();
    let v1_resp = send(&mut router, v1_req).await;
    assert_eq!(v1_resp.status(), StatusCode::OK);

    let legacy_req = Request::builder()
        .method(Method::POST)
        .uri("/auth/register/begin")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"username":"alice"}"#))
        .unwrap();
    let legacy_resp = send(&mut router, legacy_req).await;
    assert_eq!(legacy_resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn v1_auth_register_begin_rejects_role_field() {
    let mut router = test_router();

    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/auth/register/begin")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"username":"alice","role":"admin"}"#))
        .unwrap();
    let resp = send(&mut router, req).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn v1_auth_logout_sets_host_only_secure_httponly_lax_clear_cookie() {
    let mut router = test_router();

    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/auth/logout")
        .body(Body::empty())
        .unwrap();
    let resp = send(&mut router, req).await;
    assert_eq!(resp.status(), StatusCode::OK);

    let set_cookie = resp
        .headers()
        .get(header::SET_COOKIE)
        .expect("logout sets clear cookie")
        .to_str()
        .unwrap();
    assert!(set_cookie.contains("HttpOnly"), "cookie={set_cookie}");
    assert!(set_cookie.contains("Secure"), "cookie={set_cookie}");
    assert!(set_cookie.contains("SameSite=Lax"), "cookie={set_cookie}");
    assert!(
        set_cookie.split(';').any(|part| part.trim() == "Path=/"),
        "cookie={set_cookie}"
    );
    assert!(!set_cookie.contains("Domain="), "cookie={set_cookie}");
}

#[tokio::test]
async fn jwks_endpoint_returns_active_and_previous_okp_keys_with_cache_headers() {
    let mut router = test_router();
    let req = Request::builder()
        .method(Method::GET)
        .uri("/.well-known/jwks.json")
        .body(Body::empty())
        .unwrap();
    let resp = send(&mut router, req).await;
    assert_eq!(resp.status(), StatusCode::OK);

    let cache_control = resp
        .headers()
        .get(header::CACHE_CONTROL)
        .expect("jwks sets Cache-Control")
        .to_str()
        .unwrap();
    assert_eq!(
        cache_control,
        "public, max-age=300, stale-while-revalidate=60"
    );

    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let keys = body["keys"].as_array().expect("keys array");
    assert_eq!(keys.len(), 4);

    assert_eq!(keys[0]["kty"], "OKP");
    assert_eq!(keys[0]["crv"], "Ed25519");
    assert_eq!(keys[0]["use"], "sig");
    assert_eq!(keys[0]["alg"], "EdDSA");
    assert_eq!(keys[0]["kid"], "active-kid");
    assert_eq!(keys[0]["x"], "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo");

    assert_eq!(keys[1]["kty"], "OKP");
    assert_eq!(keys[1]["kid"], "previous-kid");
    assert_eq!(keys[1]["alg"], "EdDSA");

    assert_eq!(keys[2]["kty"], "AKP");
    assert_eq!(keys[2]["use"], "sig");
    assert_eq!(keys[2]["alg"], "ML-DSA-44");
    assert_eq!(keys[2]["kid"], "ml-dsa-44-kid");
    assert_eq!(keys[2]["pub"], "AQIDBAUGBwgJCgsMDQ4PEA");
    assert!(keys[2].get("crv").is_none());
    assert!(keys[2].get("x").is_none());

    assert_eq!(keys[3]["kty"], "AKP");
    assert_eq!(keys[3]["use"], "sig");
    assert_eq!(keys[3]["alg"], "ML-DSA-65");
    assert_eq!(keys[3]["kid"], "ml-dsa-65-kid");
    assert_eq!(keys[3]["pub"], "EBESExQVFhcYGRobHB0eHw");
}

#[tokio::test]
async fn openid_configuration_derives_metadata_from_auth_public_url() {
    let mut router = test_router();
    let req = Request::builder()
        .method(Method::GET)
        .uri("/.well-known/openid-configuration")
        .body(Body::empty())
        .unwrap();
    let resp = send(&mut router, req).await;
    assert_eq!(resp.status(), StatusCode::OK);

    let cache_control = resp
        .headers()
        .get(header::CACHE_CONTROL)
        .expect("openid-configuration sets Cache-Control")
        .to_str()
        .unwrap();
    assert_eq!(cache_control, "public, max-age=3600");

    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let doc: serde_json::Value = serde_json::from_slice(&bytes).unwrap();

    assert_eq!(doc["issuer"], "https://auth.example.com");
    assert_eq!(
        doc["jwks_uri"],
        "https://auth.example.com/.well-known/jwks.json"
    );
    assert_eq!(
        doc["authorization_endpoint"],
        "https://auth.example.com/oauth/authorize"
    );
    assert_eq!(
        doc["token_endpoint"],
        "https://auth.example.com/oauth/token"
    );
    assert_eq!(
        doc["revocation_endpoint"],
        "https://auth.example.com/oauth/revoke"
    );
    assert_eq!(
        doc["end_session_endpoint"],
        "https://auth.example.com/oauth/logout"
    );
    assert_eq!(doc["response_types_supported"], serde_json::json!(["code"]));
    assert_eq!(
        doc["grant_types_supported"],
        serde_json::json!(["authorization_code", "refresh_token"])
    );
    assert_eq!(
        doc["subject_types_supported"],
        serde_json::json!(["public"])
    );
    assert_eq!(
        doc["code_challenge_methods_supported"],
        serde_json::json!(["S256"])
    );
    assert_eq!(
        doc["id_token_signing_alg_values_supported"],
        serde_json::json!(["EdDSA", "ML-DSA-44", "ML-DSA-65"])
    );
}

#[cfg(feature = "openapi")]
#[tokio::test]
async fn openapi_documents_v1_auth_paths_only() {
    let mut router = test_router();
    let req = Request::builder()
        .method(Method::GET)
        .uri("/api-docs/openapi.json")
        .body(Body::empty())
        .unwrap();
    let resp = send(&mut router, req).await;
    assert_eq!(resp.status(), StatusCode::OK);

    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let doc: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let paths = doc["paths"].as_object().expect("openapi paths object");

    let expected_paths = [
        "/v1/auth/register/begin",
        "/v1/auth/register/finish",
        "/v1/auth/login/begin",
        "/v1/auth/login/finish",
        "/v1/auth/credentials/begin",
        "/v1/auth/credentials/finish",
        "/v1/auth/credentials",
        "/v1/auth/credentials/{cred_id}",
        "/v1/auth/recovery/generate",
        "/v1/auth/recovery/rotate",
        "/v1/auth/recovery/begin",
        "/v1/auth/recovery/finish",
        "/v1/auth/refresh",
        "/v1/auth/logout",
        "/.well-known/jwks.json",
        "/.well-known/openid-configuration",
        "/oauth/authorize",
        "/oauth/token",
        "/oauth/revoke",
        "/oauth/logout",
    ];
    for path in expected_paths {
        assert!(paths.contains_key(path), "missing OpenAPI path {path}");
    }
    for key in paths.keys() {
        assert!(
            !key.starts_with("/auth/"),
            "legacy unversioned path leaked into OpenAPI: {key}"
        );
    }
}
