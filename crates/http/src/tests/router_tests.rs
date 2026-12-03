//! HTTP router boundary tests for the `/v1/auth/*` surface and OpenAPI spec.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use chrono::{DateTime, Utc};
use domain_auth::{
    AccessTokenClaims, AuthRepository, AuthService, ClientContext, Credential, DomainError,
    JwtService, RecoveryCodeRecord, RecoveryLockout, RecoveryState, RefreshTokenClaims,
    RegistrationOutcome, TokenPair, User, UserId, WebAuthnSession,
};
use tower::Service;
use uuid::Uuid;
use webauthn_rs::prelude::Passkey;

use crate::{AppState, AuthHostConfig, CookieService, create_router};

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
}

struct StubJwtService;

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

    async fn validate_refresh(
        &self,
        _token: &str,
        _client: &ClientContext,
    ) -> Result<RefreshTokenClaims, DomainError> {
        Err(DomainError::Unauthorized("Invalid token"))
    }

    async fn validate_access(&self, _token: &str) -> Result<AccessTokenClaims, DomainError> {
        Err(DomainError::Unauthorized("Invalid token"))
    }

    async fn store_session(
        &self,
        _jti: &str,
        _family_id: &str,
        _exp: i64,
    ) -> Result<(), DomainError> {
        Ok(())
    }

    async fn validate_session(&self, _jti: &str) -> Result<(), DomainError> {
        Ok(())
    }

    async fn revoke_session(&self, _jti: &str, _family_id: &str) -> Result<(), DomainError> {
        Ok(())
    }

    async fn revoke_family(&self, _family_id: &str) -> Result<(), DomainError> {
        Ok(())
    }
}

fn test_router() -> axum::Router {
    let auth_host = AuthHostConfig::new("https://auth.example.com", "auth.example.com").unwrap();
    let webauthn = webauthn_rs::WebauthnBuilder::new(auth_host.rp_id(), auth_host.rp_origin())
        .unwrap()
        .rp_name("rs-server")
        .build()
        .unwrap();
    let repo = Arc::new(StubAuthRepository);
    let jwt = Arc::new(StubJwtService);
    let auth_service = Arc::new(AuthService::new(webauthn, repo, Arc::clone(&jwt)));
    let cookie_service = Arc::new(CookieService::new(&auth_host));

    create_router(AppState {
        auth_service,
        jwt_service: jwt,
        cookie_service,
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
