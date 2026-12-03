//! HTTP integration and security tests for the embedded Hosted UI (`/login`,
//! `/register`, `/recovery`, `/account/credentials`, `/assets/*`), branding
//! configuration escaping, strict CSP/clickjacking headers, and the
//! unauthenticated `/oauth/authorize` -> `/login` -> resume round-trip.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use domain_auth::{
    AccessMode, AccessTokenClaims, AdminApiKey, AuthCodeConsumeOutcome, AuthRepository,
    AuthService, AuthorizationCodeRecord, ClientContext, ClientType, Credential, DomainError,
    IdTokenClaims, JwtService, NewOAuthClient, OAuthClient, OAuthClientPatch, OAuthTokenParams,
    OAuthTokenSet, PublicJwk, RecoveryCodeRecord, RecoveryLockout, RecoveryState,
    RefreshTokenClaims, RegistrationOutcome, RotateSessionParams, SessionAudience, SigningAlg,
    TokenPair, User, UserId, WebAuthnSession,
};
use tower::Service;
use url::Url;
use uuid::Uuid;
use webauthn_rs::prelude::Passkey;

use crate::{AppState, AuthHostConfig, CookieService, UiBrandingConfig, create_router};

/// RFC 7636 Appendix B S256 PKCE challenge vector.
const PKCE_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

/// Precomputed SHA-256("auth.example.com") for synthetic WebAuthn `none` attestation.
const RP_ID_HASH_AUTH_EXAMPLE_COM: [u8; 32] = [
    194, 4, 200, 84, 255, 229, 243, 90, 59, 133, 32, 139, 217, 137, 198, 13, 28, 86, 213, 108, 253,
    154, 110, 47, 88, 242, 139, 150, 209, 126, 7, 51,
];

/// Builds a W3C WebAuthn `none`-attestation `RegisterPublicKeyCredential` JSON
/// payload with a valid NIST P-256 ES256 COSE public key for `https://auth.example.com`.
fn build_none_attestation_credentials(challenge: &str, cred_id: &[u8]) -> serde_json::Value {
    // NIST P-256 generator G = (Gx, Gy).
    const GX: [u8; 32] = [
        0x6B, 0x17, 0xD1, 0xF2, 0xE1, 0x2C, 0x42, 0x47, 0xF8, 0xBC, 0xE6, 0xE5, 0x63, 0xA4, 0x40,
        0xF2, 0x77, 0x03, 0x7D, 0x81, 0x2D, 0xEB, 0x33, 0xA0, 0xF4, 0xA1, 0x39, 0x45, 0xD8, 0x98,
        0xC2, 0x96,
    ];
    const GY: [u8; 32] = [
        0x4F, 0xE3, 0x42, 0xE2, 0xFE, 0x1A, 0x7F, 0x9B, 0x8E, 0xE7, 0xEB, 0x4A, 0x7C, 0x0F, 0x9E,
        0x16, 0x2B, 0xCE, 0x33, 0x57, 0x6B, 0x31, 0x5E, 0xCE, 0xCB, 0xB6, 0x40, 0x68, 0x37, 0xBF,
        0x51, 0xF5,
    ];

    // COSE EC2 ES256 key map: {1: 2, 3: -7, -1: 1, -2: Gx, -3: Gy}.
    let mut cose_key = Vec::with_capacity(77);
    cose_key.extend_from_slice(&[0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]);
    cose_key.extend_from_slice(&GX);
    cose_key.extend_from_slice(&[0x22, 0x58, 0x20]);
    cose_key.extend_from_slice(&GY);

    // Authenticator data: rpIdHash(32) || flags(UP|UV|AT=0x45) || signCount(4) || aaguid(16) || credIdLen(2) || credId || coseKey.
    let mut auth_data = Vec::with_capacity(55 + cred_id.len() + cose_key.len());
    auth_data.extend_from_slice(&RP_ID_HASH_AUTH_EXAMPLE_COM);
    auth_data.push(0x45);
    auth_data.extend_from_slice(&0u32.to_be_bytes());
    auth_data.extend_from_slice(&[0u8; 16]);
    auth_data.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
    auth_data.extend_from_slice(cred_id);
    auth_data.extend_from_slice(&cose_key);

    // CBOR map: {"fmt": "none", "attStmt": {}, "authData": bstr(auth_data)}.
    let mut att_obj = Vec::with_capacity(32 + auth_data.len());
    att_obj.push(0xa3);
    att_obj.push(0x63);
    att_obj.extend_from_slice(b"fmt");
    att_obj.push(0x64);
    att_obj.extend_from_slice(b"none");
    att_obj.push(0x67);
    att_obj.extend_from_slice(b"attStmt");
    att_obj.push(0xa0);
    att_obj.push(0x68);
    att_obj.extend_from_slice(b"authData");
    assert!(auth_data.len() < 256);
    att_obj.push(0x58);
    att_obj.push(auth_data.len() as u8);
    att_obj.extend_from_slice(&auth_data);

    let client_data = serde_json::json!({
        "type": "webauthn.create",
        "challenge": challenge,
        "origin": "https://auth.example.com",
        "crossOrigin": false,
    });
    let client_data_bytes = serde_json::to_vec(&client_data).unwrap();
    let encoded_id = URL_SAFE_NO_PAD.encode(cred_id);

    serde_json::json!({
        "id": encoded_id,
        "rawId": encoded_id,
        "type": "public-key",
        "response": {
            "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data_bytes),
            "attestationObject": URL_SAFE_NO_PAD.encode(att_obj),
        },
        "extensions": {},
    })
}

#[derive(Default)]
struct UiTestRepo {
    users: Mutex<HashMap<UserId, User>>,
    clients: Mutex<HashMap<String, OAuthClient>>,
    sessions: Mutex<HashMap<Uuid, WebAuthnSession>>,
    credentials: Mutex<Vec<(UserId, Vec<u8>)>>,
}

impl UiTestRepo {
    fn seed_open_client(&self, client_id: &str, redirect_uri: &str) {
        let now = Utc::now();
        self.clients.lock().unwrap().insert(
            client_id.to_owned(),
            OAuthClient {
                client_id: client_id.into(),
                name: client_id.into(),
                redirect_uris: vec![redirect_uri.into()],
                post_logout_redirect_uris: Vec::new(),
                access_mode: AccessMode::Open,
                client_type: ClientType::Public,
                signing_alg: SigningAlg::EdDsa,
                client_secret_hash: None,
                created_at: now,
                updated_at: now,
            },
        );
    }
}

impl AuthRepository for UiTestRepo {
    async fn create_user(&self, username: &str) -> Result<RegistrationOutcome, DomainError> {
        let mut users = self.users.lock().unwrap();
        if let Some(existing) = users.values().find(|u| u.username == username).cloned() {
            if existing.status == "pending" {
                return Ok(RegistrationOutcome::Resumed(existing));
            }
            return Err(DomainError::Conflict("Username already exists"));
        }
        let now = Utc::now();
        let user = User {
            id: UserId::new(Uuid::new_v4()),
            username: username.into(),
            status: "pending".into(),
            created_at: now,
            updated_at: now,
            is_active: true,
        };
        users.insert(user.id, user.clone());
        Ok(RegistrationOutcome::Created(user))
    }
    async fn get_user_and_session(
        &self,
        session_id: Uuid,
        username: &str,
        purpose: &str,
    ) -> Result<(User, WebAuthnSession), DomainError> {
        let session = self
            .sessions
            .lock()
            .unwrap()
            .get(&session_id)
            .cloned()
            .filter(|s| s.purpose == purpose)
            .ok_or(DomainError::NotFound("User or session not found"))?;
        let user = self
            .users
            .lock()
            .unwrap()
            .get(&session.user_id)
            .cloned()
            .filter(|u| u.username == username)
            .ok_or(DomainError::NotFound("User or session not found"))?;
        Ok((user, session))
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
        user_id: UserId,
        data: serde_json::Value,
        purpose: &str,
    ) -> Result<Uuid, DomainError> {
        let id = Uuid::new_v4();
        let now = Utc::now();
        self.sessions.lock().unwrap().insert(
            id,
            WebAuthnSession {
                id,
                user_id,
                data,
                purpose: purpose.into(),
                created_at: now,
                expires_at: now,
            },
        );
        Ok(id)
    }
    async fn delete_webauthn_session(&self, id: Uuid) -> Result<(), DomainError> {
        self.sessions.lock().unwrap().remove(&id);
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
        user_id: UserId,
        _username: &str,
        passkey: &Passkey,
        _name: Option<&str>,
    ) -> Result<(), DomainError> {
        let mut users = self.users.lock().unwrap();
        let Some(user) = users.get_mut(&user_id) else {
            return Err(DomainError::Conflict("Registration already completed"));
        };
        if user.status != "pending" || !user.is_active {
            return Err(DomainError::Conflict("Registration already completed"));
        }
        user.status = "active".into();
        self.credentials
            .lock()
            .unwrap()
            .push((user_id, passkey.cred_id().to_vec()));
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
        unimplemented!()
    }
    async fn upsert_seed_oauth_client(
        &self,
        _client: &NewOAuthClient,
    ) -> Result<OAuthClient, DomainError> {
        unimplemented!()
    }
    async fn get_oauth_client(&self, client_id: &str) -> Result<Option<OAuthClient>, DomainError> {
        Ok(self.clients.lock().unwrap().get(client_id).cloned())
    }
    async fn list_oauth_clients(&self) -> Result<Vec<OAuthClient>, DomainError> {
        Ok(self.clients.lock().unwrap().values().cloned().collect())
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
    async fn get_user_by_id(&self, user_id: UserId) -> Result<Option<User>, DomainError> {
        Ok(self.users.lock().unwrap().get(&user_id).cloned())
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
        unimplemented!()
    }
}

#[derive(Default)]
struct UiTestJwt {
    refresh_tokens: Mutex<HashMap<String, RefreshTokenClaims>>,
    stored_sso_sessions: Mutex<Vec<(UserId, String, String)>>,
    codes: Mutex<HashMap<String, AuthorizationCodeRecord>>,
}

impl JwtService for UiTestJwt {
    fn generate_token_pair(&self, user_id: UserId, username: &str) -> TokenPair {
        let claims = RefreshTokenClaims::new(
            user_id,
            username.to_owned(),
            None,
            "https://auth.example.com",
            "https://auth.example.com",
            Duration::from_secs(86400),
        );
        let refresh_token = format!("sso-rt-{}", claims.jti);
        self.refresh_tokens
            .lock()
            .unwrap()
            .insert(refresh_token.clone(), claims.clone());
        TokenPair {
            access_token: format!("sso-at-{}", Uuid::new_v4()),
            refresh_token,
            refresh_jti: claims.jti,
            refresh_family_id: claims.family_id,
            refresh_exp: claims.exp,
        }
    }
    fn generate_token_pair_with_family(
        &self,
        _user_id: UserId,
        _username: &str,
        _family_id: &str,
    ) -> TokenPair {
        unimplemented!()
    }
    fn generate_oauth_tokens(
        &self,
        _params: &OAuthTokenParams<'_>,
    ) -> Result<OAuthTokenSet, DomainError> {
        unimplemented!()
    }
    async fn validate_refresh(
        &self,
        token: &str,
        _client: &ClientContext,
    ) -> Result<RefreshTokenClaims, DomainError> {
        self.refresh_tokens
            .lock()
            .unwrap()
            .get(token)
            .cloned()
            .ok_or(DomainError::Unauthorized("Invalid token"))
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
    fn decode_id_token_hint(&self, _token: &str) -> Result<IdTokenClaims, DomainError> {
        Err(DomainError::Unauthorized("Invalid token"))
    }
    async fn validate_access(&self, _token: &str) -> Result<AccessTokenClaims, DomainError> {
        Err(DomainError::Unauthorized("Invalid token"))
    }
    async fn store_session(
        &self,
        user_id: UserId,
        jti: &str,
        family_id: &str,
        audience: SessionAudience<'_>,
        _exp: i64,
    ) -> Result<(), DomainError> {
        if matches!(audience, SessionAudience::CentralSso) {
            self.stored_sso_sessions.lock().unwrap().push((
                user_id,
                jti.to_owned(),
                family_id.to_owned(),
            ));
        }
        Ok(())
    }
    async fn rotate_session(
        &self,
        _params: &RotateSessionParams<'_>,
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
        code_hash: &str,
        record: &AuthorizationCodeRecord,
        _ttl_secs: u64,
    ) -> Result<(), DomainError> {
        self.codes
            .lock()
            .unwrap()
            .insert(code_hash.to_owned(), record.clone());
        Ok(())
    }
    async fn consume_authorization_code(
        &self,
        _code_hash: &str,
        _family_id: &str,
    ) -> Result<AuthCodeConsumeOutcome, DomainError> {
        Ok(AuthCodeConsumeOutcome::NotFound)
    }
    fn sso_audience(&self) -> &str {
        "https://auth.example.com"
    }
    fn public_jwks(&self) -> &[PublicJwk] {
        &[]
    }
    fn supported_signing_algs(&self) -> &[SigningAlg] {
        &[]
    }
}

fn build_ui_app(branding: UiBrandingConfig) -> (axum::Router, Arc<UiTestRepo>, Arc<UiTestJwt>) {
    let auth_host =
        Arc::new(AuthHostConfig::new("https://auth.example.com", "auth.example.com").unwrap());
    let webauthn = webauthn_rs::WebauthnBuilder::new(auth_host.rp_id(), auth_host.rp_origin())
        .unwrap()
        .rp_name("rs-server")
        .build()
        .unwrap();
    let repo = Arc::new(UiTestRepo::default());
    let jwt = Arc::new(UiTestJwt::default());
    repo.seed_open_client("web-app", "https://app.example.com/callback");

    let auth_service = Arc::new(AuthService::new(
        webauthn,
        Arc::clone(&repo),
        Arc::clone(&jwt),
    ));
    let cookie_service = Arc::new(CookieService::new(&auth_host));

    let router = create_router(AppState {
        auth_service,
        jwt_service: Arc::clone(&jwt),
        cookie_service,
        auth_host,
        ui_branding: Arc::new(branding),
        health_indicators: Vec::new(),
    });
    (router, repo, jwt)
}

async fn send(router: &mut axum::Router, req: Request<Body>) -> axum::response::Response {
    std::future::poll_fn(|cx| <axum::Router as Service<Request<Body>>>::poll_ready(router, cx))
        .await
        .expect("router ready");
    router.call(req).await.expect("infallible router response")
}

async fn body_text(resp: axum::response::Response) -> String {
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn assert_strict_ui_headers(headers: &axum::http::HeaderMap, expected_img_src: &str) {
    let csp = headers
        .get(header::CONTENT_SECURITY_POLICY)
        .expect("Content-Security-Policy header present")
        .to_str()
        .unwrap();
    assert!(csp.contains("default-src 'none'"), "csp={csp}");
    assert!(csp.contains("script-src 'self'"), "csp={csp}");
    assert!(csp.contains("style-src 'self'"), "csp={csp}");
    assert!(csp.contains(expected_img_src), "csp={csp}");
    assert!(csp.contains("connect-src 'self'"), "csp={csp}");
    assert!(csp.contains("base-uri 'none'"), "csp={csp}");
    assert!(csp.contains("form-action 'self'"), "csp={csp}");
    assert!(csp.contains("frame-ancestors 'none'"), "csp={csp}");
    assert!(csp.contains("object-src 'none'"), "csp={csp}");
    assert!(!csp.contains("unsafe-inline"), "csp={csp}");
    assert!(!csp.contains("unsafe-eval"), "csp={csp}");

    assert_eq!(
        headers
            .get(header::X_FRAME_OPTIONS)
            .expect("X-Frame-Options header present"),
        "DENY"
    );
    assert_eq!(
        headers
            .get(header::REFERRER_POLICY)
            .expect("Referrer-Policy header present"),
        "no-referrer"
    );
    assert_eq!(
        headers
            .get("x-content-type-options")
            .expect("X-Content-Type-Options header present"),
        "nosniff"
    );
}

#[tokio::test]
async fn embedded_ui_pages_and_assets_render_with_strict_security_headers() {
    let (mut router, _repo, _jwt) = build_ui_app(UiBrandingConfig::default());

    for (path, expected_marker) in [
        ("/login", r#"data-page="login""#),
        ("/register", r#"data-page="register""#),
        ("/recovery", r#"data-page="recovery""#),
        ("/account/credentials", r#"data-page="credentials""#),
    ] {
        let resp = send(
            &mut router,
            Request::builder()
                .method(Method::GET)
                .uri(path)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK, "path={path}");
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "text/html; charset=utf-8",
            "path={path}"
        );
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store",
            "path={path}"
        );
        assert_strict_ui_headers(resp.headers(), "img-src 'self';");

        let html = body_text(resp).await;
        assert!(html.contains(expected_marker), "path={path}");
        assert!(
            html.contains(r#"<script src="/assets/ui.js" defer></script>"#),
            "path={path}"
        );
        let ui_css_pos = html
            .find(r#"<link rel="stylesheet" href="/assets/ui.css">"#)
            .unwrap_or_else(|| panic!("ui.css link missing on {path}"));
        let theme_css_pos = html
            .find(r#"<link rel="stylesheet" href="/assets/theme.css">"#)
            .unwrap_or_else(|| panic!("theme.css link missing on {path}"));
        assert!(
            ui_css_pos < theme_css_pos,
            "theme.css must load after ui.css so UI_PRIMARY_COLOR overrides default on {path}"
        );
        assert!(
            !html.contains("<style"),
            "no inline style tags allowed on {path}"
        );
        assert!(
            !html.contains("style=\""),
            "no inline style attributes allowed on {path}"
        );
    }

    for (path, expected_ct, expected_snippet) in [
        ("/assets/ui.css", "text/css; charset=utf-8", ".card"),
        (
            "/assets/theme.css",
            "text/css; charset=utf-8",
            ":root{--ui-primary:#2563eb;}",
        ),
        (
            "/assets/ui.js",
            "application/javascript; charset=utf-8",
            "navigator.credentials",
        ),
    ] {
        let resp = send(
            &mut router,
            Request::builder()
                .method(Method::GET)
                .uri(path)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK, "path={path}");
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE).unwrap(),
            expected_ct,
            "path={path}"
        );
        assert_strict_ui_headers(resp.headers(), "img-src 'self';");

        let body = body_text(resp).await;
        assert!(body.contains(expected_snippet), "path={path}");
    }
}

#[tokio::test]
async fn unauthenticated_oauth_authorize_redirects_to_login_and_resumes_after_registration_cookie_and_blocks_concurrent_takeover()
 {
    let (mut router, repo, jwt) = build_ui_app(UiBrandingConfig::default());

    let mut auth_url = Url::parse("https://auth.example.com/oauth/authorize").unwrap();
    auth_url
        .query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", "web-app")
        .append_pair("redirect_uri", "https://app.example.com/callback")
        .append_pair("code_challenge", PKCE_CHALLENGE)
        .append_pair("code_challenge_method", "S256")
        .append_pair("state", "csrf-flow-1")
        .append_pair("scope", "openid profile")
        .append_pair("nonce", "nonce-123");
    let authorize_path = format!("{}?{}", auth_url.path(), auth_url.query().unwrap());

    // 1. Unauthenticated browser hitting /oauth/authorize -> 302 to /login?return_to=...
    let unauth_resp = send(
        &mut router,
        Request::builder()
            .method(Method::GET)
            .uri(&authorize_path)
            .header(header::ACCEPT, "text/html,application/xhtml+xml,*/*;q=0.8")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(unauth_resp.status(), StatusCode::FOUND);
    assert_eq!(
        unauth_resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    assert_eq!(
        unauth_resp.headers().get(header::REFERRER_POLICY).unwrap(),
        "no-referrer"
    );
    let login_location = unauth_resp
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(login_location.starts_with("/login?return_to="));

    let parsed_login = Url::parse(&format!("https://auth.example.com{login_location}")).unwrap();
    let return_to = parsed_login
        .query_pairs()
        .find(|(k, _)| k == "return_to")
        .map(|(_, v)| v.into_owned())
        .expect("return_to query param");
    assert!(return_to.starts_with("/oauth/authorize?"));

    // 2. Loading /login preserves return_to in data-return-to and propagates it to /register.
    let login_resp = send(
        &mut router,
        Request::builder()
            .method(Method::GET)
            .uri(&login_location)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(login_resp.status(), StatusCode::OK);
    let login_html = body_text(login_resp).await;
    assert!(login_html.contains("data-return-to=\"/oauth/authorize?"));
    assert!(login_html.contains("href=\"/register?return_to="));
    assert!(login_html.contains("href=\"/recovery?return_to="));

    // 3. Navigating to /register with the same return_to preserves it for post-registration resume.
    let register_location = login_location.replacen("/login?", "/register?", 1);
    let register_resp = send(
        &mut router,
        Request::builder()
            .method(Method::GET)
            .uri(&register_location)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(register_resp.status(), StatusCode::OK);
    let register_html = body_text(register_resp).await;
    assert!(register_html.contains("data-return-to=\"/oauth/authorize?"));

    // 4. Two concurrent/pre-registration begin calls for "alice" (victim + attacker).
    let begin_victim_resp = send(
        &mut router,
        Request::builder()
            .method(Method::POST)
            .uri("/v1/auth/register/begin")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"username":"alice"}"#))
            .unwrap(),
    )
    .await;
    assert_eq!(begin_victim_resp.status(), StatusCode::OK);
    let begin_victim: serde_json::Value =
        serde_json::from_str(&body_text(begin_victim_resp).await).unwrap();

    let begin_attacker_resp = send(
        &mut router,
        Request::builder()
            .method(Method::POST)
            .uri("/v1/auth/register/begin")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"username":"alice"}"#))
            .unwrap(),
    )
    .await;
    assert_eq!(begin_attacker_resp.status(), StatusCode::OK);
    let begin_attacker: serde_json::Value =
        serde_json::from_str(&body_text(begin_attacker_resp).await).unwrap();

    // 5. Victim completes POST /v1/auth/register/finish -> 200 OK, CentralSso session stored,
    //    and host-only Secure HttpOnly SameSite=Lax refresh_token cookie set.
    let victim_creds = build_none_attestation_credentials(
        begin_victim["options"]["publicKey"]["challenge"]
            .as_str()
            .unwrap(),
        b"victim-cred-id-01",
    );
    let finish_victim_resp = send(
        &mut router,
        Request::builder()
            .method(Method::POST)
            .uri("/v1/auth/register/finish")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::json!({
                    "username": "alice",
                    "session_id": begin_victim["session_id"],
                    "credentials": victim_creds,
                    "name": "MacBook",
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(finish_victim_resp.status(), StatusCode::OK);
    let set_cookie = finish_victim_resp
        .headers()
        .get(header::SET_COOKIE)
        .expect("finish_register must set refresh_token SSO cookie")
        .to_str()
        .unwrap()
        .to_owned();
    assert!(
        set_cookie.starts_with("refresh_token="),
        "cookie={set_cookie}"
    );
    assert!(set_cookie.contains("HttpOnly"), "cookie={set_cookie}");
    assert!(set_cookie.contains("Secure"), "cookie={set_cookie}");
    assert!(set_cookie.contains("SameSite=Lax"), "cookie={set_cookie}");
    assert!(!set_cookie.contains("Domain="), "cookie={set_cookie}");
    assert_eq!(jwt.stored_sso_sessions.lock().unwrap().len(), 1);
    assert_eq!(repo.credentials.lock().unwrap().len(), 1);

    let sso_cookie_pair = set_cookie.split(';').next().unwrap().to_owned();

    // 6. OWASP regression: attacker replaying the pre-registered session after activation
    //    must fail with 409 Conflict, enroll no credential, and mint no SSO cookie.
    let attacker_creds = build_none_attestation_credentials(
        begin_attacker["options"]["publicKey"]["challenge"]
            .as_str()
            .unwrap(),
        b"attacker-cred-id-99",
    );
    let finish_attacker_resp = send(
        &mut router,
        Request::builder()
            .method(Method::POST)
            .uri("/v1/auth/register/finish")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::json!({
                    "username": "alice",
                    "session_id": begin_attacker["session_id"],
                    "credentials": attacker_creds,
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(finish_attacker_resp.status(), StatusCode::CONFLICT);
    assert!(
        finish_attacker_resp
            .headers()
            .get(header::SET_COOKIE)
            .is_none()
    );
    assert_eq!(jwt.stored_sso_sessions.lock().unwrap().len(), 1);
    assert_eq!(repo.credentials.lock().unwrap().len(), 1);

    // 7. Browser resumes return_to with the SSO cookie established by finish_register ->
    //    redirects to the registered client callback with authorization code + original state.
    let resumed_resp = send(
        &mut router,
        Request::builder()
            .method(Method::GET)
            .uri(&return_to)
            .header(header::COOKIE, sso_cookie_pair)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(resumed_resp.status(), StatusCode::FOUND);
    let callback_location = resumed_resp
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    let parsed_cb = Url::parse(callback_location).unwrap();
    assert_eq!(
        parsed_cb.origin().ascii_serialization(),
        "https://app.example.com"
    );
    assert_eq!(parsed_cb.path(), "/callback");
    let cb_params: HashMap<_, _> = parsed_cb.query_pairs().into_owned().collect();
    assert!(
        cb_params.contains_key("code"),
        "callback={callback_location}"
    );
    assert_eq!(
        cb_params.get("state").map(String::as_str),
        Some("csrf-flow-1")
    );
}

#[tokio::test]
async fn branding_values_are_html_escaped_and_logo_origin_is_scoped_in_csp() {
    let branding = UiBrandingConfig::new(
        r#"Acme & <script>alert("xss")</script> 'SSO'"#,
        Some(r#"https://cdn.example.com/logo.svg?a=1&b="><script>alert(1)</script>"#),
        "#10B981",
    )
    .expect("valid branding with special chars");

    let (mut router, _repo, _jwt) = build_ui_app(branding);

    let login_resp = send(
        &mut router,
        Request::builder()
            .method(Method::GET)
            .uri("/login?username=%22%3E%3Cscript%3Ealert(1)%3C%2Fscript%3E")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(login_resp.status(), StatusCode::OK);
    assert_strict_ui_headers(
        login_resp.headers(),
        "img-src 'self' https://cdn.example.com;",
    );

    let html = body_text(login_resp).await;
    assert!(
        !html.contains("<script>alert"),
        "raw script tag must never appear in rendered HTML: {html}"
    );
    assert!(
        html.contains(
            "Acme &amp; &lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt; &#x27;SSO&#x27;"
        ),
        "escaped service_name missing: {html}"
    );
    assert!(
        html.contains(
            r#"<img class="brand-logo" src="https://cdn.example.com/logo.svg?a=1&amp;b="#
        ),
        "escaped logo_url missing: {html}"
    );
    assert!(
        html.contains(r#"value="&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;""#),
        "escaped username prefill missing: {html}"
    );

    // Primary color is normalized to lowercase and served in /assets/theme.css.
    let theme_resp = send(
        &mut router,
        Request::builder()
            .method(Method::GET)
            .uri("/assets/theme.css")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(theme_resp.status(), StatusCode::OK);
    assert_strict_ui_headers(
        theme_resp.headers(),
        "img-src 'self' https://cdn.example.com;",
    );
    assert_eq!(
        body_text(theme_resp).await,
        ":root{--ui-primary:#10b981;}\n"
    );

    // Relative logo URLs bypass Url::parse and must still be HTML-attribute-escaped.
    let rel_branding = UiBrandingConfig::new(
        "Acme",
        Some(r#"/assets/logo.svg?a=1&b="><script>alert(1)</script>"#),
        "#2563eb",
    )
    .expect("valid relative logo path");
    let (mut rel_router, _repo, _jwt) = build_ui_app(rel_branding);
    let rel_resp = send(
        &mut rel_router,
        Request::builder()
            .method(Method::GET)
            .uri("/login")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(rel_resp.status(), StatusCode::OK);
    assert_strict_ui_headers(rel_resp.headers(), "img-src 'self';");
    let rel_html = body_text(rel_resp).await;
    assert!(
        !rel_html.contains("<script>alert"),
        "raw script tag leaked from relative logo_url: {rel_html}"
    );
    assert!(
        rel_html.contains(
            r#"<img class="brand-logo" src="/assets/logo.svg?a=1&amp;b=&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;" alt="Acme">"#
        ),
        "relative logo_url not properly attribute-escaped: {rel_html}"
    );
}

#[tokio::test]
async fn hostile_return_to_values_are_dropped_to_prevent_open_redirects() {
    let (mut router, _repo, _jwt) = build_ui_app(UiBrandingConfig::default());

    for hostile in [
        "https://evil.example.com/phish",
        "//evil.example.com/phish",
        "javascript:alert(1)",
        "/v1/auth/logout",
        "/oauth/authorize?foo=1\\bar",
    ] {
        let encoded = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("return_to", hostile)
            .finish();
        for page in ["/login", "/register", "/recovery"] {
            let resp = send(
                &mut router,
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("{page}?{encoded}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK);
            let html = body_text(resp).await;
            assert!(
                !html.contains("data-return-to="),
                "hostile return_to ({hostile}) leaked onto {page}"
            );
            assert!(
                !html.contains("?return_to="),
                "hostile return_to ({hostile}) propagated in links on {page}"
            );
        }
    }
}

#[test]
fn branding_config_env_lookup_and_validation_rejects_unsafe_inputs() {
    // Falls back to WEBAUTHN_RP_NAME when UI_SERVICE_NAME is unset.
    let from_rp = UiBrandingConfig::from_lookup(|k| match k {
        "WEBAUTHN_RP_NAME" => Some("My RP".to_owned()),
        _ => None,
    })
    .unwrap();
    assert_eq!(from_rp.service_name, "My RP");
    assert_eq!(from_rp.logo_url, None);
    assert_eq!(from_rp.primary_color, "#2563eb");

    // UI_SERVICE_NAME takes precedence over WEBAUTHN_RP_NAME; relative logo path stays same-origin.
    let explicit = UiBrandingConfig::from_lookup(|k| match k {
        "WEBAUTHN_RP_NAME" => Some("My RP".to_owned()),
        "UI_SERVICE_NAME" => Some("Acme Auth".to_owned()),
        "UI_LOGO_URL" => Some("/static/logo.png".to_owned()),
        "UI_PRIMARY_COLOR" => Some("#0f9".to_owned()),
        _ => None,
    })
    .unwrap();
    assert_eq!(explicit.service_name, "Acme Auth");
    assert_eq!(explicit.logo_url.as_deref(), Some("/static/logo.png"));
    assert_eq!(explicit.logo_csp_origin(), None);
    assert_eq!(explicit.primary_color, "#0f9");

    // Unsafe logo URLs (including CSP metacharacters in hostnames) rejected.
    for bad_logo in [
        "javascript:alert(1)",
        "data:image/svg+xml,<svg/>",
        "//evil.example.com/logo.png",
        "http://cdn.example.com/logo.png",
        "https://user:pass@cdn.example.com/logo.png",
        "https://*/logo.png",
        "https://cdn.example.com;connect-src/logo.png",
        "https://cdn,example.com/logo.png",
    ] {
        assert!(
            UiBrandingConfig::new("Acme", Some(bad_logo), "#2563eb").is_err(),
            "bad logo_url should fail: {bad_logo}"
        );
    }

    // CSS injection / malformed primary colors rejected.
    for bad_color in [
        "red",
        "#2563eb; background: url(https://evil.example.com)",
        "\"><script>alert(1)</script>",
        "#12345",
        "#zzzzzz",
    ] {
        assert!(
            UiBrandingConfig::new("Acme", None, bad_color).is_err(),
            "bad primary_color should fail: {bad_color}"
        );
    }
}
